import { randomBytes } from 'node:crypto';

import type { gmail_v1 } from 'googleapis';

import type { OutgoingAttachment } from './schemas.js';
import type { GmailAttachmentMetadata, GmailMessage, GmailMessageSummary } from './types.js';

export const DEFAULT_MAX_PARSED_BODY_BYTES = 200 * 1024;
export const MAX_FORWARD_BODY_BYTES = 900 * 1024;
export const MAX_MIME_PARTS = 500;
export const MAX_MIME_DEPTH = 20;
export const MAX_RAW_MESSAGE_BYTES = 30 * 1024 * 1024;

export interface MimeMessageInput {
  from: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  replyTo?: string;
  subject: string;
  text?: string;
  html?: string;
  attachments?: OutgoingAttachment[];
  inReplyTo?: string;
  references?: string;
}

export interface ParsedMessageOptions {
  maxBodyBytes?: number;
}

export interface GmailAttachmentPart {
  metadata: GmailAttachmentMetadata;
  /** Gmail base64url data for attachments embedded directly in the message payload. */
  data?: string;
}

export class MimeMessageError extends Error {
  public constructor(
    public readonly reason: 'invalid_header' | 'invalid_content' | 'too_large',
    message: string,
  ) {
    super(message);
    this.name = 'MimeMessageError';
  }
}

export function buildMimeMessage(input: MimeMessageInput): Buffer {
  assertEmailList(input.to, 'To');
  assertEmailList(input.cc ?? [], 'Cc');
  assertEmailList(input.bcc ?? [], 'Bcc');
  assertEmailList([input.from], 'From');
  if (input.replyTo !== undefined) {
    assertEmailList([input.replyTo], 'Reply-To');
  }
  if ((input.text === undefined || input.text === '') && (input.html === undefined || input.html === '')) {
    throw new MimeMessageError('invalid_content', 'A text or HTML body is required.');
  }

  const headers = [
    `From: ${input.from}`,
    `To: ${input.to.join(', ')}`,
    ...(input.cc === undefined || input.cc.length === 0 ? [] : [`Cc: ${input.cc.join(', ')}`]),
    ...(input.bcc === undefined || input.bcc.length === 0 ? [] : [`Bcc: ${input.bcc.join(', ')}`]),
    ...(input.replyTo === undefined ? [] : [`Reply-To: ${input.replyTo}`]),
    `Subject: ${encodeHeaderValue(input.subject)}`,
    `Date: ${new Date().toUTCString()}`,
    ...(input.inReplyTo === undefined
      ? []
      : [`In-Reply-To: ${normalizeMessageIdHeader(input.inReplyTo, 'In-Reply-To')}`]),
    ...(input.references === undefined
      ? []
      : [`References: ${foldAsciiHeader(safeOpaqueHeader(input.references, 'References', 4_000))}`]),
    'MIME-Version: 1.0',
  ];

  const bodyEntity = buildBodyEntity(input.text, input.html);
  const attachments = input.attachments ?? [];
  const contentEntity = attachments.length === 0
    ? bodyEntity
    : buildMixedEntity(bodyEntity, attachments);
  const message = Buffer.from(`${headers.join('\r\n')}\r\n${contentEntity}`, 'utf8');
  if (message.byteLength > MAX_RAW_MESSAGE_BYTES) {
    throw new MimeMessageError(
      'too_large',
      `The encoded message exceeds the ${MAX_RAW_MESSAGE_BYTES} byte safety limit.`,
    );
  }
  return message;
}

export function encodeRawMessage(message: Uint8Array): string {
  return Buffer.from(message).toString('base64url');
}

export function parseMessage(
  message: gmail_v1.Schema$Message,
  options: ParsedMessageOptions = {},
): GmailMessage {
  const summary = parseMessageSummary(message);
  const headers = headerMap(message.payload?.headers);
  const body = extractReadableBody(
    message.payload,
    options.maxBodyBytes ?? DEFAULT_MAX_PARSED_BODY_BYTES,
  );
  return {
    ...summary,
    cc: readHeader(headers, 'cc'),
    bcc: readHeader(headers, 'bcc'),
    replyTo: readHeader(headers, 'reply-to'),
    messageId: readHeader(headers, 'message-id'),
    references: readHeader(headers, 'references'),
    bodyText: body.text,
    bodyTruncated: body.truncated,
    attachments: collectAttachmentParts(message.payload).map((item) => item.metadata),
  };
}

export function parseMessageSummary(message: gmail_v1.Schema$Message): GmailMessageSummary {
  const headers = headerMap(message.payload?.headers);
  return {
    id: safeProviderIdentifier(message.id),
    threadId: safeProviderIdentifier(message.threadId),
    ...(safeProviderIdentifier(message.historyId) === ''
      ? {}
      : { historyId: safeProviderIdentifier(message.historyId) }),
    ...(parseInternalDate(message.internalDate) === undefined
      ? {}
      : { internalDate: parseInternalDate(message.internalDate) as string }),
    labelIds: sanitizeLabelIds(message.labelIds),
    snippet: sanitizeBodyText(message.snippet ?? '', 500),
    subject: readHeader(headers, 'subject'),
    from: readHeader(headers, 'from'),
    to: readHeader(headers, 'to'),
    date: readHeader(headers, 'date'),
  };
}

export function collectAttachmentParts(
  payload: gmail_v1.Schema$MessagePart | null | undefined,
): GmailAttachmentPart[] {
  const collected: GmailAttachmentPart[] = [];
  walkParts(payload, (part) => {
    const headers = headerMap(part.headers);
    const filename = sanitizeFilename(part.filename ?? '');
    const attachmentId = safeProviderIdentifier(part.body?.attachmentId);
    const dispositionHeader = readHeader(headers, 'content-disposition').toLowerCase();
    const isAttachment = filename !== '' || attachmentId !== '' || dispositionHeader.startsWith('attachment');
    if (!isAttachment) {
      return (part.mimeType ?? '').toLowerCase() !== 'message/rfc822';
    }
    const contentId = stripAngleBrackets(readHeader(headers, 'content-id'));
    const metadata: GmailAttachmentMetadata = {
      ...(safeProviderIdentifier(part.partId) === ''
        ? {}
        : { partId: safeProviderIdentifier(part.partId) }),
      ...(attachmentId === '' ? {} : { attachmentId }),
      filename: filename === '' ? 'attachment' : filename,
      contentType: sanitizeContentType(part.mimeType),
      size: sanitizeSize(part.body?.size),
      disposition: dispositionHeader.startsWith('inline') || contentId !== '' ? 'inline' : 'attachment',
      ...(contentId === '' ? {} : { contentId }),
    };
    collected.push({
      metadata,
      ...(part.body?.data === null || part.body?.data === undefined || part.body.data === ''
        ? {}
        : { data: part.body.data }),
    });
    // A message/rfc822 or other attachment is one artifact; do not duplicate nested parts.
    return false;
  });
  return collected;
}

export function findAttachmentPart(
  payload: gmail_v1.Schema$MessagePart | null | undefined,
  selector: { attachmentId?: string; partId?: string },
): GmailAttachmentPart | undefined {
  return collectAttachmentParts(payload).find((part) => (
    (selector.attachmentId === undefined || part.metadata.attachmentId === selector.attachmentId)
    && (selector.partId === undefined || part.metadata.partId === selector.partId)
  ));
}

export function decodeGmailData(data: string, maxBytes: number): Buffer {
  if (!/^[A-Za-z0-9_-]*={0,2}$/u.test(data) || data.replace(/=+$/u, '').length % 4 === 1) {
    throw new MimeMessageError('invalid_content', 'Gmail returned invalid base64url data.');
  }
  const expectedBytes = decodedBase64UrlSize(data);
  if (expectedBytes > maxBytes) {
    throw new MimeMessageError('too_large', `The decoded content exceeds ${maxBytes} bytes.`);
  }
  let decoded: Buffer;
  try {
    decoded = Buffer.from(data, 'base64url');
  } catch {
    throw new MimeMessageError('invalid_content', 'Gmail returned invalid base64url data.');
  }
  if (decoded.byteLength > maxBytes) {
    throw new MimeMessageError('too_large', `The decoded content exceeds ${maxBytes} bytes.`);
  }
  return decoded;
}

export function extractMailboxAddresses(value: string): string[] {
  const matches = value.match(/[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+/giu) ?? [];
  const seen = new Set<string>();
  return matches.filter((address) => {
    const normalized = address.toLowerCase();
    if (seen.has(normalized)) {
      return false;
    }
    seen.add(normalized);
    return true;
  });
}

export function prefixSubject(subject: string, prefix: 'Re' | 'Fwd'): string {
  const clean = sanitizeHeaderText(subject, 998);
  const alreadyPrefixed = prefix === 'Re' ? /^\s*re\s*:/iu : /^\s*(?:fwd?|wg)\s*:/iu;
  return alreadyPrefixed.test(clean) ? clean : `${prefix}: ${clean}`.trimEnd();
}

export function formatForwardedText(message: GmailMessage): string {
  const fields = [
    '---------- Forwarded message ----------',
    ...(message.from === '' ? [] : [`From: ${message.from}`]),
    ...(message.date === '' ? [] : [`Date: ${message.date}`]),
    ...(message.subject === '' ? [] : [`Subject: ${message.subject}`]),
    ...(message.to === '' ? [] : [`To: ${message.to}`]),
    '',
    message.bodyText,
  ];
  return fields.join('\n');
}

export function htmlToSafeText(html: string): string {
  const bounded = html.slice(0, 2_000_000);
  return decodeHtmlEntities(
    bounded
      .replace(/<!--[\s\S]*?-->/gu, ' ')
      .replace(/<(?:script|style|head|title|svg|iframe|object)\b[^>]*>[\s\S]*?<\/(?:script|style|head|title|svg|iframe|object)\s*>/giu, ' ')
      .replace(/<(?:br|hr)\s*\/?>/giu, '\n')
      .replace(/<\/(?:p|div|li|tr|h[1-6])\s*>/giu, '\n')
      .replace(/<[^>]+>/gu, ' '),
  )
    .replace(/[ \t]+/gu, ' ')
    .replace(/ *\n */gu, '\n')
    .replace(/\n{3,}/gu, '\n\n')
    .trim();
}

function buildBodyEntity(text: string | undefined, html: string | undefined): string {
  if (text !== undefined && text !== '' && html !== undefined && html !== '') {
    const boundary = makeBoundary('alternative');
    return [
      `Content-Type: multipart/alternative; boundary="${boundary}"`,
      '',
      `--${boundary}`,
      buildTextPart('text/plain', text),
      `--${boundary}`,
      buildTextPart('text/html', html),
      `--${boundary}--`,
      '',
    ].join('\r\n');
  }
  if (html !== undefined && html !== '') {
    return buildTextPart('text/html', html);
  }
  return buildTextPart('text/plain', text ?? '');
}

function buildTextPart(contentType: 'text/plain' | 'text/html', value: string): string {
  return [
    `Content-Type: ${contentType}; charset=UTF-8`,
    'Content-Transfer-Encoding: base64',
    '',
    wrapBase64(Buffer.from(normalizeLineEndings(value), 'utf8')),
    '',
  ].join('\r\n');
}

function buildMixedEntity(bodyEntity: string, attachments: OutgoingAttachment[]): string {
  const boundary = makeBoundary('mixed');
  const lines = [
    `Content-Type: multipart/mixed; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    bodyEntity,
  ];
  for (const attachment of attachments) {
    const filename = sanitizeFilename(attachment.filename) || 'attachment';
    const encodedFilename = encodeHeaderValue(filename);
    const contentId = attachment.contentId === undefined
      ? undefined
      : normalizeContentId(attachment.contentId);
    lines.push(
      `--${boundary}`,
      `Content-Type: ${sanitizeContentType(attachment.contentType)}; name="${escapeQuoted(encodedFilename)}"`,
      'Content-Transfer-Encoding: base64',
      `Content-Disposition: ${attachment.disposition}; filename="${escapeQuoted(encodedFilename)}"`,
      ...(contentId === undefined ? [] : [`Content-ID: <${contentId}>`]),
      '',
      wrapBase64(Buffer.from(attachment.data, 'base64')),
      '',
    );
  }
  lines.push(`--${boundary}--`, '');
  return lines.join('\r\n');
}

function extractReadableBody(
  payload: gmail_v1.Schema$MessagePart | null | undefined,
  maxBytes: number,
): { text: string; truncated: boolean } {
  const plain: gmail_v1.Schema$MessagePart[] = [];
  const html: gmail_v1.Schema$MessagePart[] = [];
  let declaredTooLarge = false;
  walkParts(payload, (part) => {
    const headers = headerMap(part.headers);
    const isAttachment = (part.filename ?? '') !== ''
      || safeProviderIdentifier(part.body?.attachmentId) !== ''
      || readHeader(headers, 'content-disposition').toLowerCase().startsWith('attachment');
    if (isAttachment || part.body?.data === null || part.body?.data === undefined) {
      return !isAttachment && (part.mimeType ?? '').toLowerCase() !== 'message/rfc822';
    }
    const mimeType = (part.mimeType ?? '').toLowerCase();
    if (mimeType === 'text/plain') {
      plain.push(part);
    } else if (mimeType === 'text/html') {
      html.push(part);
    }
    if (sanitizeSize(part.body.size) > maxBytes) {
      declaredTooLarge = true;
    }
    return true;
  });

  const selected = plain.length > 0 ? plain : html;
  let remaining = maxBytes;
  let truncated = declaredTooLarge;
  const chunks: string[] = [];
  for (const part of selected) {
    if (remaining <= 0) {
      truncated = true;
      break;
    }
    const decoded = decodeGmailDataPrefix(part.body?.data ?? '', remaining);
    remaining -= decoded.buffer.byteLength;
    truncated ||= decoded.truncated;
    const charset = findCharset(part.headers);
    let value = decodeText(decoded.buffer, charset);
    if (plain.length === 0) {
      value = htmlToSafeText(value);
    }
    value = sanitizeBodyText(value, maxBytes);
    if (value !== '') {
      chunks.push(value);
    }
  }
  return {
    text: chunks.join('\n\n').slice(0, maxBytes),
    truncated,
  };
}

function walkParts(
  root: gmail_v1.Schema$MessagePart | null | undefined,
  visitor: (part: gmail_v1.Schema$MessagePart) => boolean | void,
): void {
  if (root === null || root === undefined) {
    return;
  }
  const stack: Array<{ part: gmail_v1.Schema$MessagePart; depth: number }> = [{ part: root, depth: 0 }];
  let visited = 0;
  while (stack.length > 0 && visited < MAX_MIME_PARTS) {
    const current = stack.pop();
    if (current === undefined) {
      break;
    }
    visited += 1;
    const descend = visitor(current.part);
    if (descend === false || current.depth >= MAX_MIME_DEPTH) {
      continue;
    }
    for (const child of [...(current.part.parts ?? [])].reverse()) {
      stack.push({ part: child, depth: current.depth + 1 });
    }
  }
}

function headerMap(
  headers: gmail_v1.Schema$MessagePartHeader[] | null | undefined,
): Map<string, string> {
  const values = new Map<string, string>();
  for (const header of (headers ?? []).slice(0, 200)) {
    const name = (header.name ?? '').trim().toLowerCase();
    if (name === '' || values.has(name)) {
      continue;
    }
    values.set(name, sanitizeHeaderText(decodeMimeWords(header.value ?? ''), 4_000));
  }
  return values;
}

function readHeader(headers: Map<string, string>, name: string): string {
  return headers.get(name) ?? '';
}

function decodeMimeWords(value: string): string {
  const joined = value.replace(/(\?=)\s+(=\?)/gu, '$1$2');
  return joined.replace(
    /=\?([^?\s]+)\?([bqBQ])\?([^?]*)\?=/gu,
    (_match: string, charset: string, encoding: string, encoded: string): string => {
      try {
        const buffer = encoding.toUpperCase() === 'B'
          ? Buffer.from(encoded, 'base64')
          : decodeQuotedPrintableWord(encoded);
        return decodeText(buffer, charset);
      } catch {
        return '';
      }
    },
  );
}

function decodeQuotedPrintableWord(value: string): Buffer {
  const bytes: number[] = [];
  for (let index = 0; index < value.length; index += 1) {
    const character = value[index];
    if (character === '_') {
      bytes.push(0x20);
      continue;
    }
    if (character === '=' && /^[A-Fa-f0-9]{2}$/u.test(value.slice(index + 1, index + 3))) {
      bytes.push(Number.parseInt(value.slice(index + 1, index + 3), 16));
      index += 2;
      continue;
    }
    if (character !== undefined) {
      bytes.push(character.charCodeAt(0) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function decodeText(buffer: Uint8Array, charset: string): string {
  try {
    return new TextDecoder(charset, { fatal: false }).decode(buffer);
  } catch {
    return new TextDecoder('utf-8', { fatal: false }).decode(buffer);
  }
}

function findCharset(headers: gmail_v1.Schema$MessagePartHeader[] | null | undefined): string {
  const contentType = (headers ?? []).find((header) => header.name?.toLowerCase() === 'content-type')?.value;
  const match = contentType?.match(/charset\s*=\s*["']?([^;"'\s]+)/iu);
  return match?.[1] ?? 'utf-8';
}

function decodeGmailDataPrefix(data: string, maxBytes: number): { buffer: Buffer; truncated: boolean } {
  const expected = decodedBase64UrlSize(data);
  const maxEncodedCharacters = Math.max(4, Math.floor(maxBytes / 3) * 4);
  const encoded = data.length <= maxEncodedCharacters
    ? data
    : data.slice(0, maxEncodedCharacters - (maxEncodedCharacters % 4));
  return {
    buffer: Buffer.from(encoded, 'base64url').subarray(0, maxBytes),
    truncated: expected > maxBytes || encoded.length < data.length,
  };
}

function decodedBase64UrlSize(data: string): number {
  const withoutPadding = data.replace(/=+$/u, '');
  return Math.floor((withoutPadding.length * 3) / 4);
}

function encodeHeaderValue(value: string): string {
  const safe = safeOpaqueHeader(value, 'header', 998);
  if (/^[\x20-\x7e]*$/u.test(safe)) {
    return foldAsciiHeader(safe);
  }
  const words: string[] = [];
  let chunk = '';
  for (const character of safe) {
    if (Buffer.byteLength(chunk + character, 'utf8') > 42 && chunk !== '') {
      words.push(`=?UTF-8?B?${Buffer.from(chunk, 'utf8').toString('base64')}?=`);
      chunk = character;
    } else {
      chunk += character;
    }
  }
  if (chunk !== '') {
    words.push(`=?UTF-8?B?${Buffer.from(chunk, 'utf8').toString('base64')}?=`);
  }
  return words.join('\r\n ');
}

function foldAsciiHeader(value: string): string {
  if (value.length <= 76) {
    return value;
  }
  const chunks = value.match(/.{1,70}(?:\s+|$)|.{1,70}/gu) ?? [value];
  return chunks.map((chunk) => chunk.trimEnd()).join('\r\n ');
}

function normalizeMessageIdHeader(value: string, label: string): string {
  const safe = safeOpaqueHeader(value, label, 998).replace(/^<|>$/gu, '');
  if (safe === '' || /[<>]/u.test(safe)) {
    throw new MimeMessageError('invalid_header', `${label} contains an invalid message identifier.`);
  }
  return `<${safe}>`;
}

function safeOpaqueHeader(value: string, label: string, maximum: number): string {
  if (/[\r\n\0]/u.test(value)) {
    throw new MimeMessageError('invalid_header', `${label} must not contain line breaks or NUL characters.`);
  }
  return value.replace(/[\u202A-\u202E\u2066-\u2069]/gu, '').slice(0, maximum);
}

function normalizeContentId(value: string): string {
  const safe = safeOpaqueHeader(value, 'Content-ID', 998).replace(/^<|>$/gu, '');
  if (safe === '' || /[<>]/u.test(safe)) {
    throw new MimeMessageError('invalid_header', 'Content-ID is invalid.');
  }
  return safe;
}

function assertEmailList(values: string[], label: string): void {
  for (const value of values) {
    if (
      value.length > 320
      || /[\r\n\0<>(),:;"\s]/u.test(value)
      || !/^[^@]+@[^@]+\.[^@]+$/u.test(value)
    ) {
      throw new MimeMessageError('invalid_header', `${label} contains an invalid email address.`);
    }
  }
}

function makeBoundary(label: string): string {
  return `gmail-mcp-${label}-${randomBytes(18).toString('hex')}`;
}

function wrapBase64(buffer: Uint8Array): string {
  return Buffer.from(buffer).toString('base64').match(/.{1,76}/gu)?.join('\r\n') ?? '';
}

function normalizeLineEndings(value: string): string {
  return value.replace(/\r\n|\r|\n/gu, '\r\n');
}

function escapeQuoted(value: string): string {
  return value.replace(/(["\\])/gu, '\\$1');
}

function sanitizeHeaderText(value: string, maximum: number): string {
  return value
    .replace(/[\0-\x1f\x7f]/gu, ' ')
    .replace(/[\u202A-\u202E\u2066-\u2069]/gu, '')
    .replace(/\s+/gu, ' ')
    .trim()
    .slice(0, maximum);
}

function sanitizeBodyText(value: string, maximum: number): string {
  return value
    .replace(/\r\n|\r/gu, '\n')
    .replace(/[\0-\x08\x0b\x0c\x0e-\x1f\x7f]/gu, '')
    .replace(/[\u202A-\u202E\u2066-\u2069]/gu, '')
    .slice(0, maximum)
    .trim();
}

function sanitizeFilename(value: string): string {
  const finalSegment = value.split(/[\\/]/u).at(-1) ?? '';
  return sanitizeHeaderText(finalSegment, 255).replace(/^\.+$/u, 'attachment');
}

function sanitizeContentType(value: string | null | undefined): string {
  const normalized = (value ?? '').trim().toLowerCase();
  return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/u.test(normalized)
    ? normalized
    : 'application/octet-stream';
}

function sanitizeSize(value: number | null | undefined): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function safeProviderIdentifier(value: string | null | undefined): string {
  return (value ?? '').replace(/[\0-\x20\x7f]/gu, '').slice(0, 4_096);
}

function sanitizeLabelIds(values: string[] | null | undefined): string[] {
  return [...new Set((values ?? []).map(safeProviderIdentifier).filter((value) => value !== ''))].slice(0, 200);
}

function parseInternalDate(value: string | null | undefined): string | undefined {
  if (value === null || value === undefined || !/^\d{1,17}$/u.test(value)) {
    return undefined;
  }
  const date = new Date(Number(value));
  return Number.isNaN(date.valueOf()) ? undefined : date.toISOString();
}

function stripAngleBrackets(value: string): string {
  return value.replace(/^<|>$/gu, '').slice(0, 998);
}

function decodeHtmlEntities(value: string): string {
  const named: Record<string, string> = {
    amp: '&',
    apos: "'",
    gt: '>',
    lt: '<',
    nbsp: ' ',
    quot: '"',
  };
  return value.replace(/&(?:#(\d{1,7})|#x([\da-f]{1,6})|([a-z]{2,8}));/giu, (match, decimal, hex, name) => {
    if (typeof decimal === 'string') {
      const codePoint = Number.parseInt(decimal, 10);
      return isSafeCodePoint(codePoint) ? String.fromCodePoint(codePoint) : '';
    }
    if (typeof hex === 'string') {
      const codePoint = Number.parseInt(hex, 16);
      return isSafeCodePoint(codePoint) ? String.fromCodePoint(codePoint) : '';
    }
    return named[String(name).toLowerCase()] ?? match;
  });
}

function isSafeCodePoint(value: number): boolean {
  return Number.isInteger(value) && value > 0 && value <= 0x10ffff && !(value >= 0xd800 && value <= 0xdfff);
}
