import type { gmail_v1 } from 'googleapis';
import type { z } from 'zod';

import type { Logger } from '../util/logger.js';
import {
  buildMimeMessage,
  collectAttachmentParts,
  decodeGmailData,
  encodeRawMessage,
  extractMailboxAddresses,
  findAttachmentPart,
  formatForwardedText,
  htmlToSafeText,
  MAX_FORWARD_BODY_BYTES,
  MimeMessageError,
  parseMessage,
  parseMessageSummary,
  prefixSubject,
} from './mime.js';
import {
  CreateDraftInputSchema,
  CreateLabelInputSchema,
  DEFAULT_DOWNLOAD_BYTES,
  DownloadAttachmentInputSchema,
  ForwardMessageInputSchema,
  GetDraftInputSchema,
  GetMessageInputSchema,
  GetThreadInputSchema,
  ListDraftsInputSchema,
  MAX_ATTACHMENTS,
  MAX_TOTAL_ATTACHMENT_BYTES,
  ModifyLabelsInputSchema,
  ReplyMessageInputSchema,
  SearchMessagesInputSchema,
  SendDraftInputSchema,
  SendMessageInputSchema,
  SetMessageStateInputSchema,
  TrashMessageInputSchema,
  UntrashMessageInputSchema,
  UpdateDraftInputSchema,
  type CreateDraftInput,
  type CreateLabelInput,
  type DownloadAttachmentInput,
  type ForwardMessageInput,
  type GetDraftInput,
  type GetMessageInput,
  type GetThreadInput,
  type ListDraftsInput,
  type ModifyLabelsInput,
  type OutgoingAttachment,
  type ReplyMessageInput,
  type SearchMessagesInput,
  type SendDraftInput,
  type SendMessageInput,
  type SetMessageStateInput,
  type TrashMessageInput,
  type UntrashMessageInput,
  type UpdateDraftInput,
} from './schemas.js';
import {
  GmailServiceError,
  type GmailDownloadedAttachment,
  type GmailDraft,
  type GmailDraftListResult,
  type GmailLabel,
  type GmailMessage,
  type GmailMutationResult,
  type GmailSearchResult,
  type GmailSendResult,
  type GmailThread,
} from './types.js';

const USER_ID = 'me' as const;
const MAX_THREAD_MESSAGES = 100;
const MAX_THREAD_BODY_BYTES = 512 * 1024;
const METADATA_FETCH_CONCURRENCY = 5;
const METADATA_HEADERS = [
  'Subject',
  'From',
  'To',
  'Cc',
  'Bcc',
  'Date',
  'Reply-To',
  'Message-ID',
  'References',
] as const;

/** Gmail business operations. Authentication is deliberately owned by the OAuth control plane. */
export class GmailService {
  public constructor(
    private readonly gmail: gmail_v1.Gmail,
    private readonly accountEmail: string,
    private readonly logger: Logger,
    private readonly onAuthorizationInvalid?: () => void,
    private readonly signal?: AbortSignal,
  ) {}

  public async search(input: SearchMessagesInput): Promise<GmailSearchResult> {
    const parsed = parseInput(SearchMessagesInputSchema, input);
    const response = await this.execute('search', () => this.gmail.users.messages.list({
      userId: USER_ID,
      q: parsed.query,
      maxResults: parsed.maxResults,
      includeSpamTrash: parsed.includeSpamTrash,
      ...(parsed.pageToken === undefined ? {} : { pageToken: parsed.pageToken }),
    }));
    const references = response.data.messages ?? [];
    const messages = await mapInBatches(references.slice(0, parsed.maxResults), METADATA_FETCH_CONCURRENCY, async (reference) => {
      const id = requireIdentifier(reference.id, 'message');
      const detail = await this.execute('search_metadata', () => this.gmail.users.messages.get({
        userId: USER_ID,
        id,
        format: 'metadata',
        metadataHeaders: [...METADATA_HEADERS],
      }));
      requireMessage(detail.data);
      return parseMessageSummary(detail.data);
    });
    return {
      messages,
      ...(cleanPageToken(response.data.nextPageToken) === undefined
        ? {}
        : { nextPageToken: cleanPageToken(response.data.nextPageToken) as string }),
      resultSizeEstimate: safeCount(response.data.resultSizeEstimate),
    };
  }

  public async getMessage(input: GetMessageInput): Promise<GmailMessage> {
    const parsed = parseInput(GetMessageInputSchema, input);
    const response = await this.execute('get_message', () => this.gmail.users.messages.get({
      userId: USER_ID,
      id: parsed.messageId,
      format: 'full',
    }));
    requireMessage(response.data);
    return parseMessage(response.data);
  }

  public async getThread(input: GetThreadInput): Promise<GmailThread> {
    const parsed = parseInput(GetThreadInputSchema, input);
    const response = await this.execute('get_thread', () => this.gmail.users.threads.get({
      userId: USER_ID,
      id: parsed.threadId,
      format: 'full',
    }));
    const allMessages = response.data.messages ?? [];
    const visible = allMessages.slice(Math.max(0, allMessages.length - MAX_THREAD_MESSAGES));
    const bodyBudget = Math.max(1_024, Math.floor(MAX_THREAD_BODY_BYTES / Math.max(1, visible.length)));
    for (const message of visible) {
      requireMessage(message);
    }
    return {
      id: requireIdentifier(response.data.id ?? parsed.threadId, 'thread'),
      ...(cleanIdentifier(response.data.historyId) === undefined
        ? {}
        : { historyId: cleanIdentifier(response.data.historyId) as string }),
      messages: visible.map((message) => parseMessage(message, { maxBodyBytes: bodyBudget })),
      totalMessages: allMessages.length,
      omittedMessageCount: Math.max(0, allMessages.length - visible.length),
    };
  }

  public async send(input: SendMessageInput): Promise<GmailSendResult> {
    const parsed = parseInput(SendMessageInputSchema, input);
    const raw = this.composeRaw(parsed);
    const response = await this.execute('send', () => this.gmail.users.messages.send({
      userId: USER_ID,
      requestBody: { raw },
    }));
    return mapSendResult(response.data);
  }

  public async reply(input: ReplyMessageInput): Promise<GmailSendResult> {
    const parsed = parseInput(ReplyMessageInputSchema, input);
    const originalResponse = await this.execute('reply_metadata', () => this.gmail.users.messages.get({
      userId: USER_ID,
      id: parsed.messageId,
      format: 'metadata',
      metadataHeaders: [...METADATA_HEADERS],
    }));
    requireMessage(originalResponse.data);
    const original = parseMessage(originalResponse.data);
    const sender = extractMailboxAddresses(original.replyTo || original.from)[0];
    if (sender === undefined) {
      throw new GmailServiceError(
        'invalid_provider_response',
        'The source message does not contain a usable reply address.',
      );
    }
    const self = this.accountEmail.toLowerCase();
    const to = [sender].filter((address) => address.toLowerCase() !== self);
    if (to.length === 0) {
      throw new GmailServiceError('invalid_input', 'The source message was sent by the connected account.');
    }
    const cc = parsed.replyAll
      ? deduplicateEmails([
        ...extractMailboxAddresses(original.to),
        ...extractMailboxAddresses(original.cc),
      ]).filter((address) => address.toLowerCase() !== self && address.toLowerCase() !== sender.toLowerCase())
      : [];
    const references = [original.references, original.messageId].filter((value) => value !== '').join(' ').slice(0, 4_000);
    const raw = this.composeRaw({
      to,
      ...(cc.length === 0 ? {} : { cc }),
      subject: prefixSubject(original.subject, 'Re'),
      ...(parsed.text === undefined ? {} : { text: parsed.text }),
      ...(parsed.html === undefined ? {} : { html: parsed.html }),
      attachments: parsed.attachments,
    }, {
      ...(original.messageId === '' ? {} : { inReplyTo: original.messageId }),
      ...(references === '' ? {} : { references }),
    });
    const threadId = requireIdentifier(originalResponse.data.threadId, 'thread');
    const response = await this.execute('reply', () => this.gmail.users.messages.send({
      userId: USER_ID,
      requestBody: { raw, threadId },
    }));
    return mapSendResult(response.data);
  }

  public async forward(input: ForwardMessageInput): Promise<GmailSendResult> {
    const parsed = parseInput(ForwardMessageInputSchema, input);
    const originalResponse = await this.execute('forward_source', () => this.gmail.users.messages.get({
      userId: USER_ID,
      id: parsed.messageId,
      format: 'full',
    }));
    requireMessage(originalResponse.data);
    const original = parseMessage(originalResponse.data, { maxBodyBytes: MAX_FORWARD_BODY_BYTES });
    if (original.bodyTruncated) {
      throw new GmailServiceError(
        'content_too_large',
        'The source message body is too large to forward safely.',
      );
    }
    const originalAttachments = parsed.includeOriginalAttachments
      ? await this.loadForwardAttachments(parsed.messageId, originalResponse.data, parsed.attachments)
      : [];
    const forwardedText = formatForwardedText(original);
    const userText = parsed.text ?? (parsed.html === undefined ? '' : htmlToSafeText(parsed.html));
    const text = [userText.trim(), forwardedText].filter((value) => value !== '').join('\n\n');
    const html = parsed.html === undefined
      ? undefined
      : `${parsed.html}\n<hr><pre>${escapeHtml(forwardedText)}</pre>`;
    const raw = this.composeRaw({
      to: parsed.to,
      ...(parsed.cc === undefined ? {} : { cc: parsed.cc }),
      ...(parsed.bcc === undefined ? {} : { bcc: parsed.bcc }),
      subject: parsed.subject ?? prefixSubject(original.subject, 'Fwd'),
      text,
      ...(html === undefined ? {} : { html }),
      attachments: [...parsed.attachments, ...originalAttachments],
    });
    const response = await this.execute('forward', () => this.gmail.users.messages.send({
      userId: USER_ID,
      requestBody: { raw },
    }));
    return mapSendResult(response.data);
  }

  public async createDraft(input: CreateDraftInput): Promise<GmailDraft> {
    const parsed = parseInput(CreateDraftInputSchema, input);
    const raw = this.composeRaw(parsed);
    const response = await this.execute('create_draft', () => this.gmail.users.drafts.create({
      userId: USER_ID,
      requestBody: {
        message: {
          raw,
          ...(parsed.threadId === undefined ? {} : { threadId: parsed.threadId }),
        },
      },
    }));
    return this.fetchDraft(requireIdentifier(response.data.id, 'draft'));
  }

  public async listDrafts(input: ListDraftsInput): Promise<GmailDraftListResult> {
    const parsed = parseInput(ListDraftsInputSchema, input);
    const response = await this.execute('list_drafts', () => this.gmail.users.drafts.list({
      userId: USER_ID,
      maxResults: parsed.maxResults,
      ...(parsed.pageToken === undefined ? {} : { pageToken: parsed.pageToken }),
      ...(parsed.query === undefined ? {} : { q: parsed.query }),
    }));
    const drafts = await mapInBatches(
      (response.data.drafts ?? []).slice(0, parsed.maxResults),
      METADATA_FETCH_CONCURRENCY,
      async (draft) => {
      const id = requireIdentifier(draft.id, 'draft');
      const detail = await this.execute('draft_metadata', () => this.gmail.users.drafts.get({
        userId: USER_ID,
        id,
        format: 'metadata',
      }));
      if (detail.data.message !== null && detail.data.message !== undefined) {
        requireMessage(detail.data.message);
      }
      return {
        id,
        ...(detail.data.message === null || detail.data.message === undefined
          ? {}
          : { message: parseMessageSummary(detail.data.message) }),
      };
      },
    );
    return {
      drafts,
      ...(cleanPageToken(response.data.nextPageToken) === undefined
        ? {}
        : { nextPageToken: cleanPageToken(response.data.nextPageToken) as string }),
      resultSizeEstimate: safeCount(response.data.resultSizeEstimate),
    };
  }

  public async getDraft(input: GetDraftInput): Promise<GmailDraft> {
    const parsed = parseInput(GetDraftInputSchema, input);
    return this.fetchDraft(parsed.draftId);
  }

  public async updateDraft(input: UpdateDraftInput): Promise<GmailDraft> {
    const parsed = parseInput(UpdateDraftInputSchema, input);
    const raw = this.composeRaw(parsed);
    const response = await this.execute('update_draft', () => this.gmail.users.drafts.update({
      userId: USER_ID,
      id: parsed.draftId,
      requestBody: {
        id: parsed.draftId,
        message: {
          raw,
          ...(parsed.threadId === undefined ? {} : { threadId: parsed.threadId }),
        },
      },
    }));
    return this.fetchDraft(requireIdentifier(response.data.id ?? parsed.draftId, 'draft'));
  }

  public async sendDraft(input: SendDraftInput): Promise<GmailSendResult> {
    const parsed = parseInput(SendDraftInputSchema, input);
    const response = await this.execute('send_draft', () => this.gmail.users.drafts.send({
      userId: USER_ID,
      requestBody: { id: parsed.draftId },
    }));
    return mapSendResult(response.data);
  }

  public async listLabels(): Promise<GmailLabel[]> {
    const response = await this.execute('list_labels', () => this.gmail.users.labels.list({
      userId: USER_ID,
    }));
    return (response.data.labels ?? []).map(mapLabel).sort((left, right) => left.name.localeCompare(right.name));
  }

  public async createLabel(input: CreateLabelInput): Promise<GmailLabel> {
    const parsed = parseInput(CreateLabelInputSchema, input);
    const response = await this.execute('create_label', () => this.gmail.users.labels.create({
      userId: USER_ID,
      requestBody: {
        name: parsed.name,
        messageListVisibility: parsed.messageListVisibility,
        labelListVisibility: parsed.labelListVisibility,
      },
    }));
    return mapLabel(response.data);
  }

  public async modifyLabels(input: ModifyLabelsInput): Promise<GmailMutationResult> {
    const parsed = parseInput(ModifyLabelsInputSchema, input);
    const requestBody = {
      addLabelIds: [...new Set(parsed.addLabelIds)],
      removeLabelIds: [...new Set(parsed.removeLabelIds)],
    };
    if (parsed.targetType === 'thread') {
      const response = await this.execute('modify_thread_labels', () => this.gmail.users.threads.modify({
        userId: USER_ID,
        id: parsed.targetId,
        requestBody,
      }));
      return {
        id: requireIdentifier(response.data.id ?? parsed.targetId, 'thread'),
        labelIds: [],
      };
    }
    const response = await this.execute('modify_message_labels', () => this.gmail.users.messages.modify({
      userId: USER_ID,
      id: parsed.targetId,
      requestBody,
    }));
    return mapMutationResult(response.data);
  }

  public async setState(input: SetMessageStateInput): Promise<GmailMutationResult> {
    const parsed = parseInput(SetMessageStateInputSchema, input);
    const addLabelIds: string[] = [];
    const removeLabelIds: string[] = [];
    applyBooleanLabel(parsed.read, 'UNREAD', removeLabelIds, addLabelIds);
    applyBooleanLabel(parsed.starred, 'STARRED', addLabelIds, removeLabelIds);
    applyBooleanLabel(parsed.important, 'IMPORTANT', addLabelIds, removeLabelIds);
    applyBooleanLabel(parsed.archived, 'INBOX', removeLabelIds, addLabelIds);
    const response = await this.execute('set_state', () => this.gmail.users.messages.modify({
      userId: USER_ID,
      id: parsed.messageId,
      requestBody: { addLabelIds, removeLabelIds },
    }));
    return mapMutationResult(response.data);
  }

  public async trash(input: TrashMessageInput): Promise<GmailMutationResult> {
    const parsed = parseInput(TrashMessageInputSchema, input);
    const response = await this.execute('trash', () => this.gmail.users.messages.trash({
      userId: USER_ID,
      id: parsed.messageId,
    }));
    return mapMutationResult(response.data);
  }

  public async untrash(input: UntrashMessageInput): Promise<GmailMutationResult> {
    const parsed = parseInput(UntrashMessageInputSchema, input);
    const response = await this.execute('untrash', () => this.gmail.users.messages.untrash({
      userId: USER_ID,
      id: parsed.messageId,
    }));
    return mapMutationResult(response.data);
  }

  public async downloadAttachment(input: DownloadAttachmentInput): Promise<GmailDownloadedAttachment> {
    const parsed = parseInput(DownloadAttachmentInputSchema, input);
    const response = await this.execute('attachment_metadata', () => this.gmail.users.messages.get({
      userId: USER_ID,
      id: parsed.messageId,
      format: 'full',
    }));
    const part = findAttachmentPart(response.data.payload, {
      ...(parsed.attachmentId === undefined ? {} : { attachmentId: parsed.attachmentId }),
      ...(parsed.partId === undefined ? {} : { partId: parsed.partId }),
    });
    if (part === undefined) {
      throw new GmailServiceError('not_found', 'The requested attachment was not found in that message.');
    }
    if (part.metadata.size > parsed.maxBytes) {
      throw new GmailServiceError(
        'content_too_large',
        `The attachment exceeds the requested ${parsed.maxBytes} byte limit.`,
      );
    }
    const data = await this.readAttachmentData(parsed.messageId, part, parsed.maxBytes);
    return {
      messageId: parsed.messageId,
      ...(part.metadata.partId === undefined ? {} : { partId: part.metadata.partId }),
      ...(part.metadata.attachmentId === undefined ? {} : { attachmentId: part.metadata.attachmentId }),
      filename: part.metadata.filename,
      contentType: part.metadata.contentType,
      size: data.byteLength,
      data: data.toString('base64'),
    };
  }

  private composeRaw(
    input: {
      to: string[];
      cc?: string[] | undefined;
      bcc?: string[] | undefined;
      replyTo?: string | undefined;
      subject: string;
      text?: string | undefined;
      html?: string | undefined;
      attachments?: OutgoingAttachment[] | undefined;
    },
    threading: { inReplyTo?: string; references?: string } = {},
  ): string {
    try {
      return encodeRawMessage(buildMimeMessage({
        from: this.accountEmail,
        to: input.to,
        ...(input.cc === undefined ? {} : { cc: input.cc }),
        ...(input.bcc === undefined ? {} : { bcc: input.bcc }),
        ...(input.replyTo === undefined ? {} : { replyTo: input.replyTo }),
        subject: input.subject,
        ...(input.text === undefined ? {} : { text: input.text }),
        ...(input.html === undefined ? {} : { html: input.html }),
        ...(input.attachments === undefined ? {} : { attachments: input.attachments }),
        ...(threading.inReplyTo === undefined ? {} : { inReplyTo: threading.inReplyTo }),
        ...(threading.references === undefined ? {} : { references: threading.references }),
      }));
    } catch (error) {
      if (error instanceof MimeMessageError) {
        throw new GmailServiceError(
          error.reason === 'too_large' ? 'content_too_large' : 'invalid_input',
          error.message,
          { cause: error },
        );
      }
      throw error;
    }
  }

  private async fetchDraft(draftId: string): Promise<GmailDraft> {
    const response = await this.execute('get_draft', () => this.gmail.users.drafts.get({
      userId: USER_ID,
      id: draftId,
      format: 'full',
    }));
    if (response.data.message === null || response.data.message === undefined) {
      throw new GmailServiceError('invalid_provider_response', 'Gmail returned a draft without a message.');
    }
    return {
      id: requireIdentifier(response.data.id ?? draftId, 'draft'),
      message: parseMessage(response.data.message),
    };
  }

  private async loadForwardAttachments(
    messageId: string,
    message: gmail_v1.Schema$Message,
    existing: OutgoingAttachment[],
  ): Promise<OutgoingAttachment[]> {
    const parts = collectAttachmentParts(message.payload);
    if (parts.length + existing.length > MAX_ATTACHMENTS) {
      throw new GmailServiceError(
        'content_too_large',
        `Forwarding would exceed the ${MAX_ATTACHMENTS} attachment limit.`,
      );
    }
    let remaining = MAX_TOTAL_ATTACHMENT_BYTES - existing.reduce(
      (sum, attachment) => sum + Buffer.from(attachment.data, 'base64').byteLength,
      0,
    );
    const attachments: OutgoingAttachment[] = [];
    for (const part of parts) {
      if (part.metadata.size > remaining) {
        throw new GmailServiceError(
          'content_too_large',
          `Forwarding would exceed the ${MAX_TOTAL_ATTACHMENT_BYTES} byte attachment limit.`,
        );
      }
      const data = await this.readAttachmentData(messageId, part, remaining);
      remaining -= data.byteLength;
      attachments.push({
        filename: part.metadata.filename,
        contentType: part.metadata.contentType,
        data: data.toString('base64'),
        disposition: 'attachment',
      });
    }
    return attachments;
  }

  private async readAttachmentData(
    messageId: string,
    part: ReturnType<typeof collectAttachmentParts>[number],
    maxBytes: number,
  ): Promise<Buffer> {
    try {
      if (part.data !== undefined) {
        return decodeGmailData(part.data, maxBytes);
      }
      const attachmentId = part.metadata.attachmentId;
      if (attachmentId === undefined) {
        throw new GmailServiceError(
          'invalid_provider_response',
          'Gmail did not provide data for this attachment.',
        );
      }
      const response = await this.execute('download_attachment', () => this.gmail.users.messages.attachments.get({
        userId: USER_ID,
        messageId,
        id: attachmentId,
      }));
      const encoded = response.data.data;
      if (encoded === null || encoded === undefined || encoded === '') {
        throw new GmailServiceError(
          'invalid_provider_response',
          'Gmail returned an attachment without data.',
        );
      }
      return decodeGmailData(encoded, maxBytes);
    } catch (error) {
      if (error instanceof MimeMessageError) {
        throw new GmailServiceError(
          error.reason === 'too_large' ? 'content_too_large' : 'invalid_provider_response',
          error.message,
          { cause: error },
        );
      }
      throw error;
    }
  }

  private async execute<T>(operation: string, action: () => Promise<T>): Promise<T> {
    try {
      this.signal?.throwIfAborted();
      return await action();
    } catch (error) {
      if (error instanceof GmailServiceError) {
        throw error;
      }
      const mapped = mapProviderError(error);
      if (mapped.code === 'authorization_required') {
        try {
          this.onAuthorizationInvalid?.();
        } catch {
          this.logger.error('Unable to invalidate unusable Google credentials.');
        }
      }
      this.logger.warn('Gmail API operation failed.', {
        operation,
        category: mapped.code,
        status: providerStatus(error),
      });
      throw mapped;
    }
  }
}

function parseInput<T>(schema: z.ZodType<T>, input: unknown): T {
  const result = schema.safeParse(input);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new GmailServiceError(
      'invalid_input',
      issue === undefined ? 'Invalid Gmail operation input.' : `Invalid input: ${issue.message}`,
    );
  }
  return result.data;
}

function requireMessage(message: gmail_v1.Schema$Message): void {
  requireIdentifier(message.id, 'message');
  requireIdentifier(message.threadId, 'thread');
}

function requireIdentifier(value: string | null | undefined, kind: string): string {
  const cleaned = cleanIdentifier(value);
  if (cleaned === undefined) {
    throw new GmailServiceError('invalid_provider_response', `Gmail returned a ${kind} without an identifier.`);
  }
  return cleaned;
}

function cleanIdentifier(value: string | null | undefined): string | undefined {
  if (value === null || value === undefined || value === '') {
    return undefined;
  }
  const clean = value.replace(/[\0-\x20\x7f]/gu, '').slice(0, 4_096);
  return clean === '' ? undefined : clean;
}

function cleanPageToken(value: string | null | undefined): string | undefined {
  return cleanIdentifier(value);
}

function mapSendResult(message: gmail_v1.Schema$Message): GmailSendResult {
  return {
    id: requireIdentifier(message.id, 'message'),
    threadId: requireIdentifier(message.threadId, 'thread'),
    labelIds: safeLabelIds(message.labelIds),
  };
}

function mapMutationResult(message: gmail_v1.Schema$Message): GmailMutationResult {
  return {
    id: requireIdentifier(message.id, 'message'),
    ...(cleanIdentifier(message.threadId) === undefined
      ? {}
      : { threadId: cleanIdentifier(message.threadId) as string }),
    labelIds: safeLabelIds(message.labelIds),
  };
}

function mapLabel(label: gmail_v1.Schema$Label): GmailLabel {
  return {
    id: requireIdentifier(label.id, 'label'),
    name: sanitizeOutput(label.name ?? '', 225),
    type: sanitizeOutput(label.type ?? '', 32),
    ...(label.messageListVisibility === null || label.messageListVisibility === undefined
      ? {}
      : { messageListVisibility: sanitizeOutput(label.messageListVisibility, 32) }),
    ...(label.labelListVisibility === null || label.labelListVisibility === undefined
      ? {}
      : { labelListVisibility: sanitizeOutput(label.labelListVisibility, 32) }),
    ...(label.messagesTotal === null || label.messagesTotal === undefined
      ? {}
      : { messagesTotal: safeCount(label.messagesTotal) }),
    ...(label.messagesUnread === null || label.messagesUnread === undefined
      ? {}
      : { messagesUnread: safeCount(label.messagesUnread) }),
    ...(label.threadsTotal === null || label.threadsTotal === undefined
      ? {}
      : { threadsTotal: safeCount(label.threadsTotal) }),
    ...(label.threadsUnread === null || label.threadsUnread === undefined
      ? {}
      : { threadsUnread: safeCount(label.threadsUnread) }),
  };
}

function safeLabelIds(values: string[] | null | undefined): string[] {
  return [...new Set((values ?? [])
    .map((value) => cleanIdentifier(value))
    .filter((value): value is string => value !== undefined))]
    .slice(0, 200);
}

function safeCount(value: number | null | undefined): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function sanitizeOutput(value: string, maximum: number): string {
  return value
    .replace(/[\0-\x1f\x7f]/gu, ' ')
    .replace(/[\u202A-\u202E\u2066-\u2069]/gu, '')
    .replace(/\s+/gu, ' ')
    .trim()
    .slice(0, maximum);
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/gu, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character] ?? '');
}

function deduplicateEmails(addresses: string[]): string[] {
  const seen = new Set<string>();
  return addresses.filter((address) => {
    const normalized = address.toLowerCase();
    if (seen.has(normalized)) {
      return false;
    }
    seen.add(normalized);
    return true;
  });
}

function applyBooleanLabel(
  value: boolean | undefined,
  label: string,
  whenTrue: string[],
  whenFalse: string[],
): void {
  if (value === true) {
    whenTrue.push(label);
  } else if (value === false) {
    whenFalse.push(label);
  }
}

function providerStatus(error: unknown): number | undefined {
  if (error === null || typeof error !== 'object') {
    return undefined;
  }
  const record = error as {
    code?: unknown;
    status?: unknown;
    response?: { status?: unknown };
  };
  const candidate = record.response?.status ?? record.status ?? record.code;
  if (typeof candidate === 'number') {
    return candidate;
  }
  if (typeof candidate === 'string' && /^\d{3}$/u.test(candidate)) {
    return Number(candidate);
  }
  return undefined;
}

function providerReason(error: unknown): string {
  if (error === null || typeof error !== 'object') {
    return '';
  }
  const response = (error as { response?: { data?: unknown } }).response;
  if (response?.data === null || typeof response?.data !== 'object') {
    return '';
  }
  const body = response.data as {
    error?: string | { status?: unknown; errors?: Array<{ reason?: unknown }> };
  };
  if (typeof body.error === 'string') {
    return body.error.slice(0, 100).toLowerCase();
  }
  const reason = body.error?.errors?.[0]?.reason ?? body.error?.status;
  return typeof reason === 'string' ? reason.slice(0, 100).toLowerCase() : '';
}

function mapProviderError(error: unknown): GmailServiceError {
  const status = providerStatus(error);
  const reason = providerReason(error);
  if (status === 401 || reason.includes('invalid_grant') || reason.includes('autherror')) {
    return new GmailServiceError(
      'authorization_required',
      'Google authorization is missing, expired, or revoked.',
    );
  }
  if (status === 404) {
    return new GmailServiceError('not_found', 'The requested Gmail resource was not found.');
  }
  if (
    status === 429
    || reason.includes('ratelimit')
    || reason.includes('quota')
    || reason.includes('userrate')
  ) {
    return new GmailServiceError('rate_limited', 'Gmail temporarily rate-limited this operation.');
  }
  if (status === 403) {
    return new GmailServiceError(
      'permission_denied',
      'Google denied this Gmail operation for the connected account.',
    );
  }
  if (status !== undefined && status >= 500) {
    return new GmailServiceError('provider_unavailable', 'Gmail is temporarily unavailable.');
  }
  const networkCode = error !== null && typeof error === 'object'
    ? (error as { code?: unknown }).code
    : undefined;
  if (
    typeof networkCode === 'string'
    && ['ECONNRESET', 'ECONNREFUSED', 'ENETUNREACH', 'ETIMEDOUT', 'EAI_AGAIN'].includes(networkCode)
  ) {
    return new GmailServiceError('provider_unavailable', 'Gmail is temporarily unreachable.');
  }
  return new GmailServiceError('provider_error', 'The Gmail operation failed.');
}

// The exported default is documented here for consumers generating tool descriptions.
export const DEFAULT_ATTACHMENT_DOWNLOAD_LIMIT = DEFAULT_DOWNLOAD_BYTES;

async function mapInBatches<T, Result>(
  items: T[],
  batchSize: number,
  mapper: (item: T) => Promise<Result>,
): Promise<Result[]> {
  const results: Result[] = [];
  for (let index = 0; index < items.length; index += batchSize) {
    const batch = items.slice(index, index + batchSize);
    results.push(...await Promise.all(batch.map(mapper)));
  }
  return results;
}
