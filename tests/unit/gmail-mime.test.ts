import type { gmail_v1 } from 'googleapis';
import { describe, expect, it } from 'vitest';

import {
  buildMimeMessage,
  collectAttachmentParts,
  decodeGmailData,
  encodeRawMessage,
  findAttachmentPart,
  MimeMessageError,
  parseMessage,
} from '../../src/gmail/mime.js';
import {
  DownloadAttachmentInputSchema,
  MAX_ATTACHMENT_BYTES,
  OutgoingAttachmentSchema,
  SendMessageInputSchema,
} from '../../src/gmail/schemas.js';

describe('Gmail schemas', () => {
  it('rejects header injection and unknown attachment source fields', () => {
    expect(SendMessageInputSchema.safeParse({
      to: ['recipient@example.com'],
      subject: 'hello\r\nBcc: attacker@example.com',
      text: 'body',
    }).success).toBe(false);

    expect(OutgoingAttachmentSchema.safeParse({
      filename: 'report.txt',
      contentType: 'text/plain',
      data: Buffer.from('safe').toString('base64'),
      path: 'C:\\secret.txt',
    }).success).toBe(false);

    expect(OutgoingAttachmentSchema.safeParse({
      filename: 'report.txt',
      contentType: 'text/plain',
      data: Buffer.from('safe').toString('base64'),
      url: 'https://example.com/secret',
    }).success).toBe(false);
  });

  it('rejects malformed base64 and requires an attachment selector', () => {
    expect(OutgoingAttachmentSchema.safeParse({
      filename: 'bad.bin',
      contentType: 'application/octet-stream',
      data: 'not base64',
    }).success).toBe(false);
    expect(DownloadAttachmentInputSchema.safeParse({
      messageId: 'm1',
      attachmentId: 'a1',
      partId: '1',
    }).success).toBe(true);
    expect(DownloadAttachmentInputSchema.safeParse({ messageId: 'm1' }).success).toBe(false);
  });
});

describe('Gmail MIME support', () => {
  it('constructs a multipart message without leaking local attachment sources', () => {
    const mime = buildMimeMessage({
      from: 'sender@example.com',
      to: ['recipient@example.com'],
      subject: 'Résumé ✓',
      text: 'Plain body',
      html: '<p>HTML body</p>',
      attachments: [{
        filename: '../résumé.txt',
        contentType: 'text/plain',
        data: Buffer.from('attachment data').toString('base64'),
        disposition: 'attachment',
      }],
    }).toString('utf8');

    expect(mime).toContain('Content-Type: multipart/mixed');
    expect(mime).toContain('Content-Type: multipart/alternative');
    expect(mime).toContain('filename="=?UTF-8?B?');
    expect(mime).not.toContain('../');
    expect(mime).not.toContain('C:\\');
    expect(Buffer.from(encodeRawMessage(Buffer.from(mime)), 'base64url').toString()).toBe(mime);
  });

  it('rejects unsafe headers even when called below the schema boundary', () => {
    expect(() => buildMimeMessage({
      from: 'sender@example.com',
      to: ['recipient@example.com\r\nBcc: attacker@example.com'],
      subject: 'hello',
      text: 'body',
    })).toThrow(MimeMessageError);
  });

  it('parses bounded text, decoded headers, and attachment metadata', () => {
    const message: gmail_v1.Schema$Message = {
      id: 'm1',
      threadId: 't1',
      historyId: '7',
      internalDate: '1700000000000',
      labelIds: ['INBOX', 'UNREAD'],
      snippet: 'snippet\u0000 text',
      payload: {
        mimeType: 'multipart/mixed',
        headers: [
          { name: 'Subject', value: '=?UTF-8?B?UsOpc3Vtw6kg4pyT?=' },
          { name: 'From', value: 'Sender <sender@example.com>' },
          { name: 'To', value: 'recipient@example.com' },
          { name: 'Date', value: 'Tue, 14 Nov 2023 12:00:00 +0000' },
        ],
        parts: [
          {
            partId: '0',
            mimeType: 'text/html',
            body: {
              data: Buffer.from('<style>secret{}</style><p>Hello<br>world &amp; all</p>').toString('base64url'),
              size: 60,
            },
          },
          {
            partId: '1',
            filename: '../../invoice.pdf',
            mimeType: 'application/pdf',
            headers: [{ name: 'Content-Disposition', value: 'attachment' }],
            body: { attachmentId: 'att-1', size: 1234 },
          },
        ],
      },
    };

    const parsed = parseMessage(message);
    expect(parsed.subject).toBe('Résumé ✓');
    expect(parsed.bodyText).toBe('Hello\nworld & all');
    expect(parsed.snippet).toBe('snippet text');
    expect(parsed.attachments).toEqual([expect.objectContaining({
      attachmentId: 'att-1',
      partId: '1',
      filename: 'invoice.pdf',
      contentType: 'application/pdf',
      size: 1234,
    })]);
    expect(collectAttachmentParts(message.payload)).toHaveLength(1);
    expect(findAttachmentPart(message.payload, { attachmentId: 'att-1' })?.metadata.filename)
      .toBe('invoice.pdf');
  });

  it('enforces decoded attachment limits', () => {
    const encoded = Buffer.alloc(32, 1).toString('base64url');
    expect(() => decodeGmailData(encoded, 16)).toThrow(MimeMessageError);
    expect(() => decodeGmailData(encoded, MAX_ATTACHMENT_BYTES)).not.toThrow();
    expect(() => decodeGmailData('%%%not-base64url%%%', MAX_ATTACHMENT_BYTES)).toThrow(MimeMessageError);
  });
});

it.each(['from','to','cc','bcc','replyTo','subject','inReplyTo','references'])('rejects raw CRLF in MIME %s before encoding', field => {
  const input = {from:'sender@example.test',to:['recipient@example.test'],subject:'Fixture',text:'Fixture body'};
  const injected = 'victim@example.test\r\nBcc: attacker@example.test';
  const value = ['to','cc','bcc'].includes(field) ? [injected] : injected;
  expect(() => buildMimeMessage({...input,[field]:value})).toThrow(MimeMessageError);
});
