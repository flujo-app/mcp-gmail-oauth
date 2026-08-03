import type { gmail_v1 } from 'googleapis';
import { describe, expect, it, vi } from 'vitest';

import { GmailService } from '../../src/gmail/service.js';
import { GmailServiceError } from '../../src/gmail/types.js';
import { Logger } from '../../src/util/logger.js';

function createHarness(onAuthorizationInvalid?: () => void) {
  const methods = {
    messagesList: vi.fn(),
    messagesGet: vi.fn(),
    messagesSend: vi.fn(),
    messagesModify: vi.fn(),
    messagesTrash: vi.fn(),
    messagesUntrash: vi.fn(),
    attachmentGet: vi.fn(),
    threadsGet: vi.fn(),
    threadsModify: vi.fn(),
    draftsCreate: vi.fn(),
    draftsList: vi.fn(),
    draftsGet: vi.fn(),
    draftsUpdate: vi.fn(),
    draftsSend: vi.fn(),
    labelsList: vi.fn(),
    labelsCreate: vi.fn(),
  };
  const api = {
    users: {
      messages: {
        list: methods.messagesList,
        get: methods.messagesGet,
        send: methods.messagesSend,
        modify: methods.messagesModify,
        trash: methods.messagesTrash,
        untrash: methods.messagesUntrash,
        attachments: { get: methods.attachmentGet },
      },
      threads: { get: methods.threadsGet, modify: methods.threadsModify },
      drafts: {
        create: methods.draftsCreate,
        list: methods.draftsList,
        get: methods.draftsGet,
        update: methods.draftsUpdate,
        send: methods.draftsSend,
      },
      labels: { list: methods.labelsList, create: methods.labelsCreate },
    },
  } as unknown as gmail_v1.Gmail;
  return {
    methods,
    service: new GmailService(api, 'owner@example.com', new Logger('error'), onAuthorizationInvalid),
  };
}

function messageData(overrides: Partial<gmail_v1.Schema$Message> = {}): gmail_v1.Schema$Message {
  return {
    id: 'm1',
    threadId: 't1',
    labelIds: ['SENT'],
    payload: {
      mimeType: 'text/plain',
      headers: [
        { name: 'Subject', value: 'Hello' },
        { name: 'From', value: 'Sender <sender@example.com>' },
        { name: 'To', value: 'owner@example.com' },
        { name: 'Cc', value: 'copy@example.com' },
        { name: 'Message-ID', value: '<source@example.com>' },
      ],
      body: { data: Buffer.from('body').toString('base64url'), size: 4 },
    },
    ...overrides,
  };
}

describe('GmailService', () => {
  it('searches on demand, always scopes calls to me, and returns sanitized summaries', async () => {
    const { methods, service } = createHarness();
    methods.messagesList.mockResolvedValue({
      data: { messages: [{ id: 'm1' }], resultSizeEstimate: 1, nextPageToken: 'next' },
    });
    methods.messagesGet.mockResolvedValue({ data: messageData() });

    const result = await service.search({ query: 'from:sender@example.com' });

    expect(result.messages[0]).toEqual(expect.objectContaining({ id: 'm1', subject: 'Hello' }));
    expect(result.nextPageToken).toBe('next');
    expect(methods.messagesList).toHaveBeenCalledWith(expect.objectContaining({ userId: 'me' }));
    expect(methods.messagesGet).toHaveBeenCalledWith(expect.objectContaining({ userId: 'me' }));
  });

  it('sends MIME through Gmail without accepting an arbitrary from address', async () => {
    const { methods, service } = createHarness();
    methods.messagesSend.mockResolvedValue({ data: messageData() });

    await service.send({
      to: ['recipient@example.com'],
      subject: 'Test',
      text: 'Message body',
    });

    const request = methods.messagesSend.mock.calls[0]?.[0] as {
      userId: string;
      requestBody: { raw: string };
    };
    const raw = Buffer.from(request.requestBody.raw, 'base64url').toString('utf8');
    expect(request.userId).toBe('me');
    expect(raw).toContain('From: owner@example.com');
    expect(raw).toContain('To: recipient@example.com');
  });

  it('derives reply-all recipients and keeps the reply in the source thread', async () => {
    const { methods, service } = createHarness();
    methods.messagesGet.mockResolvedValue({ data: messageData() });
    methods.messagesSend.mockResolvedValue({ data: messageData({ id: 'reply1' }) });

    await service.reply({
      messageId: 'm1',
      replyAll: true,
      text: 'Thanks',
      attachments: [],
    });

    const request = methods.messagesSend.mock.calls[0]?.[0] as {
      requestBody: { raw: string; threadId: string };
    };
    const raw = Buffer.from(request.requestBody.raw, 'base64url').toString('utf8');
    expect(request.requestBody.threadId).toBe('t1');
    expect(raw).toContain('To: sender@example.com');
    expect(raw).toContain('Cc: copy@example.com');
    expect(raw).not.toMatch(/^Cc: .*owner@example\.com/mu);
    expect(raw).toContain('In-Reply-To: <source@example.com>');
  });

  it('maps read, star, important, and archive state to Gmail system labels', async () => {
    const { methods, service } = createHarness();
    methods.messagesModify.mockResolvedValue({ data: messageData({ labelIds: ['STARRED'] }) });

    await service.setState({
      messageId: 'm1',
      read: true,
      starred: true,
      important: false,
      archived: true,
    });

    expect(methods.messagesModify).toHaveBeenCalledWith({
      userId: 'me',
      id: 'm1',
      requestBody: {
        addLabelIds: ['STARRED'],
        removeLabelIds: ['UNREAD', 'IMPORTANT', 'INBOX'],
      },
    });
  });

  it('downloads only an attachment belonging to the requested message and enforces maxBytes', async () => {
    const { methods, service } = createHarness();
    methods.messagesGet.mockResolvedValue({
      data: messageData({
        payload: {
          mimeType: 'multipart/mixed',
          parts: [{
            partId: '1',
            filename: 'file.txt',
            mimeType: 'text/plain',
            body: { attachmentId: 'att1', size: 4 },
          }],
        },
      }),
    });
    methods.attachmentGet.mockResolvedValue({
      data: { data: Buffer.from('data').toString('base64url'), size: 4 },
    });

    const result = await service.downloadAttachment({
      messageId: 'm1',
      attachmentId: 'att1',
      maxBytes: 10,
    });
    expect(Buffer.from(result.data, 'base64').toString()).toBe('data');
    expect(methods.attachmentGet).toHaveBeenCalledWith({
      userId: 'me',
      messageId: 'm1',
      id: 'att1',
    });

    await expect(service.downloadAttachment({
      messageId: 'm1',
      attachmentId: 'missing',
      maxBytes: 10,
    })).rejects.toMatchObject({ code: 'not_found' });
  });

  it('maps provider failures to stable errors without returning provider response text', async () => {
    const onAuthorizationInvalid = vi.fn();
    const { methods, service } = createHarness(onAuthorizationInvalid);
    methods.messagesGet.mockRejectedValue({
      response: {
        status: 401,
        data: { error: 'invalid_grant', error_description: 'sensitive provider text' },
      },
    });

    const failure = await service.getMessage({ messageId: 'm1' }).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(GmailServiceError);
    expect(failure).toMatchObject({ code: 'authorization_required' });
    expect((failure as Error).message).not.toContain('sensitive provider text');
    expect(onAuthorizationInvalid).toHaveBeenCalledOnce();
  });
});
