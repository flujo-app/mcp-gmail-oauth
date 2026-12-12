export interface GmailAttachmentMetadata {
  partId?: string;
  attachmentId?: string;
  filename: string;
  contentType: string;
  size: number;
  disposition: 'attachment' | 'inline';
  contentId?: string;
}

export interface GmailMessageSummary {
  id: string;
  threadId: string;
  historyId?: string;
  internalDate?: string;
  labelIds: string[];
  snippet: string;
  subject: string;
  from: string;
  to: string;
  date: string;
}

export interface GmailMessage extends GmailMessageSummary {
  cc: string;
  bcc: string;
  replyTo: string;
  messageId: string;
  references: string;
  bodyText: string;
  bodyTruncated: boolean;
  attachments: GmailAttachmentMetadata[];
}

export interface GmailSearchResult {
  messages: GmailMessageSummary[];
  nextPageToken?: string;
  resultSizeEstimate: number;
}

export interface GmailThread {
  id: string;
  historyId?: string;
  messages: GmailMessage[];
  totalMessages: number;
  omittedMessageCount: number;
}

export interface GmailMutationResult {
  id: string;
  threadId?: string;
  labelIds: string[];
}

export interface GmailSendResult {
  id: string;
  threadId: string;
  labelIds: string[];
}

export interface GmailDraftSummary {
  id: string;
  message?: GmailMessageSummary;
}

export interface GmailDraft {
  id: string;
  message: GmailMessage;
}

export interface GmailDraftListResult {
  drafts: GmailDraftSummary[];
  nextPageToken?: string;
  resultSizeEstimate: number;
}

export interface GmailLabel {
  id: string;
  name: string;
  type: string;
  messageListVisibility?: string;
  labelListVisibility?: string;
  messagesTotal?: number;
  messagesUnread?: number;
  threadsTotal?: number;
  threadsUnread?: number;
}

export interface GmailDownloadedAttachment {
  messageId: string;
  partId?: string;
  attachmentId?: string;
  filename: string;
  contentType: string;
  size: number;
  data: string;
}

export type GmailServiceErrorCode =
  | 'cancelled'
  | 'deadline_exceeded'
  | 'authorization_required'
  | 'invalid_input'
  | 'not_found'
  | 'permission_denied'
  | 'rate_limited'
  | 'content_too_large'
  | 'invalid_provider_response'
  | 'provider_unavailable'
  | 'provider_error';

/**
 * A stable, sanitized error suitable for translation into an MCP tool error.
 * Provider response bodies and OAuth credentials are intentionally never exposed.
 */
export class GmailServiceError extends Error {
  public constructor(
    public readonly code: GmailServiceErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = 'GmailServiceError';
  }
}
