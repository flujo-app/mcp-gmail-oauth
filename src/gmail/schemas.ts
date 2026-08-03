import { z } from 'zod';

export const MAX_SEARCH_RESULTS = 50;
export const MAX_DRAFT_RESULTS = 50;
export const MAX_RECIPIENTS_PER_FIELD = 50;
export const MAX_ATTACHMENTS = 10;
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
export const MAX_TOTAL_ATTACHMENT_BYTES = 20 * 1024 * 1024;
export const DEFAULT_DOWNLOAD_BYTES = 5 * 1024 * 1024;
export const MAX_TEXT_BODY_CHARACTERS = 1_000_000;
export const MAX_HTML_BODY_CHARACTERS = 2_000_000;

const OpaqueIdSchema = z.string().trim().min(1).max(4_096).regex(
  /^[A-Za-z0-9_\-=+/.:]+$/u,
  'The identifier contains unsupported characters.',
);

const HeaderTextSchema = z.string().trim().max(998).refine(
  (value) => !/[\r\n\0]/u.test(value),
  'Header values must not contain line breaks or NUL characters.',
);

const EmailAddressSchema = z.string().trim().max(320).email();

const RecipientListSchema = z.array(EmailAddressSchema)
  .min(1)
  .max(MAX_RECIPIENTS_PER_FIELD)
  .transform(deduplicateAddresses);

const OptionalRecipientListSchema = z.array(EmailAddressSchema)
  .max(MAX_RECIPIENTS_PER_FIELD)
  .transform(deduplicateAddresses)
  .optional();

const Base64DataSchema = z.string()
  .min(1)
  .max(Math.ceil(MAX_ATTACHMENT_BYTES / 3) * 4 + 4)
  .refine(isCanonicalBase64, 'Attachment data must be canonical base64.');

export const OutgoingAttachmentSchema = z.object({
  filename: z.string().trim().min(1).max(255).refine(
    (value) => !/[\r\n\0]/u.test(value),
    'Filenames must not contain line breaks or NUL characters.',
  ),
  contentType: z.string().trim().min(3).max(127).regex(
    /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/u,
    'Invalid MIME content type.',
  ).default('application/octet-stream'),
  data: Base64DataSchema,
  disposition: z.enum(['attachment', 'inline']).default('attachment'),
  contentId: HeaderTextSchema.optional(),
}).strict().superRefine((attachment, context) => {
  if (attachment.disposition === 'inline' && attachment.contentId === undefined) {
    context.addIssue({
      code: 'custom',
      path: ['contentId'],
      message: 'Inline attachments require a contentId.',
    });
  }
  if (decodedBase64Bytes(attachment.data) > MAX_ATTACHMENT_BYTES) {
    context.addIssue({
      code: 'too_big',
      origin: 'string',
      maximum: MAX_ATTACHMENT_BYTES,
      inclusive: true,
      path: ['data'],
      message: `An attachment may not exceed ${MAX_ATTACHMENT_BYTES} decoded bytes.`,
    });
  }
});

const AttachmentsSchema = z.array(OutgoingAttachmentSchema)
  .max(MAX_ATTACHMENTS)
  .superRefine((attachments, context) => {
    const total = attachments.reduce((sum, attachment) => sum + decodedBase64Bytes(attachment.data), 0);
    if (total > MAX_TOTAL_ATTACHMENT_BYTES) {
      context.addIssue({
        code: 'too_big',
        origin: 'array',
        maximum: MAX_TOTAL_ATTACHMENT_BYTES,
        inclusive: true,
        message: `Attachments may not exceed ${MAX_TOTAL_ATTACHMENT_BYTES} decoded bytes in total.`,
      });
    }
  });

const MessageContentShape = {
  text: z.string().max(MAX_TEXT_BODY_CHARACTERS).optional(),
  html: z.string().max(MAX_HTML_BODY_CHARACTERS).optional(),
  attachments: AttachmentsSchema.default([]),
};

const ComposeMessageShape = {
  to: RecipientListSchema,
  cc: OptionalRecipientListSchema,
  bcc: OptionalRecipientListSchema,
  replyTo: EmailAddressSchema.optional(),
  subject: HeaderTextSchema.default(''),
  ...MessageContentShape,
};

function requireMessageContent(
  value: { text?: string | undefined; html?: string | undefined },
  context: z.RefinementCtx,
): void {
  if ((value.text === undefined || value.text === '') && (value.html === undefined || value.html === '')) {
    context.addIssue({
      code: 'custom',
      path: ['text'],
      message: 'Provide a text or HTML message body.',
    });
  }
}

export const SearchMessagesInputSchema = z.object({
  query: z.string().trim().min(1).max(2_048),
  maxResults: z.number().int().min(1).max(MAX_SEARCH_RESULTS).default(20),
  pageToken: z.string().trim().min(1).max(4_096).optional(),
  includeSpamTrash: z.boolean().default(false),
}).strict();

export const GetMessageInputSchema = z.object({
  messageId: OpaqueIdSchema,
}).strict();

export const GetThreadInputSchema = z.object({
  threadId: OpaqueIdSchema,
}).strict();

export const SendMessageInputSchema = z.object(ComposeMessageShape).strict()
  .superRefine(requireMessageContent);

export const ReplyMessageInputSchema = z.object({
  messageId: OpaqueIdSchema,
  replyAll: z.boolean().default(false),
  ...MessageContentShape,
}).strict().superRefine(requireMessageContent);

export const ForwardMessageInputSchema = z.object({
  messageId: OpaqueIdSchema,
  to: RecipientListSchema,
  cc: OptionalRecipientListSchema,
  bcc: OptionalRecipientListSchema,
  subject: HeaderTextSchema.optional(),
  text: z.string().max(MAX_TEXT_BODY_CHARACTERS).optional(),
  html: z.string().max(MAX_HTML_BODY_CHARACTERS).optional(),
  includeOriginalAttachments: z.boolean().default(false),
  attachments: AttachmentsSchema.default([]),
}).strict();

export const CreateDraftInputSchema = z.object({
  ...ComposeMessageShape,
  threadId: OpaqueIdSchema.optional(),
}).strict().superRefine(requireMessageContent);

export const ListDraftsInputSchema = z.object({
  maxResults: z.number().int().min(1).max(MAX_DRAFT_RESULTS).default(20),
  pageToken: z.string().trim().min(1).max(4_096).optional(),
  query: z.string().trim().min(1).max(2_048).optional(),
}).strict();

export const GetDraftInputSchema = z.object({
  draftId: OpaqueIdSchema,
}).strict();

export const UpdateDraftInputSchema = z.object({
  draftId: OpaqueIdSchema,
  ...ComposeMessageShape,
  threadId: OpaqueIdSchema.optional(),
}).strict().superRefine(requireMessageContent);

export const SendDraftInputSchema = z.object({
  draftId: OpaqueIdSchema,
}).strict();

export const ListLabelsInputSchema = z.object({}).strict();

export const CreateLabelInputSchema = z.object({
  name: z.string().trim().min(1).max(225).refine(
    (value) => !/[\r\n\0]/u.test(value),
    'Label names must not contain line breaks or NUL characters.',
  ),
  messageListVisibility: z.enum(['show', 'hide']).default('show'),
  labelListVisibility: z.enum(['labelShow', 'labelShowIfUnread', 'labelHide']).default('labelShow'),
}).strict();

export const ModifyLabelsInputSchema = z.object({
  targetType: z.enum(['message', 'thread']).default('message'),
  targetId: OpaqueIdSchema,
  addLabelIds: z.array(OpaqueIdSchema).max(100).default([]),
  removeLabelIds: z.array(OpaqueIdSchema).max(100).default([]),
}).strict().superRefine((value, context) => {
  if (value.addLabelIds.length === 0 && value.removeLabelIds.length === 0) {
    context.addIssue({ code: 'custom', message: 'At least one label change is required.' });
  }
  const additions = new Set(value.addLabelIds);
  const overlap = value.removeLabelIds.find((id) => additions.has(id));
  if (overlap !== undefined) {
    context.addIssue({
      code: 'custom',
      path: ['removeLabelIds'],
      message: `Label ${overlap} cannot be added and removed in the same request.`,
    });
  }
});

export const SetMessageStateInputSchema = z.object({
  messageId: OpaqueIdSchema,
  read: z.boolean().optional(),
  starred: z.boolean().optional(),
  important: z.boolean().optional(),
  archived: z.boolean().optional(),
}).strict().superRefine((value, context) => {
  if (
    value.read === undefined
    && value.starred === undefined
    && value.important === undefined
    && value.archived === undefined
  ) {
    context.addIssue({ code: 'custom', message: 'At least one state change is required.' });
  }
});

export const TrashMessageInputSchema = z.object({ messageId: OpaqueIdSchema }).strict();
export const UntrashMessageInputSchema = z.object({ messageId: OpaqueIdSchema }).strict();

export const DownloadAttachmentInputSchema = z.object({
  messageId: OpaqueIdSchema,
  attachmentId: OpaqueIdSchema.optional(),
  partId: OpaqueIdSchema.optional(),
  maxBytes: z.number().int().min(1).max(MAX_ATTACHMENT_BYTES).default(DEFAULT_DOWNLOAD_BYTES),
}).strict().superRefine((value, context) => {
  if (value.attachmentId === undefined && value.partId === undefined) {
    context.addIssue({
      code: 'custom',
      message: 'Provide attachmentId, partId, or both.',
    });
  }
});

// Public operation inputs use the schema input type so callers may omit fields with defaults.
export type SearchMessagesInput = z.input<typeof SearchMessagesInputSchema>;
export type GetMessageInput = z.input<typeof GetMessageInputSchema>;
export type GetThreadInput = z.input<typeof GetThreadInputSchema>;
export type SendMessageInput = z.input<typeof SendMessageInputSchema>;
export type ReplyMessageInput = z.input<typeof ReplyMessageInputSchema>;
export type ForwardMessageInput = z.input<typeof ForwardMessageInputSchema>;
export type CreateDraftInput = z.input<typeof CreateDraftInputSchema>;
export type ListDraftsInput = z.input<typeof ListDraftsInputSchema>;
export type GetDraftInput = z.input<typeof GetDraftInputSchema>;
export type UpdateDraftInput = z.input<typeof UpdateDraftInputSchema>;
export type SendDraftInput = z.input<typeof SendDraftInputSchema>;
export type CreateLabelInput = z.input<typeof CreateLabelInputSchema>;
export type ModifyLabelsInput = z.input<typeof ModifyLabelsInputSchema>;
export type SetMessageStateInput = z.input<typeof SetMessageStateInputSchema>;
export type TrashMessageInput = z.input<typeof TrashMessageInputSchema>;
export type UntrashMessageInput = z.input<typeof UntrashMessageInputSchema>;
export type DownloadAttachmentInput = z.input<typeof DownloadAttachmentInputSchema>;
export type OutgoingAttachmentInput = z.input<typeof OutgoingAttachmentSchema>;
export type OutgoingAttachment = z.output<typeof OutgoingAttachmentSchema>;

function deduplicateAddresses(addresses: string[]): string[] {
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

function isCanonicalBase64(value: string): boolean {
  if (value.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(value)) {
    return false;
  }
  return Buffer.from(value, 'base64').toString('base64') === value;
}

function decodedBase64Bytes(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const padding = value.endsWith('==') ? 2 : value.endsWith('=') ? 1 : 0;
  return (value.length / 4) * 3 - padding;
}
