import {
  type CallToolResult,
  McpServer,
  type ServerContext,
  type ToolAnnotations,
} from '@modelcontextprotocol/server';

import type { GmailClientFactory } from '../gmail/client.js';
import {
  CreateDraftInputSchema,
  CreateLabelInputSchema,
  DownloadAttachmentInputSchema,
  ForwardMessageInputSchema,
  GetDraftInputSchema,
  GetMessageInputSchema,
  GetThreadInputSchema,
  ListDraftsInputSchema,
  ListLabelsInputSchema,
  ModifyLabelsInputSchema,
  ReplyMessageInputSchema,
  SearchMessagesInputSchema,
  SendDraftInputSchema,
  SendMessageInputSchema,
  SetMessageStateInputSchema,
  TrashMessageInputSchema,
  UntrashMessageInputSchema,
  UpdateDraftInputSchema,
} from '../gmail/schemas.js';
import type { GmailService } from '../gmail/service.js';
import { GmailServiceError } from '../gmail/types.js';
import type { Logger } from '../util/logger.js';
import {
  createStdioOAuthAuthorizationErrorResult,
  hasNegotiatedStdioOAuthExtension,
} from './stdio-oauth-extension.js';

const READ_ONLY: ToolAnnotations = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

const CREATE_EXTERNAL: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: true,
};

const UPDATE_EXTERNAL: ToolAnnotations = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: true,
  openWorldHint: true,
};

export interface RegisterGmailToolsOptions {
  principalId: string;
  gmail: GmailClientFactory;
  logger: Logger;
  stdioOAuthErrors?: boolean;
}

/** Register Gmail business operations only. Account authorization stays on the control plane. */
export function registerGmailTools(mcp: McpServer, options: RegisterGmailToolsOptions): void {
  mcp.registerTool(
    'gmail_search_messages',
    {
      title: 'Search Gmail messages',
      description: 'Search the connected Gmail account using Gmail search syntax and return message summaries.',
      inputSchema: SearchMessagesInputSchema,
      annotations: READ_ONLY,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.search(input)),
  );

  mcp.registerTool(
    'gmail_get_message',
    {
      title: 'Read a Gmail message',
      description: 'Read one Gmail message, including its safe text body and attachment metadata.',
      inputSchema: GetMessageInputSchema,
      annotations: READ_ONLY,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.getMessage(input)),
  );

  mcp.registerTool(
    'gmail_get_thread',
    {
      title: 'Read a Gmail thread',
      description: 'Read the messages in one Gmail conversation thread.',
      inputSchema: GetThreadInputSchema,
      annotations: READ_ONLY,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.getThread(input)),
  );

  mcp.registerTool(
    'gmail_send_message',
    {
      title: 'Send email',
      description: 'Send a new email from the connected Gmail account. Attachments must be supplied as base64.',
      inputSchema: SendMessageInputSchema,
      annotations: CREATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.send(input)),
  );

  mcp.registerTool(
    'gmail_reply_message',
    {
      title: 'Reply to email',
      description: 'Reply to an existing Gmail message, optionally replying to all original recipients.',
      inputSchema: ReplyMessageInputSchema,
      annotations: CREATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.reply(input)),
  );

  mcp.registerTool(
    'gmail_forward_message',
    {
      title: 'Forward email',
      description: 'Forward an existing Gmail message to new recipients.',
      inputSchema: ForwardMessageInputSchema,
      annotations: CREATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.forward(input)),
  );

  mcp.registerTool(
    'gmail_create_draft',
    {
      title: 'Create Gmail draft',
      description: 'Create an unsent Gmail draft.',
      inputSchema: CreateDraftInputSchema,
      annotations: CREATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.createDraft(input)),
  );

  mcp.registerTool(
    'gmail_list_drafts',
    {
      title: 'List Gmail drafts',
      description: 'List drafts in the connected Gmail account.',
      inputSchema: ListDraftsInputSchema,
      annotations: READ_ONLY,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.listDrafts(input)),
  );

  mcp.registerTool(
    'gmail_get_draft',
    {
      title: 'Read Gmail draft',
      description: 'Read one Gmail draft.',
      inputSchema: GetDraftInputSchema,
      annotations: READ_ONLY,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.getDraft(input)),
  );

  mcp.registerTool(
    'gmail_update_draft',
    {
      title: 'Update Gmail draft',
      description: 'Replace the content and recipients of an existing Gmail draft.',
      inputSchema: UpdateDraftInputSchema,
      annotations: UPDATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.updateDraft(input)),
  );

  mcp.registerTool(
    'gmail_send_draft',
    {
      title: 'Send Gmail draft',
      description: 'Send an existing Gmail draft.',
      inputSchema: SendDraftInputSchema,
      annotations: CREATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.sendDraft(input)),
  );

  mcp.registerTool(
    'gmail_list_labels',
    {
      title: 'List Gmail labels',
      description: 'List system and user labels in the connected Gmail account.',
      inputSchema: ListLabelsInputSchema,
      annotations: READ_ONLY,
    },
    (_input, context) => run(mcp, options, context, (gmail) => gmail.listLabels()),
  );

  mcp.registerTool(
    'gmail_create_label',
    {
      title: 'Create Gmail label',
      description: 'Create a user label in the connected Gmail account.',
      inputSchema: CreateLabelInputSchema,
      annotations: CREATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.createLabel(input)),
  );

  mcp.registerTool(
    'gmail_modify_labels',
    {
      title: 'Modify Gmail labels',
      description: 'Add or remove labels on one Gmail message or thread.',
      inputSchema: ModifyLabelsInputSchema,
      annotations: UPDATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.modifyLabels(input)),
  );

  mcp.registerTool(
    'gmail_set_message_state',
    {
      title: 'Set Gmail message state',
      description: 'Mark a Gmail message read, starred, important, or archived.',
      inputSchema: SetMessageStateInputSchema,
      annotations: UPDATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.setState(input)),
  );

  mcp.registerTool(
    'gmail_trash_message',
    {
      title: 'Move Gmail message to trash',
      description: 'Move a Gmail message to Trash. This does not permanently delete it.',
      inputSchema: TrashMessageInputSchema,
      annotations: UPDATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.trash(input)),
  );

  mcp.registerTool(
    'gmail_untrash_message',
    {
      title: 'Restore Gmail message from trash',
      description: 'Restore a Gmail message from Trash.',
      inputSchema: UntrashMessageInputSchema,
      annotations: UPDATE_EXTERNAL,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.untrash(input)),
  );

  mcp.registerTool(
    'gmail_download_attachment',
    {
      title: 'Download Gmail attachment',
      description: 'Download one bounded-size Gmail attachment and return canonical base64 data.',
      inputSchema: DownloadAttachmentInputSchema,
      annotations: READ_ONLY,
    },
    (input, context) => run(mcp, options, context, (gmail) => gmail.downloadAttachment(input)),
  );
}

async function run<T>(
  mcp: McpServer,
  options: RegisterGmailToolsOptions,
  context: ServerContext,
  operation: (gmail: GmailService) => Promise<T>,
): Promise<CallToolResult> {
  try {
    const value = await options.gmail.run(options.principalId, context.mcpReq.signal, operation);
    return {
      ttlMs: 0, cacheScope: 'private',
      content: [{ type: 'text', text: JSON.stringify(value, null, 2) }],
      structuredContent: { result: value },
    };
  } catch (error) {
    if (error instanceof GmailServiceError) {
      if (
        error.code === 'authorization_required'
        && options.stdioOAuthErrors === true
        && hasNegotiatedStdioOAuthExtension(mcp.server, context)
      ) {
        return createStdioOAuthAuthorizationErrorResult();
      }
      const body = { error: { code: error.code, message: error.message } };
      return {
        ttlMs: 0, cacheScope: 'private',
        isError: true,
        content: [{ type: 'text', text: JSON.stringify(body) }],
        structuredContent: body,
      };
    }

    options.logger.error('Unhandled Gmail tool failure.', {
      principalId: options.principalId,
      error: error instanceof Error ? error.message : String(error),
    });
    const body = {
      error: {
        code: 'internal_error',
        message: 'The Gmail operation could not be completed.',
      },
    };
    return {
      ttlMs: 0, cacheScope: 'private',
      isError: true,
      content: [{ type: 'text', text: JSON.stringify(body) }],
      structuredContent: body,
    };
  }
}
