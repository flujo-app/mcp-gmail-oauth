import { McpServer, type McpRequestContext } from '@modelcontextprotocol/server';

import type { LocalOAuthCoordinator } from '../auth/local-oauth-coordinator.js';
import type { GmailClientFactory } from '../gmail/client.js';
import type { SqliteStore } from '../storage/sqlite-store.js';
import type { Logger } from '../util/logger.js';
import { registerGmailTools } from './register-gmail-tools.js';
import { registerStdioOAuthExtension } from './stdio-oauth-extension.js';

export const SERVER_NAME = 'mcp-gmail-oauth';
export const SERVER_VERSION = '0.1.0';

export interface GmailMcpServerOptions {
  principalId: string;
  gmail: GmailClientFactory;
  logger: Logger;
  stdioOAuth?: {
    era: McpRequestContext['era'];
    store: Pick<SqliteStore, 'getGmailConnection'>;
    coordinator: LocalOAuthCoordinator;
    googleClientId: string;
    requestStateKey: Uint8Array;
  };
}

export function createGmailMcpServer(options: GmailMcpServerOptions): McpServer {
  const mcp = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });
  registerGmailTools(mcp, {
    principalId: options.principalId,
    gmail: options.gmail,
    logger: options.logger,
    stdioOAuthErrors: options.stdioOAuth !== undefined,
  });

  if (options.stdioOAuth !== undefined) {
    registerStdioOAuthExtension(mcp, {
      era: options.stdioOAuth.era,
      store: options.stdioOAuth.store,
      coordinator: options.stdioOAuth.coordinator,
      principalId: options.principalId,
      googleClientId: options.stdioOAuth.googleClientId,
      requestStateKey: options.stdioOAuth.requestStateKey,
    });
  }
  return mcp;
}

export function principalIdFromRequestContext(context: McpRequestContext): string {
  const value = context.authInfo?.extra?.['principalId'];
  if (typeof value !== 'string' || value === '') {
    throw new Error('The authenticated MCP request is missing its principal binding.');
  }
  return value;
}
