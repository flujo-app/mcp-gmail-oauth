import {
  type JSONRPCMessage,
  type MessageExtraInfo,
  McpServer,
  type Transport,
  type TransportSendOptions,
} from '@modelcontextprotocol/server';
import { serveStdio, type StdioServerHandle } from '@modelcontextprotocol/server/stdio';
import { describe, expect, it, vi } from 'vitest';

import type { GmailClientFactory } from '../../src/gmail/client.js';
import { GmailServiceError } from '../../src/gmail/types.js';
import { registerGmailTools } from '../../src/mcp/register-gmail-tools.js';
import {
  GMAIL_AUTHORIZATION_ID,
  STDIO_OAUTH_EXTENSION_ID,
  STDIO_OAUTH_EXTENSION_VERSION,
  StdioOAuthMrtrTransport,
  registerStdioOAuthExtension,
} from '../../src/mcp/stdio-oauth-extension.js';
import { Logger } from '../../src/util/logger.js';

const INTERNAL_ERROR_MARKER = `${STDIO_OAUTH_EXTENSION_ID}/internal-authorization-error`;
const TOOL_NAME = 'gmail_list_labels';

class RecordingTransport implements Transport {
  public readonly sent: JSONRPCMessage[] = [];
  public onclose?: () => void;
  public onerror?: (error: Error) => void;
  public onmessage?: <T extends JSONRPCMessage>(message: T, extra?: MessageExtraInfo) => void;

  public async start(): Promise<void> {}

  public async close(): Promise<void> {
    this.onclose?.();
  }

  public async send(message: JSONRPCMessage, _options?: TransportSendOptions): Promise<void> {
    this.sent.push(message);
  }

  public receive(message: JSONRPCMessage): void {
    this.onmessage?.(message);
  }
}

describe('stdio OAuth tool authorization errors on the wire', () => {
  it.each([
    { era: 'legacy' as const, callId: 11 },
    { era: 'modern' as const, callId: 21 },
  ])('returns the exact namespaced JSON-RPC error to a negotiated $era client', async ({ era, callId }) => {
    const inner = new RecordingTransport();
    const gmail = authorizationRequiredFactory();
    const handle = createServer(inner, gmail.factory);

    try {
      if (era === 'legacy') {
        await initializeLegacy(inner, negotiatedCapabilities());
        inner.receive({ jsonrpc: '2.0', method: 'notifications/initialized' });
        inner.receive(toolCall(callId));
      } else {
        const envelope = modernEnvelope(negotiatedCapabilities());
        await discoverModern(inner, envelope);
        inner.receive(toolCall(callId, envelope));
      }

      await waitForResponse(inner, callId);

      const response = responseById(inner, callId);
      expect(response).toEqual({
        jsonrpc: '2.0',
        id: callId,
        error: {
          code: -32_042,
          message: 'Google Workspace authorization expired',
          data: {
            [STDIO_OAUTH_EXTENSION_ID]: {
              authorizationId: GMAIL_AUTHORIZATION_ID,
              state: 'authorization_required',
              message: 'Sign in to Google Workspace again.',
            },
          },
        },
      });
      expect(JSON.stringify(response)).not.toContain(INTERNAL_ERROR_MARKER);
      expect(gmail.create).toHaveBeenCalledOnce();
    } finally {
      await handle.close();
    }
  });

  it('leaves an unnegotiated authorization failure as an ordinary tool error result', async () => {
    const inner = new RecordingTransport();
    const gmail = authorizationRequiredFactory();
    const handle = createServer(inner, gmail.factory);
    const callId = 31;

    try {
      const envelope = modernEnvelope({});
      await discoverModern(inner, envelope);
      inner.receive(toolCall(callId, envelope));
      await waitForResponse(inner, callId);

      const response = responseById(inner, callId);
      expect(response).toMatchObject({
        jsonrpc: '2.0',
        id: callId,
        result: {
          isError: true,
          structuredContent: {
            error: {
              code: 'authorization_required',
              message: 'The Google authorization is no longer valid.',
            },
          },
        },
      });
      expect(response !== undefined && 'error' in response).toBe(false);
      expect(JSON.stringify(response)).not.toContain(INTERNAL_ERROR_MARKER);
      expect(gmail.create).toHaveBeenCalledOnce();
    } finally {
      await handle.close();
    }
  });
});

function createServer(inner: RecordingTransport, gmail: GmailClientFactory): StdioServerHandle {
  return serveStdio(({ era }) => {
    const mcp = new McpServer({ name: 'stdio-auth-error-test', version: '0.1.0' });
    registerGmailTools(mcp, {
      principalId: 'local-principal',
      gmail,
      logger: new Logger('error'),
      stdioOAuthErrors: true,
    });
    registerStdioOAuthExtension(mcp, {
      era,
      store: { getGmailConnection: () => undefined },
      coordinator: {
        start: async () => ({
          attemptId: 'unused-attempt',
          authorizationUrl: new URL('https://accounts.google.com/o/oauth2/v2/auth'),
          expiresAt: Date.now() + 60_000,
          completion: new Promise<never>(() => undefined),
        }),
        isPending: () => false,
        getPending: () => undefined,
        cancel: async () => undefined,
      },
      principalId: 'local-principal',
      googleClientId: 'desktop-client',
      requestStateKey: new Uint8Array(32).fill(9),
    });
    return mcp;
  }, { transport: new StdioOAuthMrtrTransport(inner) });
}

function authorizationRequiredFactory(): {
  factory: GmailClientFactory;
  create: ReturnType<typeof vi.fn>;
} {
  const create = vi.fn(() => {
    throw new GmailServiceError(
      'authorization_required',
      'The Google authorization is no longer valid.',
    );
  });
  return {
    factory: { create, run: async () => create() } as unknown as GmailClientFactory,
    create,
  };
}

async function initializeLegacy(
  inner: RecordingTransport,
  capabilities: Record<string, unknown>,
): Promise<void> {
  inner.receive({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-11-25',
      capabilities,
      clientInfo: { name: 'legacy-test-client', version: '1.0.0' },
    },
  });
  await waitForResponse(inner, 1);
}

async function discoverModern(
  inner: RecordingTransport,
  envelope: Record<string, unknown>,
): Promise<void> {
  inner.receive({
    jsonrpc: '2.0',
    id: 2,
    method: 'server/discover',
    params: { _meta: envelope },
  });
  await waitForResponse(inner, 2);
}

function toolCall(id: number, envelope?: Record<string, unknown>): JSONRPCMessage {
  return {
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: {
      name: TOOL_NAME,
      arguments: {},
      ...(envelope === undefined ? {} : { _meta: envelope }),
    },
  };
}

function negotiatedCapabilities(): Record<string, unknown> {
  return {
    extensions: {
      [STDIO_OAUTH_EXTENSION_ID]: {
        version: STDIO_OAUTH_EXTENSION_VERSION,
        urlElicitation: true,
      },
    },
    elicitation: { url: {} },
  };
}

function modernEnvelope(capabilities: Record<string, unknown>): Record<string, unknown> {
  return {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientInfo': { name: 'modern-test-client', version: '1.0.0' },
    'io.modelcontextprotocol/clientCapabilities': capabilities,
  };
}

async function waitForResponse(inner: RecordingTransport, id: string | number): Promise<void> {
  await vi.waitFor(() => expect(responseById(inner, id)).toBeDefined());
}

function responseById(inner: RecordingTransport, id: string | number): JSONRPCMessage | undefined {
  return inner.sent.find((message) => 'id' in message && message.id === id);
}

it.each(['capacity', 'duplicate', 'oversized'])('closes the stdio adapter on %s request IDs', async (kind) => {
  const inner = new RecordingTransport();
  const wrapper = new StdioOAuthMrtrTransport(inner);
  const closed = vi.fn();
  const error = vi.fn();
  const received = vi.fn();
  wrapper.onclose = closed;
  wrapper.onerror = error;
  wrapper.onmessage = received;
  await wrapper.start();
  if (kind === 'capacity') {
    for (let id = 0; id < 129; id++) inner.receive({jsonrpc:'2.0',id,method:'ping'});
    expect(received).toHaveBeenCalledTimes(128);
  } else if (kind === 'duplicate') {
    inner.receive({jsonrpc:'2.0',id:1,method:'ping'});
    inner.receive({jsonrpc:'2.0',id:1,method:'tools/list'});
    expect(received).toHaveBeenCalledOnce();
  } else {
    inner.receive({jsonrpc:'2.0',id:'x'.repeat(257),method:'ping'});
    expect(received).not.toHaveBeenCalled();
  }
  expect(error).toHaveBeenCalledOnce();
  expect(closed).toHaveBeenCalledOnce();
});
