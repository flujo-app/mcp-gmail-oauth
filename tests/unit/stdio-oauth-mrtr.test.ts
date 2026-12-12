import {
  isJSONRPCRequest,
  isJSONRPCResultResponse,
  type JSONRPCMessage,
  type MessageExtraInfo,
  type Transport,
  type TransportSendOptions,
} from '@modelcontextprotocol/server';
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import {
  STDIO_OAUTH_START_METHOD,
  STDIO_OAUTH_STATUS_METHOD,
  STDIO_OAUTH_EXTENSION_ID,
  STDIO_OAUTH_EXTENSION_VERSION,
  StdioOAuthMrtrTransport,
  createStdioOAuthAuthorizationErrorResult,
  registerStdioOAuthExtension,
} from '../../src/mcp/stdio-oauth-extension.js';
import type { GmailConnection } from '../../src/storage/types.js';

const MARKER = 'co.com.flujo/mcp-stdio-oauth/internal-mrtr-result';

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

describe('StdioOAuthMrtrTransport', () => {
  it('rewrites a tracked Gmail authorization failure into the namespaced protocol error', async () => {
    const inner = new RecordingTransport();
    const transport = new StdioOAuthMrtrTransport(inner);
    transport.onmessage = () => undefined;
    await transport.start();
    inner.receive({
      jsonrpc: '2.0',
      id: 'revoked',
      method: 'tools/call',
      params: { name: 'gmail_search_messages', arguments: {} },
    });

    await transport.send({
      jsonrpc: '2.0',
      id: 'revoked',
      result: {
        resultType: 'complete',
        ...createStdioOAuthAuthorizationErrorResult(),
      },
    });

    expect(inner.sent).toEqual([{
      jsonrpc: '2.0',
      id: 'revoked',
      error: {
        code: -32_042,
        message: 'Google Workspace authorization expired',
        data: {
          'co.com.flujo/mcp-stdio-oauth': {
            authorizationId: 'google-workspace',
            state: 'authorization_required',
            message: 'Sign in to Google Workspace again.',
          },
        },
      },
    }]);
    expect(JSON.stringify(inner.sent)).not.toContain('internal-authorization-error');
  });

  it('does not rewrite an authorization marker on an unrelated method', async () => {
    const inner = new RecordingTransport();
    const transport = new StdioOAuthMrtrTransport(inner);
    transport.onmessage = () => undefined;
    await transport.start();
    inner.receive({ jsonrpc: '2.0', id: 'other-error', method: 'example/other', params: {} });
    const response = {
      jsonrpc: '2.0' as const,
      id: 'other-error',
      result: createStdioOAuthAuthorizationErrorResult(),
    };

    await transport.send(response);

    expect(inner.sent).toEqual([response]);
  });

  it('rewrites only a tracked extension start marker into input_required', async () => {
    const inner = new RecordingTransport();
    const transport = new StdioOAuthMrtrTransport(inner);
    transport.onmessage = () => undefined;
    await transport.start();
    inner.receive({
      jsonrpc: '2.0',
      id: 7,
      method: STDIO_OAUTH_START_METHOD,
      params: { authorizationId: 'google-workspace' },
    });

    await transport.send({
      jsonrpc: '2.0',
      id: 7,
      result: {
        resultType: 'complete',
        _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'test', version: '1' } },
        [MARKER]: {
          resultType: 'input_required',
          inputRequests: {
            google: {
              method: 'elicitation/create',
              params: { mode: 'url', message: 'Connect', url: 'https://example.com/connect' },
            },
          },
          requestState: 'signed-state',
        },
      },
    });

    expect(inner.sent).toEqual([{
      jsonrpc: '2.0',
      id: 7,
      result: {
        resultType: 'input_required',
        _meta: { 'io.modelcontextprotocol/serverInfo': { name: 'test', version: '1' } },
        inputRequests: {
          google: {
            method: 'elicitation/create',
            params: { mode: 'url', message: 'Connect', url: 'https://example.com/connect' },
          },
        },
        requestState: 'signed-state',
      },
    }]);
  });

  it('does not rewrite the same marker on an unrelated method', async () => {
    const inner = new RecordingTransport();
    const transport = new StdioOAuthMrtrTransport(inner);
    transport.onmessage = () => undefined;
    await transport.start();
    inner.receive({ jsonrpc: '2.0', id: 'other', method: 'example/other', params: {} });
    const response = {
      jsonrpc: '2.0' as const,
      id: 'other',
      result: { resultType: 'complete', [MARKER]: { resultType: 'input_required' } },
    };
    await transport.send(response);
    expect(inner.sent).toEqual([response]);
  });

  it('carries the custom start method through the SDK modern codec as MRTR', async () => {
    const inner = new RecordingTransport();
    const transport = new StdioOAuthMrtrTransport(inner);
    const start = vi.fn(async () => ({
      attemptId: 'attempt-1',
      authorizationUrl: new URL('https://accounts.google.com/o/oauth2/v2/auth?state=redacted'),
      expiresAt: Date.now() + 60_000,
      completion: new Promise<never>(() => undefined),
    }));
    const capabilities = {
      extensions: {
        [STDIO_OAUTH_EXTENSION_ID]: {
          version: STDIO_OAUTH_EXTENSION_VERSION,
          urlElicitation: true,
        },
      },
      elicitation: { url: {} },
    };
    const handle = serveStdio(({ era }) => {
      const mcp = new McpServer({ name: 'test-gmail', version: '0.1.0' });
      mcp.registerTool('gmail_test', { inputSchema: z.object({}) }, async () => ({
        content: [{ type: 'text', text: 'ok' }],
      }));
      registerStdioOAuthExtension(mcp, {
        era,
        store: { getGmailConnection: () => undefined },
        coordinator: {
          start,
          isPending: () => false,
          getPending: () => undefined,
          cancel: async () => undefined,
        },
        principalId: 'local-principal',
        googleClientId: 'desktop-client',
        requestStateKey: new Uint8Array(32).fill(7),
      });
      return mcp;
    }, { transport });

    const envelope = {
      'io.modelcontextprotocol/protocolVersion': '2026-07-28',
      'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1.0.0' },
      'io.modelcontextprotocol/clientCapabilities': capabilities,
    };
    inner.receive({
      jsonrpc: '2.0',
      id: 1,
      method: 'server/discover',
      params: { _meta: envelope },
    });
    await vi.waitFor(() => expect(inner.sent.some((message) => 'id' in message && message.id === 1)).toBe(true));
    inner.receive({
      jsonrpc: '2.0',
      id: 2,
      method: STDIO_OAUTH_START_METHOD,
      params: {
        authorizationId: 'google-workspace',
        _meta: envelope,
      },
    });
    await vi.waitFor(() => expect(inner.sent.some((message) => 'id' in message && message.id === 2)).toBe(true));

    const response = inner.sent.find((message) => 'id' in message && message.id === 2);
    expect(response !== undefined && 'error' in response ? response.error : undefined).toBeUndefined();
    expect(response).toMatchObject({
      jsonrpc: '2.0',
      id: 2,
      result: {
        resultType: 'input_required',
        inputRequests: {
          'google-authorization': {
            method: 'elicitation/create',
            params: {
              mode: 'url',
              message: 'Open Google to connect your Gmail account.',
            },
          },
        },
      },
    });
    expect(JSON.stringify(response)).not.toContain(MARKER);

    if (!isJSONRPCResultResponse(response) || !isRecord(response.result)) {
      throw new Error('Expected a modern result response.');
    }
    const requestState = response.result['requestState'];
    if (typeof requestState !== 'string') {
      throw new Error('Expected a signed requestState.');
    }
    inner.receive({
      jsonrpc: '2.0',
      id: 4,
      method: STDIO_OAUTH_START_METHOD,
      params: {
        authorizationId: 'google-workspace',
        requestState: `${requestState}tampered`,
        inputResponses: {
          'google-authorization': { action: 'accept' },
        },
        _meta: envelope,
      },
    });
    await vi.waitFor(() => expect(inner.sent.some((message) => 'id' in message && message.id === 4)).toBe(true));
    expect(inner.sent.find((message) => 'id' in message && message.id === 4)).toMatchObject({
      error: {
        code: -32_602,
        message: 'Invalid or expired requestState',
      },
    });
    expect(start).toHaveBeenCalledTimes(1);

    inner.receive({
      jsonrpc: '2.0',
      id: 5,
      method: STDIO_OAUTH_START_METHOD,
      params: {
        authorizationId: 'google-workspace',
        inputResponses: {
          'google-authorization': { action: 'accept' },
        },
        _meta: envelope,
      },
    });
    await waitForResponse(inner, 5);
    expect(responseById(inner, 5)).toMatchObject({
      error: { code: -32_602, message: 'Invalid or expired requestState' },
    });
    expect(start).toHaveBeenCalledTimes(1);

    inner.receive({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/list',
      params: { _meta: envelope },
    });
    await vi.waitFor(() => expect(inner.sent.some((message) => 'id' in message && message.id === 3)).toBe(true));
    expect(inner.sent.find((message) => 'id' in message && message.id === 3)).toMatchObject({
      result: { tools: [{ name: 'gmail_test' }] },
    });
    await handle.close();
  });

  it('rejects unnegotiated control-plane methods without starting authorization', async () => {
    const inner = new RecordingTransport();
    const start = vi.fn(async () => pendingAuthorization());
    const handle = createTestServer(inner, start);
    const envelope = modernEnvelope({});

    inner.receive({
      jsonrpc: '2.0',
      id: 1,
      method: 'server/discover',
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 1);
    inner.receive({
      jsonrpc: '2.0',
      id: 2,
      method: STDIO_OAUTH_STATUS_METHOD,
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 2);

    expect(responseById(inner, 2)).toMatchObject({
      error: { code: -32_601 },
    });
    expect(start).not.toHaveBeenCalled();
    await handle.close();
  });

  it.each([
    {
      name: 'the wrong extension version',
      capabilities: {
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: { version: '0.2', urlElicitation: true },
        },
        elicitation: { url: {} },
      },
      expectedCode: -32_601,
    },
    {
      name: 'urlElicitation: false',
      capabilities: {
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: {
            version: STDIO_OAUTH_EXTENSION_VERSION,
            urlElicitation: false,
          },
        },
        elicitation: { url: {} },
      },
      expectedCode: -32_601,
    },
    {
      name: 'a missing elicitation.url capability',
      capabilities: {
        extensions: {
          [STDIO_OAUTH_EXTENSION_ID]: {
            version: STDIO_OAUTH_EXTENSION_VERSION,
            urlElicitation: true,
          },
        },
        elicitation: {},
      },
      expectedCode: -32_600,
    },
  ])('rejects start when negotiation has $name', async ({ capabilities, expectedCode }) => {
    const inner = new RecordingTransport();
    const start = vi.fn(async () => pendingAuthorization());
    const handle = createTestServer(inner, start);
    const envelope = modernEnvelope(capabilities);

    inner.receive({
      jsonrpc: '2.0',
      id: 1,
      method: 'server/discover',
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 1);
    inner.receive({
      jsonrpc: '2.0',
      id: 2,
      method: STDIO_OAUTH_START_METHOD,
      params: { authorizationId: 'google-workspace', _meta: envelope },
    });
    await waitForResponse(inner, 2);

    expect(responseById(inner, 2)).toMatchObject({ error: { code: expectedCode } });
    expect(start).not.toHaveBeenCalled();
    await handle.close();
  });

  it('rejects an unknown authorizationId as Invalid Params without starting authorization', async () => {
    const inner = new RecordingTransport();
    const start = vi.fn(async () => pendingAuthorization());
    const handle = createTestServer(inner, start);
    const envelope = modernEnvelope(negotiatedCapabilities());

    inner.receive({
      jsonrpc: '2.0',
      id: 1,
      method: 'server/discover',
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 1);
    inner.receive({
      jsonrpc: '2.0',
      id: 2,
      method: STDIO_OAUTH_START_METHOD,
      params: { authorizationId: 'unknown-authorization', _meta: envelope },
    });
    await waitForResponse(inner, 2);

    expect(responseById(inner, 2)).toMatchObject({
      error: {
        code: -32_602,
        message: 'Unknown authorizationId: unknown-authorization',
      },
    });
    expect(start).not.toHaveBeenCalled();
    await handle.close();
  });

  it('returns ready without starting authorization or eliciting input', async () => {
    const inner = new RecordingTransport();
    const start = vi.fn(async () => pendingAuthorization());
    const handle = createTestServer(inner, start, {
      getGmailConnection: () => readyConnection(),
    });
    const envelope = modernEnvelope(negotiatedCapabilities());

    inner.receive({
      jsonrpc: '2.0',
      id: 1,
      method: 'server/discover',
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 1);
    inner.receive({
      jsonrpc: '2.0',
      id: 2,
      method: STDIO_OAUTH_START_METHOD,
      params: { authorizationId: 'google-workspace', _meta: envelope },
    });
    await waitForResponse(inner, 2);

    expect(responseById(inner, 2)).toMatchObject({
      result: {
        authorizationId: 'google-workspace',
        state: 'ready',
      },
    });
    expect(responseById(inner, 2)).not.toMatchObject({
      result: { resultType: 'input_required' },
    });
    expect(inner.sent.some((message) => (
      isJSONRPCRequest(message) && message.method === 'elicitation/create'
    ))).toBe(false);
    expect(start).not.toHaveBeenCalled();
    await handle.close();
  });

  it.each(['decline', 'cancel'] as const)(
    'preserves modern requestState across retries and terminates it on %s',
    async (action) => {
      const inner = new RecordingTransport();
      let pending: ReturnType<typeof pendingAuthorization> | undefined = pendingAuthorization();
      const start = vi.fn(async () => {
        if (pending === undefined) {
          throw new Error('Authorization was already cancelled.');
        }
        return pending;
      });
      const cancel = vi.fn(async () => {
        pending = undefined;
      });
      const handle = createTestServer(inner, start, {
        getPending: () => pending,
        isPending: () => pending !== undefined,
        cancel,
      });
      const envelope = modernEnvelope(negotiatedCapabilities());

      inner.receive({
        jsonrpc: '2.0',
        id: 1,
        method: 'server/discover',
        params: { _meta: envelope },
      });
      await waitForResponse(inner, 1);
      inner.receive({
        jsonrpc: '2.0',
        id: 2,
        method: STDIO_OAUTH_START_METHOD,
        params: { authorizationId: 'google-workspace', _meta: envelope },
      });
      await waitForResponse(inner, 2);
      const requestState = requestStateById(inner, 2);

      inner.receive({
        jsonrpc: '2.0',
        id: 3,
        method: STDIO_OAUTH_START_METHOD,
        params: {
          authorizationId: 'google-workspace',
          requestState,
          _meta: envelope,
        },
      });
      await waitForResponse(inner, 3);
      expect(responseById(inner, 3)).toMatchObject({
        result: { resultType: 'input_required', requestState },
      });
      expect(start).toHaveBeenCalledTimes(1);

      inner.receive({
        jsonrpc: '2.0',
        id: 4,
        method: STDIO_OAUTH_START_METHOD,
        params: {
          authorizationId: 'google-workspace',
          requestState,
          inputResponses: {
            'google-authorization': { action },
          },
          _meta: envelope,
        },
      });
      await waitForResponse(inner, 4);
      expect(responseById(inner, 4)).toMatchObject({
        result: {
          authorizationId: 'google-workspace',
          state: 'authorization_required',
          message: action === 'decline'
            ? 'Google authorization was declined.'
            : 'Google authorization was cancelled.',
        },
      });
      expect(cancel).toHaveBeenCalledTimes(1);

      inner.receive({
        jsonrpc: '2.0',
        id: 5,
        method: STDIO_OAUTH_START_METHOD,
        params: {
          authorizationId: 'google-workspace',
          requestState,
          inputResponses: {
            'google-authorization': { action },
          },
          _meta: envelope,
        },
      });
      await waitForResponse(inner, 5);
      expect(responseById(inner, 5)).toMatchObject({
        error: { code: -32_602, message: 'Invalid or expired requestState' },
      });
      expect(cancel).toHaveBeenCalledTimes(1);
      await handle.close();
    },
  );

  it('reports negotiated authorization status without triggering a login', async () => {
    const inner = new RecordingTransport();
    const start = vi.fn(async () => pendingAuthorization());
    const handle = createTestServer(inner, start);
    const envelope = modernEnvelope(negotiatedCapabilities());

    inner.receive({
      jsonrpc: '2.0',
      id: 1,
      method: 'server/discover',
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 1);
    inner.receive({
      jsonrpc: '2.0',
      id: 2,
      method: STDIO_OAUTH_STATUS_METHOD,
      params: { _meta: envelope },
    });
    await waitForResponse(inner, 2);

    expect(responseById(inner, 2)).toMatchObject({
      result: {
        authorizations: [{
          id: 'google-workspace',
          state: 'authorization_required',
        }],
      },
    });
    expect(start).not.toHaveBeenCalled();
    await handle.close();
  });

  it('keeps legacy start in the control plane and uses URL elicitation', async () => {
    const inner = new RecordingTransport();
    const start = vi.fn(async () => pendingAuthorization());
    const handle = createTestServer(inner, start);
    const capabilities = negotiatedCapabilities();

    inner.receive({
      jsonrpc: '2.0',
      id: 10,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities,
        clientInfo: { name: 'legacy-test-client', version: '1.0.0' },
      },
    });
    await waitForResponse(inner, 10);
    inner.receive({ jsonrpc: '2.0', method: 'notifications/initialized' });
    inner.receive({
      jsonrpc: '2.0',
      id: 11,
      method: STDIO_OAUTH_START_METHOD,
      params: { authorizationId: 'google-workspace' },
    });
    await vi.waitFor(() => expect(inner.sent.some((message) => (
      isJSONRPCRequest(message) && message.method === 'elicitation/create'
    ))).toBe(true));
    const elicitation = inner.sent.find((message) => (
      isJSONRPCRequest(message) && message.method === 'elicitation/create'
    ));
    if (!isJSONRPCRequest(elicitation)) {
      throw new Error('Expected a URL elicitation request.');
    }
    expect(elicitation).toMatchObject({
      method: 'elicitation/create',
      params: {
        mode: 'url',
        message: 'Open Google to connect your Gmail account.',
        elicitationId: 'attempt-1',
      },
    });
    expect(elicitation.params?.['elicitationId']).toEqual(expect.any(String));
    expect(elicitation.params?.['elicitationId']).not.toHaveLength(0);
    inner.receive({
      jsonrpc: '2.0',
      id: elicitation.id,
      result: { action: 'accept' },
    });
    await waitForResponse(inner, 11);

    expect(responseById(inner, 11)).toMatchObject({
      result: {
        authorizationId: 'google-workspace',
        state: 'authorization_pending',
      },
    });
    expect(start).toHaveBeenCalledTimes(1);
    await handle.close();
  });
});

function createTestServer(
  inner: RecordingTransport,
  start: () => Promise<ReturnType<typeof pendingAuthorization>>,
  overrides: TestServerOverrides = {},
): ReturnType<typeof serveStdio> {
  return serveStdio(({ era }) => {
    const mcp = new McpServer({ name: 'test-gmail', version: '0.1.0' });
    mcp.registerTool('gmail_test', { inputSchema: z.object({}) }, async () => ({
      content: [{ type: 'text', text: 'ok' }],
    }));
    registerStdioOAuthExtension(mcp, {
      era,
      store: { getGmailConnection: overrides.getGmailConnection ?? (() => undefined) },
      coordinator: {
        start,
        isPending: overrides.isPending ?? (() => false),
        getPending: overrides.getPending ?? (() => undefined),
        cancel: overrides.cancel ?? (async () => undefined),
      },
      principalId: 'local-principal',
      googleClientId: 'desktop-client',
      requestStateKey: new Uint8Array(32).fill(7),
    });
    return mcp;
  }, { transport: new StdioOAuthMrtrTransport(inner) });
}

interface TestServerOverrides {
  getGmailConnection?: () => GmailConnection | undefined;
  isPending?: () => boolean;
  getPending?: () => ReturnType<typeof pendingAuthorization> | undefined;
  cancel?: () => Promise<void>;
}

function pendingAuthorization() {
  return {
    attemptId: 'attempt-1',
    authorizationUrl: new URL('https://accounts.google.com/o/oauth2/v2/auth?state=redacted'),
    expiresAt: Date.now() + 60_000,
    completion: new Promise<never>(() => undefined),
  };
}

function readyConnection(): GmailConnection {
  const now = Date.now();
  return {
    connectionId: 'fixture-generation',
    principalId: 'local-principal',
    googleClientId: 'desktop-client',
    googleSubject: 'google-subject',
    email: 'user@example.com',
    scopes: ['https://www.googleapis.com/auth/gmail.modify'],
    tokens: { accessToken: 'redacted' },
    createdAt: now,
    updatedAt: now,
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
    'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1.0.0' },
    'io.modelcontextprotocol/clientCapabilities': capabilities,
  };
}

async function waitForResponse(inner: RecordingTransport, id: string | number): Promise<void> {
  await vi.waitFor(() => expect(inner.sent.some((message) => 'id' in message && message.id === id)).toBe(true));
}

function responseById(inner: RecordingTransport, id: string | number): JSONRPCMessage | undefined {
  return inner.sent.find((message) => 'id' in message && message.id === id);
}

function requestStateById(inner: RecordingTransport, id: string | number): string {
  const response = responseById(inner, id);
  if (!isJSONRPCResultResponse(response) || !isRecord(response.result)) {
    throw new Error(`Expected a result response for request ${String(id)}.`);
  }
  const requestState = response.result['requestState'];
  if (typeof requestState !== 'string' || requestState.length === 0) {
    throw new Error(`Expected a non-empty requestState for request ${String(id)}.`);
  }
  return requestState;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
