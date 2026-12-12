import { createServer, type Server } from 'node:http';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { GoogleOAuthBroker } from '../../src/auth/google-oauth.js';
import type { AppConfig } from '../../src/config/config.js';
import type { GoogleClientConfig } from '../../src/config/google-client.js';
import { GmailClientFactory } from '../../src/gmail/client.js';
import type { GmailService } from '../../src/gmail/service.js';
import { createHttpApp } from '../../src/http-app.js';
import { SqliteStore } from '../../src/storage/sqlite-store.js';
import { Logger } from '../../src/util/logger.js';

const servers: Server[] = [];

afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => {
    server.close(() => resolve());
  })));
});

describe('HTTP MCP application', () => {
  it('forwards the bearer principal and lists Gmail operations without an auth tool', async () => {
    const store = new SqliteStore(':memory:', new Uint8Array(32).fill(19));
    const logger = new Logger('error');
    const googleClient: GoogleClientConfig = {
      kind: 'web',
      clientId: 'google-web-client',
      clientSecret: 'test-only-secret',
      authorizationEndpoint: 'https://accounts.google.test/authorize',
      tokenEndpoint: 'https://oauth2.google.test/token',
      redirectUris: ['http://127.0.0.1:4444/oauth/google/callback'],
    };
    const principal = store.upsertPrincipal({
      issuer: 'https://accounts.google.com',
      subject: 'subject-a',
      email: 'person@example.test',
    });
    const secondPrincipal = store.upsertPrincipal({
      issuer: 'https://accounts.google.com',
      subject: 'subject-b',
      email: 'second@example.test',
    });
    store.saveOAuthClient({
      clientId: 'mcp-client',
      redirectUris: ['http://127.0.0.1:9876/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      tokenEndpointAuthMethod: 'none',
      registrationSource: 'dynamic',
      trustLevel: 'unverified',
      lastUsedAt: Date.now(),
      createdAt: Date.now(),
    });
    store.saveAccessToken('access-token', {
      clientId: 'mcp-client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'http://127.0.0.1:4444/mcp',
      expiresAt: Date.now() + 60_000,
    });
    store.saveAccessToken('second-access-token', {
      clientId: 'mcp-client',
      principalId: secondPrincipal.id,
      scope: 'mcp',
      resource: 'http://127.0.0.1:4444/mcp',
      expiresAt: Date.now() + 60_000,
    });
    const config: AppConfig & { publicBaseUrl: URL } = {
      transport: 'http',
      databasePath: ':memory:',
      googleClientPath: 'unused.json',
      localUserId: 'local',
      listenHost: '127.0.0.1',
      listenPort: 0,
      publicBaseUrl: new URL('http://127.0.0.1:4444'),
      allowInsecureHttp: true,
      oauthRateLimitPerMinute: 120,
      oauthGlobalRateLimitPerMinute: 10_000,
      oauthDcrRateLimitPerHour: 10,
      oauthGlobalDcrRateLimitPerHour: 100,
      oauthMaxConcurrentPerIp: 8,
      oauthMaxConcurrent: 128,
      oauthTrustedProxyHops: 0,
      oauthDynamicClientLimit: 1_000,
      oauthDynamicClientMaxIdleDays: 30,
      allowedHosts: ['127.0.0.1'],
      logLevel: 'error',
    };
    const broker = new GoogleOAuthBroker(googleClient, store, logger);
    const gmail = new GmailClientFactory(googleClient, store, logger);
    const observedPrincipals: string[] = [];
    vi.spyOn(gmail, 'create').mockImplementation((principalId) => {
      observedPrincipals.push(principalId);
      return {
        search: async () => ({
          messages: [],
          resultSizeEstimate: principalId === principal.id ? 1 : 2,
        }),
      } as unknown as GmailService;
    });
    const result = createHttpApp({ config, store, googleBroker: broker, gmail, logger });
    const server = createServer(result.app);
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (address === null || typeof address === 'string') {
      throw new Error('HTTP test server did not bind.');
    }

    const envelope = {
      'io.modelcontextprotocol/protocolVersion': '2026-07-28',
      'io.modelcontextprotocol/clientInfo': { name: 'test-client', version: '1.0.0' },
      'io.modelcontextprotocol/clientCapabilities': {},
    };
    const response = await fetch(`http://127.0.0.1:${address.port}/mcp`, {
      method: 'POST',
      headers: {
        authorization: 'Bearer access-token',
        accept: 'application/json, text/event-stream',
        'content-type': 'application/json',
        'mcp-method': 'tools/list',
        'mcp-protocol-version': '2026-07-28',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/list',
        params: { _meta: envelope },
      }),
    });
    expect(response.status).toBe(200);
    const message = await response.json() as {
      result?: { tools?: Array<{ name: string }> };
      error?: unknown;
    };
    expect(message.error).toBeUndefined();
    const names = message.result?.tools?.map((tool) => tool.name) ?? [];
    expect(names).toHaveLength(18);
    expect(names.every((name) => name.startsWith('gmail_'))).toBe(true);
    expect(names.some((name) => /auth|connect|status/iu.test(name))).toBe(false);

    const callTool = async (token: string, id: number): Promise<Response> => fetch(
      `http://127.0.0.1:${address.port}/mcp`,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token}`,
          accept: 'application/json, text/event-stream',
          'content-type': 'application/json',
          'mcp-method': 'tools/call',
          'mcp-name': 'gmail_search_messages',
          'mcp-protocol-version': '2026-07-28',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id,
          method: 'tools/call',
          params: {
            name: 'gmail_search_messages',
            arguments: { query: 'in:inbox' },
            _meta: envelope,
          },
        }),
      },
    );
    const [firstCall, secondCall] = await Promise.all([
      callTool('access-token', 2),
      callTool('second-access-token', 3),
    ]);
    expect(firstCall.status).toBe(200);
    expect(secondCall.status).toBe(200);
    const [firstMessage, secondMessage] = await Promise.all([
      firstCall.json() as Promise<{ result?: { structuredContent?: { result?: { resultSizeEstimate?: number } } } }>,
      secondCall.json() as Promise<{ result?: { structuredContent?: { result?: { resultSizeEstimate?: number } } } }>,
    ]);
    expect(firstMessage.result?.structuredContent?.result?.resultSizeEstimate).toBe(1);
    expect(secondMessage.result?.structuredContent?.result?.resultSizeEstimate).toBe(2);
    expect(observedPrincipals.sort()).toEqual([principal.id, secondPrincipal.id].sort());

    await result.handler.close();
    store.close();
  });
});
