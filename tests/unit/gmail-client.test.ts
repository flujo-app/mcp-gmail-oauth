import type { gmail_v1 } from 'googleapis';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { GMAIL_MODIFY_SCOPE } from '../../src/auth/google-oauth.js';
import type { GoogleClientConfig } from '../../src/config/google-client.js';
import { GmailClientFactory } from '../../src/gmail/client.js';
import { GmailService } from '../../src/gmail/service.js';
import { SqliteStore } from '../../src/storage/sqlite-store.js';
import { Logger } from '../../src/util/logger.js';

const CLIENT_CONFIG: GoogleClientConfig = {
  kind: 'desktop',
  clientId: 'client-id.apps.googleusercontent.com',
  clientSecret: 'test-secret',
  authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenEndpoint: 'https://oauth2.googleapis.com/token',
  redirectUris: ['http://localhost'],
};

describe('GmailClientFactory', () => {
  let store: SqliteStore | undefined;

  afterEach(() => {
    store?.close();
    store = undefined;
  });

  it('requires a stored account connection', () => {
    store = new SqliteStore(':memory:', Buffer.alloc(32, 3));
    const principal = store.ensureLocalPrincipal('local-user');
    const factory = new GmailClientFactory(CLIENT_CONFIG, store, new Logger('error'));

    expect(() => factory.create(principal.id)).toThrow(expect.objectContaining({
      code: 'authorization_required',
    }));
  });

  it('creates a service only for the configured client and gmail.modify grant', () => {
    store = new SqliteStore(':memory:', Buffer.alloc(32, 4));
    const principal = store.ensureLocalPrincipal('local-user');
    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: CLIENT_CONFIG.clientId,
      googleSubject: 'google-subject',
      email: 'owner@example.com',
      scopes: [GMAIL_MODIFY_SCOPE],
      tokens: { refreshToken: 'encrypted-at-rest-by-store' },
    });
    const factory = new GmailClientFactory(CLIENT_CONFIG, store, new Logger('error'));

    expect(factory.create(principal.id)).toBeInstanceOf(GmailService);
  });

  it('does not send credentials to a different configured OAuth client', () => {
    store = new SqliteStore(':memory:', Buffer.alloc(32, 5));
    const principal = store.ensureLocalPrincipal('local-user');
    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: 'other-client.apps.googleusercontent.com',
      googleSubject: 'google-subject',
      email: 'owner@example.com',
      scopes: [GMAIL_MODIFY_SCOPE],
      tokens: { refreshToken: 'encrypted-at-rest-by-store' },
    });
    const factory = new GmailClientFactory(CLIENT_CONFIG, store, new Logger('error'));

    expect(() => factory.create(principal.id)).toThrow(expect.objectContaining({
      code: 'authorization_required',
    }));
    expect(store.getGmailConnection(principal.id)).toBeUndefined();
  });

  it('invalidates the exact stored connection after Google rejects its authorization', async () => {
    store = new SqliteStore(':memory:', Buffer.alloc(32, 6));
    const principal = store.ensureLocalPrincipal('local-user');
    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: CLIENT_CONFIG.clientId,
      googleSubject: 'google-subject',
      email: 'owner@example.com',
      scopes: [GMAIL_MODIFY_SCOPE],
      tokens: { refreshToken: 'revoked-refresh-token' },
    });
    const messagesGet = vi.fn().mockRejectedValue({
      response: { status: 401, data: { error: 'invalid_grant' } },
    });
    const api = { users: { messages: { get: messagesGet } } } as unknown as gmail_v1.Gmail;
    const factory = new GmailClientFactory(
      CLIENT_CONFIG,
      store,
      new Logger('error'),
      () => api,
    );

    await expect(factory.create(principal.id).getMessage({ messageId: 'message-1' }))
      .rejects.toMatchObject({ code: 'authorization_required' });
    expect(store.getGmailConnection(principal.id)).toBeUndefined();
  });

  it('does not let a stale failed request delete a newer connection', async () => {
    store = new SqliteStore(':memory:', Buffer.alloc(32, 7));
    const principal = store.ensureLocalPrincipal('local-user');
    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: CLIENT_CONFIG.clientId,
      googleSubject: 'google-subject',
      email: 'owner@example.com',
      scopes: [GMAIL_MODIFY_SCOPE],
      tokens: { refreshToken: 'old-refresh-token' },
    });
    let rejectProvider!: (reason: unknown) => void;
    const providerResult = new Promise<never>((_resolve, reject) => {
      rejectProvider = reject;
    });
    const api = {
      users: { messages: { get: vi.fn(() => providerResult) } },
    } as unknown as gmail_v1.Gmail;
    const factory = new GmailClientFactory(
      CLIENT_CONFIG,
      store,
      new Logger('error'),
      () => api,
    );
    const pending = factory.create(principal.id).getMessage({ messageId: 'message-1' });
    const failure = expect(pending).rejects.toMatchObject({ code: 'authorization_required' });

    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: CLIENT_CONFIG.clientId,
      googleSubject: 'google-subject',
      email: 'owner@example.com',
      scopes: [GMAIL_MODIFY_SCOPE],
      tokens: { refreshToken: 'new-refresh-token' },
    });
    rejectProvider({ response: { status: 401, data: { error: 'invalid_grant' } } });

    await failure;
    expect(store.getGmailConnection(principal.id)?.tokens.refreshToken).toBe('new-refresh-token');
  });
});
