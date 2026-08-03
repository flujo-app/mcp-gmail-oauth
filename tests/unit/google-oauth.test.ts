import { OAuth2Client, type LoginTicket } from 'google-auth-library';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  GMAIL_MODIFY_SCOPE,
  GOOGLE_OPENID_ISSUER,
  GoogleOAuthBroker,
} from '../../src/auth/google-oauth.js';
import type { GoogleClientConfig } from '../../src/config/google-client.js';
import { SqliteStore } from '../../src/storage/sqlite-store.js';
import { Logger } from '../../src/util/logger.js';

const CLIENT: GoogleClientConfig = {
  kind: 'desktop',
  clientId: 'desktop-client.apps.googleusercontent.com',
  clientSecret: 'test-secret',
  authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenEndpoint: 'https://oauth2.googleapis.com/token',
  redirectUris: ['http://localhost'],
};

describe('GoogleOAuthBroker account binding', () => {
  let store: SqliteStore | undefined;

  afterEach(() => {
    store?.close();
    store = undefined;
  });

  it('never reuses a previous account refresh token when switching Google subjects', async () => {
    store = new SqliteStore(':memory:', new Uint8Array(32).fill(13));
    const principal = store.ensureLocalPrincipal('local');
    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: CLIENT.clientId,
      googleSubject: 'account-a',
      email: 'a@example.com',
      scopes: [GMAIL_MODIFY_SCOPE],
      tokens: { refreshToken: 'refresh-a' },
    });
    store.createGoogleOAuthAttempt({
      id: 'attempt-b',
      state: 'state-b',
      flow: 'stdio-link',
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:45678',
      codeVerifier: 'verifier-b',
      nonce: 'nonce-b',
      expiresAt: Date.now() + 60_000,
    });

    const oauth = new OAuth2Client();
    vi.spyOn(oauth, 'getToken').mockResolvedValue({
      tokens: {
        id_token: 'id-token-b',
        access_token: 'access-b',
        scope: GMAIL_MODIFY_SCOPE,
      },
      res: null,
    } as never);
    vi.spyOn(oauth, 'verifyIdToken').mockResolvedValue({
      getPayload: () => ({
        iss: GOOGLE_OPENID_ISSUER,
        sub: 'account-b',
        email: 'b@example.com',
        email_verified: true,
        nonce: 'nonce-b',
      }),
    } as LoginTicket as never);
    const broker = new GoogleOAuthBroker(
      CLIENT,
      store,
      new Logger('error'),
      () => oauth,
    );

    await expect(broker.completeStdio({
      attemptId: 'attempt-b',
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:45678',
    }, { state: 'state-b', code: 'code-b' })).rejects.toMatchObject({
      reason: 'missing_refresh_token',
    });
    expect(store.getGmailConnection(principal.id)).toMatchObject({
      googleSubject: 'account-a',
      tokens: { refreshToken: 'refresh-a' },
    });
  });

  it('does not consume another loopback listener\'s state', async () => {
    store = new SqliteStore(':memory:', new Uint8Array(32).fill(15));
    const firstPrincipal = store.ensureLocalPrincipal('first-listener');
    const secondPrincipal = store.ensureLocalPrincipal('second-listener');
    const expiresAt = Date.now() + 60_000;
    store.createGoogleOAuthAttempt({
      id: 'first-attempt',
      state: 'first-state',
      flow: 'stdio-link',
      principalId: firstPrincipal.id,
      redirectUri: 'http://127.0.0.1:30001',
      codeVerifier: 'first-verifier',
      nonce: 'first-nonce',
      expiresAt,
    });
    store.createGoogleOAuthAttempt({
      id: 'second-attempt',
      state: 'second-state',
      flow: 'stdio-link',
      principalId: secondPrincipal.id,
      redirectUri: 'http://127.0.0.1:30002',
      codeVerifier: 'second-verifier',
      nonce: 'second-nonce',
      expiresAt,
    });
    const broker = new GoogleOAuthBroker(CLIENT, store, new Logger('error'));

    await expect(broker.completeRemote(
      'https://mcp.example/oauth/google/callback',
      { state: 'first-state', error: 'access_denied' },
    )).rejects.toMatchObject({
      reason: 'expired_attempt',
      attempt: undefined,
    });
    await expect(broker.completeStdio({
      attemptId: 'first-attempt',
      principalId: firstPrincipal.id,
      redirectUri: 'http://127.0.0.1:30001',
    }, { state: 'second-state', error: 'access_denied' })).rejects.toMatchObject({
      reason: 'expired_attempt',
      attempt: undefined,
    });
    await expect(broker.completeStdio({
      attemptId: 'second-attempt',
      principalId: secondPrincipal.id,
      redirectUri: 'http://127.0.0.1:30002',
    }, { state: 'second-state', error: 'access_denied' })).rejects.toMatchObject({
      reason: 'access_denied',
      attempt: { id: 'second-attempt' },
    });
    await expect(broker.completeStdio({
      attemptId: 'first-attempt',
      principalId: firstPrincipal.id,
      redirectUri: 'http://127.0.0.1:30001',
    }, { state: 'first-state', error: 'access_denied' })).rejects.toMatchObject({
      reason: 'access_denied',
      attempt: { id: 'first-attempt' },
    });
  });

  it('preserves attempt context when a post-state storage failure occurs', async () => {
    store = new SqliteStore(':memory:', new Uint8Array(32).fill(14));
    store.createGoogleOAuthAttempt({
      id: 'remote-attempt',
      state: 'remote-state',
      flow: 'remote-login',
      authorizationRequestId: 'authorization-request',
      redirectUri: 'https://mcp.example/oauth/google/callback',
      codeVerifier: 'remote-verifier',
      nonce: 'remote-nonce',
      expiresAt: Date.now() + 60_000,
    });

    const oauth = new OAuth2Client();
    vi.spyOn(oauth, 'getToken').mockResolvedValue({
      tokens: {
        id_token: 'remote-id-token',
        access_token: 'remote-access',
        refresh_token: 'remote-refresh',
        scope: GMAIL_MODIFY_SCOPE,
      },
      res: null,
    } as never);
    vi.spyOn(oauth, 'verifyIdToken').mockResolvedValue({
      getPayload: () => ({
        iss: GOOGLE_OPENID_ISSUER,
        sub: 'remote-subject',
        email: 'remote@example.com',
        email_verified: true,
        nonce: 'remote-nonce',
      }),
    } as LoginTicket as never);
    vi.spyOn(store, 'saveGmailConnection').mockImplementation(() => {
      throw new Error('Simulated database failure.');
    });
    const broker = new GoogleOAuthBroker(CLIENT, store, new Logger('error'), () => oauth);

    await expect(broker.completeRemote(
      'https://mcp.example/oauth/google/callback',
      { state: 'remote-state', code: 'remote-code' },
    ))
      .rejects.toMatchObject({
        reason: 'server_error',
        attempt: {
          id: 'remote-attempt',
          authorizationRequestId: 'authorization-request',
        },
      });
  });
});
