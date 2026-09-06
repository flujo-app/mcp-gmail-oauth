import { describe, expect, it } from 'vitest';

import { SqliteStore } from '../../src/storage/sqlite-store.js';

function createStore(): SqliteStore {
  return new SqliteStore(':memory:', new Uint8Array(32).fill(11));
}

describe('SqliteStore', () => {
  it('stores one encrypted Gmail connection per principal', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('default');
    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'google-subject',
      email: 'person@example.com',
      scopes: ['scope:b', 'scope:a', 'scope:a'],
      tokens: { refreshToken: 'refresh-secret', accessToken: 'access-secret' },
    });

    expect(store.getGmailConnection(principal.id)).toMatchObject({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'google-subject',
      email: 'person@example.com',
      scopes: ['scope:a', 'scope:b'],
      tokens: { refreshToken: 'refresh-secret', accessToken: 'access-secret' },
    });
    store.close();
  });

  it('merges refresh events only into the same current Google identity', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('default');
    const original = store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'account-a',
      email: 'a@example.com',
      scopes: ['scope:a'],
      tokens: { refreshToken: 'refresh-a', accessToken: 'access-a' },
    });

    expect(store.mergeGmailTokensIfCurrent({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'account-a',
      connectionId: original.connectionId,
      tokens: { accessToken: 'access-a2', expiryDate: 1234 },
    })).toBe(true);
    expect(store.getGmailConnection(principal.id)?.tokens).toEqual({
      refreshToken: 'refresh-a',
      accessToken: 'access-a2',
      expiryDate: 1234,
    });

    store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'account-b',
      email: 'b@example.com',
      scopes: ['scope:a'],
      tokens: { refreshToken: 'refresh-b' },
    });
    expect(store.mergeGmailTokensIfCurrent({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'account-a',
      connectionId: original.connectionId,
      tokens: { accessToken: 'stale-access-a' },
    })).toBe(false);
    expect(store.getGmailConnection(principal.id)).toMatchObject({
      googleSubject: 'account-b',
      tokens: { refreshToken: 'refresh-b' },
    });
    expect(store.getGmailConnection(principal.id)?.tokens.accessToken).toBeUndefined();
    store.close();
  });

  it('deletes only the exact Gmail connection revision that failed', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('revision-test');
    const original = store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'google-subject',
      email: 'person@example.com',
      scopes: ['scope:a'],
      tokens: { refreshToken: 'old-refresh' },
    });
    const replacement = store.saveGmailConnection({
      principalId: principal.id,
      googleClientId: 'desktop-client',
      googleSubject: 'google-subject',
      email: 'person@example.com',
      scopes: ['scope:a'],
      tokens: { refreshToken: 'new-refresh' },
    });

    expect(replacement.updatedAt).toBeGreaterThan(original.updatedAt);
    expect(store.deleteGmailConnectionIfCurrent(original)).toBe(false);
    expect(store.getGmailConnection(principal.id)?.tokens.refreshToken).toBe('new-refresh');
    expect(store.deleteGmailConnectionIfCurrent(replacement)).toBe(true);
    expect(store.getGmailConnection(principal.id)).toBeUndefined();
    store.close();
  });

  it('consumes Google OAuth state exactly once and recovers sealed verifier data', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('default');
    store.createGoogleOAuthAttempt({
      id: 'attempt',
      state: 'raw-state',
      flow: 'stdio-link',
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:34567',
      codeVerifier: 'verifier',
      nonce: 'nonce',
      expiresAt: Date.now() + 60_000,
    });

    const binding = {
      id: 'attempt',
      flow: 'stdio-link' as const,
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:34567',
    };
    expect(store.consumeBoundGoogleOAuthAttempt('wrong-state', binding)).toBeUndefined();
    expect(store.consumeBoundGoogleOAuthAttempt('raw-state', binding)).toMatchObject({
      id: 'attempt',
      principalId: principal.id,
      codeVerifier: 'verifier',
      nonce: 'nonce',
    });
    expect(store.consumeBoundGoogleOAuthAttempt('raw-state', binding)).toBeUndefined();
    store.close();
  });

  it('does not consume OAuth state owned by a different callback binding', () => {
    const store = createStore();
    const firstPrincipal = store.ensureLocalPrincipal('first');
    const secondPrincipal = store.ensureLocalPrincipal('second');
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

    const firstBinding = {
      id: 'first-attempt',
      flow: 'stdio-link' as const,
      principalId: firstPrincipal.id,
      redirectUri: 'http://127.0.0.1:30001',
    };
    expect(store.consumeBoundGoogleOAuthAttempt('second-state', firstBinding)).toBeUndefined();
    expect(store.consumeBoundGoogleOAuthAttempt('first-state', {
      ...firstBinding,
      redirectUri: 'http://127.0.0.1:39999',
    })).toBeUndefined();
    expect(store.consumeBoundGoogleOAuthAttempt('first-state', firstBinding)).toMatchObject({
      id: 'first-attempt',
      principalId: firstPrincipal.id,
      redirectUri: firstBinding.redirectUri,
    });
    expect(store.consumeBoundGoogleOAuthAttempt('second-state', {
      id: 'second-attempt',
      flow: 'stdio-link',
      principalId: secondPrincipal.id,
      redirectUri: 'http://127.0.0.1:30002',
    })).toMatchObject({ id: 'second-attempt' });
    store.close();
  });

  it('invalidates only an exactly bound pending OAuth attempt', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('cancelled');
    const binding = {
      id: 'cancelled-attempt',
      flow: 'stdio-link' as const,
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:30003',
    };
    store.createGoogleOAuthAttempt({
      ...binding,
      state: 'cancelled-state',
      codeVerifier: 'cancelled-verifier',
      nonce: 'cancelled-nonce',
      expiresAt: Date.now() + 60_000,
    });

    expect(store.invalidateGoogleOAuthAttempt({
      ...binding,
      redirectUri: 'http://127.0.0.1:39999',
    })).toBe(false);
    expect(store.invalidateGoogleOAuthAttempt(binding)).toBe(true);
    expect(store.invalidateGoogleOAuthAttempt(binding)).toBe(false);
    expect(store.consumeBoundGoogleOAuthAttempt('cancelled-state', binding)).toBeUndefined();
    store.close();
  });

  it('keeps stdio state out of the hosted callback and binds its redirect URI', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('cross-flow');
    const expiresAt = Date.now() + 60_000;
    const localBinding = {
      id: 'local-attempt',
      flow: 'stdio-link' as const,
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:30004',
    };
    store.createGoogleOAuthAttempt({
      ...localBinding,
      state: 'local-state',
      codeVerifier: 'local-verifier',
      nonce: 'local-nonce',
      expiresAt,
    });
    store.createGoogleOAuthAttempt({
      id: 'remote-attempt',
      state: 'remote-state',
      flow: 'remote-login',
      authorizationRequestId: 'authorization-request',
      redirectUri: 'https://mcp.example/oauth/google/callback',
      codeVerifier: 'remote-verifier',
      nonce: 'remote-nonce',
      expiresAt,
    });

    expect(store.consumeRemoteGoogleOAuthAttempt(
      'local-state',
      'https://mcp.example/oauth/google/callback',
    )).toBeUndefined();
    expect(store.consumeRemoteGoogleOAuthAttempt(
      'remote-state',
      'https://other.example/oauth/google/callback',
    )).toBeUndefined();
    expect(store.consumeBoundGoogleOAuthAttempt('local-state', localBinding)).toMatchObject({
      id: 'local-attempt',
    });
    expect(store.consumeRemoteGoogleOAuthAttempt(
      'remote-state',
      'https://mcp.example/oauth/google/callback',
    )).toMatchObject({
      id: 'remote-attempt',
      authorizationRequestId: 'authorization-request',
    });
    store.close();
  });

  it('binds and atomically consumes MCP authorization codes', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('default');
    store.saveOAuthClient({
      clientId: 'client',
      redirectUris: ['http://127.0.0.1:8765/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      tokenEndpointAuthMethod: 'none',
      registrationSource: 'dynamic',
      trustLevel: 'unverified',
      lastUsedAt: Date.now(),
      createdAt: Date.now(),
    });
    store.saveAuthorizationCode('raw-code', {
      clientId: 'client',
      principalId: principal.id,
      redirectUri: 'http://127.0.0.1:8765/callback',
      codeChallenge: 'challenge',
      scope: 'gmail',
      resource: 'https://example.com/mcp',
      expiresAt: Date.now() + 60_000,
    });

    expect(store.consumeAuthorizationCode('raw-code')).toMatchObject({
      clientId: 'client',
      principalId: principal.id,
      codeChallenge: 'challenge',
      resource: 'https://example.com/mcp',
    });
    expect(store.consumeAuthorizationCode('raw-code')).toBeUndefined();
    store.close();
  });

  it('validates a code before consumption and rolls back partial token issuance', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('atomic-code');
    const now = Date.now();
    store.saveOAuthClient(oauthClient('client', now));
    store.saveAuthorizationCode('raw-code', {
      clientId: 'client',
      principalId: principal.id,
      redirectUri: 'https://client.example/callback',
      codeChallenge: 'correct-challenge',
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      expiresAt: now + 60_000,
    });

    expect(store.redeemAuthorizationCode({
      rawCode: 'raw-code',
      clientId: 'client',
      redirectUri: 'https://client.example/callback',
      codeChallenge: 'wrong-challenge',
      resource: 'https://example.com/mcp',
      supportedScopes: ['mcp'],
      rawAccessToken: 'unused-access',
      accessExpiresAt: now + 60_000,
      now,
    })).toBeUndefined();

    store.saveAccessToken('colliding-access', {
      clientId: 'client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      expiresAt: now + 60_000,
    });
    expect(() => store.redeemAuthorizationCode({
      rawCode: 'raw-code',
      clientId: 'client',
      redirectUri: 'https://client.example/callback',
      codeChallenge: 'correct-challenge',
      resource: 'https://example.com/mcp',
      supportedScopes: ['mcp'],
      rawAccessToken: 'colliding-access',
      accessExpiresAt: now + 60_000,
      now,
    })).toThrow();

    const issued = store.redeemAuthorizationCode({
      rawCode: 'raw-code',
      clientId: 'client',
      redirectUri: 'https://client.example/callback',
      codeChallenge: 'correct-challenge',
      resource: 'https://example.com/mcp',
      supportedScopes: ['mcp'],
      rawAccessToken: 'issued-access',
      accessExpiresAt: now + 60_000,
      refresh: {
        rawToken: 'issued-refresh',
        familyId: 'issued-family',
        expiresAt: now + 120_000,
      },
      now,
    });
    expect(issued).toMatchObject({
      accessGrant: { refreshFamilyId: 'issued-family' },
      refreshGrant: { familyId: 'issued-family' },
    });
    expect(store.getAccessToken('issued-access', now)).toMatchObject({
      refreshFamilyId: 'issued-family',
    });
    expect(store.getRefreshToken('issued-refresh', now)).toMatchObject({
      familyId: 'issued-family',
    });
    expect(store.redeemAuthorizationCode({
      rawCode: 'raw-code',
      clientId: 'client',
      redirectUri: 'https://client.example/callback',
      codeChallenge: 'correct-challenge',
      resource: 'https://example.com/mcp',
      supportedScopes: ['mcp'],
      rawAccessToken: 'second-access',
      accessExpiresAt: now + 60_000,
      now,
    })).toBeUndefined();
    store.close();
  });

  it('atomically converts a confirmed request into an authorization code', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('atomic-callback');
    const now = Date.now();
    store.saveOAuthClient(oauthClient('client', now));
    store.saveAuthorizationRequest({
      id: 'request',
      clientId: 'client',
      redirectUri: 'https://client.example/callback',
      clientState: 'client-state',
      codeChallenge: 'challenge',
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      browserSessionHash: 'browser-session',
      redirectConfirmed: true,
      expiresAt: now + 60_000,
      createdAt: now,
    });

    expect(() => store.consumeAuthorizationRequestAndSaveCode({
      authorizationRequestId: 'request',
      rawCode: 'raw-code',
      principalId: 'missing-principal',
      expiresAt: now + 60_000,
      now,
    })).toThrow();
    expect(store.getAuthorizationRequest('request', now)).toBeDefined();

    expect(store.consumeAuthorizationRequestAndSaveCode({
      authorizationRequestId: 'request',
      rawCode: 'raw-code',
      principalId: principal.id,
      expiresAt: now + 60_000,
      now,
    })).toMatchObject({ id: 'request', redirectConfirmed: true });
    expect(store.getAuthorizationRequest('request', now)).toBeUndefined();
    expect(store.consumeAuthorizationCode('raw-code', now)).toMatchObject({
      clientId: 'client',
      principalId: principal.id,
      codeChallenge: 'challenge',
    });
    store.close();
  });

  it('rotates refresh tokens and rejects reuse of the old member', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('default');
    store.saveOAuthClient({
      clientId: 'client',
      redirectUris: ['https://client.example/callback'],
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      tokenEndpointAuthMethod: 'none',
      registrationSource: 'dynamic',
      trustLevel: 'unverified',
      lastUsedAt: Date.now(),
      createdAt: Date.now(),
    });
    const expiry = Date.now() + 60_000;
    store.saveRefreshToken('refresh-1', {
      familyId: 'family',
      clientId: 'client',
      principalId: principal.id,
      scope: 'gmail',
      resource: 'https://example.com/mcp',
      expiresAt: expiry,
    });

    expect(store.rotateRefreshToken('refresh-1', 'refresh-2', expiry)).toMatchObject({
      familyId: 'family',
      clientId: 'client',
      principalId: principal.id,
    });
    expect(store.rotateRefreshToken('refresh-1', 'attacker-replay', expiry)).toBeUndefined();
    expect(store.rotateRefreshToken('refresh-2', 'refresh-3', expiry)).toBeUndefined();
    store.close();
  });

  it('does not rotate on binding errors and cascades replay or revocation to family access', () => {
    const store = createStore();
    const principal = store.ensureLocalPrincipal('atomic-refresh');
    const now = Date.now();
    store.saveOAuthClient(oauthClient('client', now));
    store.saveRefreshToken('refresh-1', {
      familyId: 'family-1',
      clientId: 'client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      expiresAt: now + 120_000,
    });
    store.saveAccessToken('access-1', {
      clientId: 'client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      refreshFamilyId: 'family-1',
      expiresAt: now + 60_000,
    });

    expect(store.redeemRefreshToken({
      rawRefreshToken: 'refresh-1',
      replacementRawRefreshToken: 'wrong-client-refresh',
      rawAccessToken: 'wrong-client-access',
      clientId: 'other-client',
      resource: 'https://example.com/mcp',
      accessExpiresAt: now + 60_000,
      refreshExpiresAt: now + 120_000,
      now,
    })).toEqual({ status: 'invalid' });
    expect(store.redeemRefreshToken({
      rawRefreshToken: 'refresh-1',
      replacementRawRefreshToken: 'wrong-target-refresh',
      rawAccessToken: 'wrong-target-access',
      clientId: 'client',
      resource: 'https://example.com/wrong',
      accessExpiresAt: now + 60_000,
      refreshExpiresAt: now + 120_000,
      now,
    })).toEqual({ status: 'invalid' });

    store.saveAccessToken('colliding-refresh-access', {
      clientId: 'client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      expiresAt: now + 60_000,
    });
    expect(() => store.redeemRefreshToken({
      rawRefreshToken: 'refresh-1',
      replacementRawRefreshToken: 'rolled-back-refresh',
      rawAccessToken: 'colliding-refresh-access',
      clientId: 'client',
      resource: 'https://example.com/mcp',
      accessExpiresAt: now + 60_000,
      refreshExpiresAt: now + 120_000,
      now,
    })).toThrow();
    expect(store.getRefreshToken('refresh-1', now)).toBeDefined();
    expect(store.getRefreshToken('rolled-back-refresh', now)).toBeUndefined();

    expect(store.redeemRefreshToken({
      rawRefreshToken: 'refresh-1',
      replacementRawRefreshToken: 'refresh-2',
      rawAccessToken: 'access-2',
      clientId: 'client',
      resource: 'https://example.com/mcp',
      accessExpiresAt: now + 60_000,
      refreshExpiresAt: now + 120_000,
      now,
    })).toMatchObject({
      status: 'issued',
      accessGrant: { refreshFamilyId: 'family-1' },
    });
    expect(store.getAccessToken('access-1', now)).toBeDefined();
    expect(store.getAccessToken('access-2', now)).toBeDefined();

    expect(store.redeemRefreshToken({
      rawRefreshToken: 'refresh-1',
      replacementRawRefreshToken: 'replay-refresh',
      rawAccessToken: 'replay-access',
      clientId: 'client',
      resource: 'https://example.com/mcp',
      accessExpiresAt: now + 60_000,
      refreshExpiresAt: now + 120_000,
      now,
    })).toEqual({ status: 'replay' });
    expect(store.getAccessToken('access-1', now)).toBeUndefined();
    expect(store.getAccessToken('access-2', now)).toBeUndefined();
    expect(store.getRefreshToken('refresh-2', now)).toBeUndefined();

    store.saveRefreshToken('refresh-3', {
      familyId: 'family-2',
      clientId: 'client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      expiresAt: now + 120_000,
    });
    store.saveAccessToken('access-3', {
      clientId: 'client',
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.com/mcp',
      refreshFamilyId: 'family-2',
      expiresAt: now + 60_000,
    });
    expect(store.revokeTokenForClient('refresh-3', 'client', now)).toBe(true);
    expect(store.getAccessToken('access-3', now)).toBeUndefined();
    store.close();
  });

  it('caps dynamic clients, persists last use, and prunes only inactive clients without live grants', () => {
    const store = createStore();
    const first = oauthClient('client-1', 1_000);
    const second = oauthClient('client-2', 3_000);

    expect(store.registerDynamicOAuthClient(first, {
      maxClients: 1,
      inactiveBefore: 0,
      now: 1_000,
    })).toBe(true);
    expect(store.registerDynamicOAuthClient(second, {
      maxClients: 1,
      inactiveBefore: 0,
      now: 1_000,
    })).toBe(false);
    expect(store.countUnverifiedDynamicOAuthClients()).toBe(1);

    expect(store.touchOAuthClient(first.clientId, 2_000)).toBe(true);
    expect(store.getOAuthClient(first.clientId)?.lastUsedAt).toBe(2_000);
    expect(store.pruneInactiveOAuthClients(1_500, 3_000)).toBe(0);
    expect(store.pruneInactiveOAuthClients(2_500, 3_000)).toBe(1);

    expect(store.registerDynamicOAuthClient(second, {
      maxClients: 1,
      inactiveBefore: 2_500,
      now: 3_000,
    })).toBe(true);
    const principal = store.ensureLocalPrincipal('dynamic-lifecycle');
    store.saveAccessToken('live-access', {
      clientId: second.clientId,
      principalId: principal.id,
      scope: 'mcp',
      resource: 'https://example.test/mcp',
      expiresAt: 10_000,
    });
    expect(store.pruneInactiveOAuthClients(4_000, 5_000)).toBe(0);
    expect(store.getOAuthClient(second.clientId)).toBeDefined();

    store.cleanupExpired(20_000);
    expect(store.pruneInactiveOAuthClients(10_000, 20_000)).toBe(1);
    expect(store.getOAuthClient(second.clientId)).toBeUndefined();
    store.close();
  });
});

function oauthClient(clientId: string, timestamp: number) {
  return {
    clientId,
    redirectUris: ['https://client.example/callback'],
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
    tokenEndpointAuthMethod: 'none' as const,
    registrationSource: 'dynamic' as const,
    trustLevel: 'unverified' as const,
    lastUsedAt: timestamp,
    createdAt: timestamp,
  };
}
