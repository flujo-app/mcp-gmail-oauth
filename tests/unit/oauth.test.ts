import { createServer, type Server } from 'node:http';

import express from 'express';
import { afterEach, describe, expect, it } from 'vitest';

import type {
  GoogleAuthorizationResult,
  GoogleAuthorizationStart,
} from '../../src/auth/google-oauth.js';
import { GoogleAuthorizationError } from '../../src/auth/google-oauth.js';
import {
  createOAuthRouter,
  requireOAuthAccessToken,
  type OAuthAbuseProtectionOptions,
  type OAuthStore,
  type RemoteGoogleOAuthBroker,
} from '../../src/oauth/index.js';
import type {
  IssueAuthorizationCodeInput,
  OAuthAccessGrant,
  OAuthAuthorizationCode,
  OAuthAuthorizationRequest,
  OAuthClient,
  OAuthIssuedTokenGrants,
  OAuthRefreshRedemptionResult,
  OAuthRefreshGrant,
  Principal,
  RedeemAuthorizationCodeInput,
  RedeemRefreshTokenInput,
} from '../../src/storage/types.js';
import { pkceChallenge } from '../../src/util/crypto.js';
import { Logger } from '../../src/util/logger.js';

interface RunningServer {
  baseUrl: string;
  resource: string;
  store: FakeOAuthStore;
  broker: FakeGoogleBroker;
  server: Server;
}

interface Deferred {
  promise: Promise<void>;
  resolve: () => void;
}

interface StartServerOptions {
  abuseProtection?: OAuthAbuseProtectionOptions;
  registrationAbuseProtection?: OAuthAbuseProtectionOptions;
  dynamicClientLimit?: number;
  dynamicClientMaxIdleMs?: number;
  mcpGate?: { started: Deferred; release: Deferred };
}

interface RegisteredClient {
  client_id: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: string;
}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token: string;
  scope: string;
}

const running: RunningServer[] = [];

afterEach(async () => {
  await Promise.all(running.splice(0).map(async ({ server }) => {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => error === undefined ? resolve() : reject(error));
    });
  }));
});

describe('embedded HTTP OAuth server', () => {
  it('publishes exact metadata and registers only safe public clients', async () => {
    const fixture = await startServer();

    const protectedMetadata = await fetchJson<Record<string, unknown>>(
      `${fixture.baseUrl}/.well-known/oauth-protected-resource/mcp`,
    );
    expect(protectedMetadata).toMatchObject({
      resource: fixture.resource,
      authorization_servers: [fixture.baseUrl],
      bearer_methods_supported: ['header'],
      scopes_supported: ['mcp'],
    });

    const authorizationMetadata = await fetchJson<Record<string, unknown>>(
      `${fixture.baseUrl}/.well-known/oauth-authorization-server`,
    );
    expect(authorizationMetadata).toMatchObject({
      issuer: fixture.baseUrl,
      authorization_endpoint: `${fixture.baseUrl}/oauth/authorize`,
      token_endpoint: `${fixture.baseUrl}/oauth/token`,
      registration_endpoint: `${fixture.baseUrl}/oauth/register`,
      revocation_endpoint: `${fixture.baseUrl}/oauth/revoke`,
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
    });

    const unsafe = await fetch(`${fixture.baseUrl}/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['http://attacker.example/callback'] }),
    });
    expect(unsafe.status).toBe(400);
    await expect(unsafe.json()).resolves.toMatchObject({ error: 'invalid_redirect_uri' });

    const client = await registerClient(fixture.baseUrl);
    expect(client.client_id).toMatch(/^[A-Za-z0-9_-]+$/u);
    expect(client).toMatchObject({
      redirect_uris: ['http://127.0.0.1:9876/callback'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    });
    expect(fixture.store.getOAuthClient(client.client_id)).toBeDefined();
  });

  it('binds consent, Google login, authorization code, PKCE, and resource', async () => {
    const fixture = await startServer();
    const client = await registerClient(fixture.baseUrl);
    const verifier = 'v'.repeat(64);
    const consent = await getConsent(fixture, client, verifier);

    expect(consent.response.status).toBe(200);
    expect(consent.response.headers.get('cache-control')).toBe('no-store');
    expect(consent.response.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(consent.response.headers.get('x-frame-options')).toBe('DENY');
    expect(consent.html).toContain('Unverified OAuth client');
    expect(consent.html).toContain('http://127.0.0.1:9876/callback');
    expect(consent.html).toContain('Gmail capabilities include searching and reading mail');
    expect(consent.html).toContain('Renewable unattended access');
    expect(consent.html).toContain('Loopback callback warning');
    expect(consent.html).not.toContain('<script>not executable</script>');
    expect(consent.cookie).toContain('HttpOnly');
    expect(consent.cookie).toContain('SameSite=Lax');

    const badCsrf = await fetch(`${fixture.baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: consent.cookie,
      },
      body: new URLSearchParams({
        request_id: consent.requestId,
        csrf_token: 'wrong',
        decision: 'approve',
      }),
    });
    expect(badCsrf.status).toBe(400);
    expect(fixture.broker.authorizationRequestId).toBeUndefined();

    const approve = await fetch(`${fixture.baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: consent.cookie,
      },
      body: new URLSearchParams({
        request_id: consent.requestId,
        csrf_token: consent.csrfToken,
        decision: 'approve',
      }),
    });
    expect(approve.status).toBe(303);
    expect(approve.headers.get('location')).toBe('https://accounts.google.test/authorize');
    expect(fixture.broker.authorizationRequestId).toBe(consent.requestId);
    expect(fixture.broker.redirectUri).toBe(`${fixture.baseUrl}/oauth/google/callback`);

    const callback = await fetch(
      `${fixture.baseUrl}/oauth/google/callback?state=provider-state&code=provider-code`,
      { redirect: 'manual' },
    );
    expect(callback.status).toBe(302);
    expect(fixture.broker.completedRedirectUri).toBe(
      `${fixture.baseUrl}/oauth/google/callback`,
    );
    const clientRedirect = new URL(requiredHeader(callback, 'location'));
    expect(clientRedirect.origin + clientRedirect.pathname).toBe('http://127.0.0.1:9876/callback');
    expect(clientRedirect.searchParams.get('state')).toBe('client-state');
    expect(clientRedirect.searchParams.get('iss')).toBe(fixture.baseUrl);
    const code = clientRedirect.searchParams.get('code');
    expect(code).toBeTruthy();

    const wrongResource = await fetch(`${fixture.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code: code ?? '',
        redirect_uri: client.redirect_uris[0] ?? '',
        code_verifier: verifier,
        resource: `${fixture.baseUrl}/different`,
      }),
    });
    expect(wrongResource.status).toBe(400);
    await expect(wrongResource.json()).resolves.toMatchObject({ error: 'invalid_target' });

    const wrongPkce = await fetch(`${fixture.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code: code ?? '',
        redirect_uri: client.redirect_uris[0] ?? '',
        code_verifier: 'w'.repeat(64),
        resource: fixture.resource,
      }),
    });
    expect(wrongPkce.status).toBe(400);
    await expect(wrongPkce.json()).resolves.toMatchObject({ error: 'invalid_grant' });

    const tokenResponse = await exchangeCode(fixture, client, code ?? '', verifier);
    expect(tokenResponse.token_type).toBe('Bearer');
    expect(tokenResponse.scope).toBe('mcp');
    expect(fixture.store.getAccessToken(tokenResponse.access_token)).toMatchObject({
      clientId: client.client_id,
      principalId: fixture.broker.principal.id,
      resource: fixture.resource,
    });

    const missing = await fetch(`${fixture.baseUrl}/mcp`, { method: 'POST' });
    expect(missing.status).toBe(401);
    expect(missing.headers.get('www-authenticate')).toContain(
      `resource_metadata="${fixture.baseUrl}/.well-known/oauth-protected-resource/mcp"`,
    );
    const authenticated = await fetch(`${fixture.baseUrl}/mcp`, {
      method: 'POST',
      headers: { authorization: `Bearer ${tokenResponse.access_token}` },
    });
    expect(authenticated.status).toBe(200);
    await expect(authenticated.json()).resolves.toEqual({ principalId: fixture.broker.principal.id });
  });

  it('does not auto-redirect unverified pre-consent errors and binds post-consent errors with iss', async () => {
    const fixture = await startServer();
    const client = await registerClient(fixture.baseUrl);
    const invalid = new URL('/oauth/authorize', fixture.baseUrl);
    invalid.search = new URLSearchParams({
      response_type: 'token',
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0] ?? '',
      state: 'client-state',
    }).toString();
    const invalidResponse = await fetch(invalid, { redirect: 'manual' });
    expect(invalidResponse.status).toBe(400);
    expect(invalidResponse.headers.get('location')).toBeNull();

    const consent = await getConsent(fixture, client, 'e'.repeat(64));
    await approveConsent(fixture, consent);
    fixture.broker.denyNext = true;
    const callback = await fetch(
      `${fixture.baseUrl}/oauth/google/callback?state=provider-state&error=access_denied`,
      { redirect: 'manual' },
    );
    expect(callback.status).toBe(302);
    const location = new URL(requiredHeader(callback, 'location'));
    expect(location.searchParams.get('error')).toBe('access_denied');
    expect(location.searchParams.get('state')).toBe('client-state');
    expect(location.searchParams.get('iss')).toBe(fixture.baseUrl);

    const deniedConsent = await getConsent(fixture, client, 'd'.repeat(64));
    const denied = await fetch(`${fixture.baseUrl}/oauth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        cookie: deniedConsent.cookie,
      },
      body: new URLSearchParams({
        request_id: deniedConsent.requestId,
        csrf_token: deniedConsent.csrfToken,
        decision: 'deny',
      }),
    });
    expect(denied.status).toBe(302);
    const deniedLocation = new URL(requiredHeader(denied, 'location'));
    expect(deniedLocation.searchParams.get('error')).toBe('access_denied');
    expect(deniedLocation.searchParams.get('state')).toBe('client-state');
    expect(deniedLocation.searchParams.get('iss')).toBe(fixture.baseUrl);
  });

  it('rotates refresh tokens and revokes every family access token on reuse', async () => {
    const fixture = await startServer();
    const client = await registerClient(fixture.baseUrl);
    const verifier = 'p'.repeat(64);
    const consent = await getConsent(fixture, client, verifier);
    await approveConsent(fixture, consent);
    const callback = await fetch(`${fixture.baseUrl}/oauth/google/callback?state=s&code=c`, {
      redirect: 'manual',
    });
    const code = new URL(requiredHeader(callback, 'location')).searchParams.get('code') ?? '';
    const initial = await exchangeCode(fixture, client, code, verifier);

    const refreshedResponse = await refresh(fixture, client, initial.refresh_token);
    expect(refreshedResponse.status).toBe(200);
    const refreshed = await refreshedResponse.json() as TokenResponse;
    expect(refreshed.refresh_token).not.toBe(initial.refresh_token);
    expect(refreshed.access_token).not.toBe(initial.access_token);

    const replay = await refresh(fixture, client, initial.refresh_token);
    expect(replay.status).toBe(400);
    await expect(replay.json()).resolves.toMatchObject({ error: 'invalid_grant' });
    expect(fixture.store.getAccessToken(initial.access_token)).toBeUndefined();
    expect(fixture.store.getAccessToken(refreshed.access_token)).toBeUndefined();

    const familyRevoked = await refresh(fixture, client, refreshed.refresh_token);
    expect(familyRevoked.status).toBe(400);
    await expect(familyRevoked.json()).resolves.toMatchObject({ error: 'invalid_grant' });
  });

  it('revoking a refresh token invalidates access tokens linked to its family', async () => {
    const fixture = await startServer();
    const client = await registerClient(fixture.baseUrl);
    const verifier = 'r'.repeat(64);
    const consent = await getConsent(fixture, client, verifier);
    await approveConsent(fixture, consent);
    const callback = await fetch(`${fixture.baseUrl}/oauth/google/callback?state=s&code=c`, {
      redirect: 'manual',
    });
    const code = new URL(requiredHeader(callback, 'location')).searchParams.get('code') ?? '';
    const initial = await exchangeCode(fixture, client, code, verifier);
    const refreshedResponse = await refresh(fixture, client, initial.refresh_token);
    expect(refreshedResponse.status).toBe(200);
    const refreshed = await refreshedResponse.json() as TokenResponse;

    const revoke = await fetch(`${fixture.baseUrl}/oauth/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        token: refreshed.refresh_token,
        client_id: client.client_id,
      }),
    });
    expect(revoke.status).toBe(200);
    expect(fixture.store.getAccessToken(initial.access_token)).toBeUndefined();
    expect(fixture.store.getAccessToken(refreshed.access_token)).toBeUndefined();
    expect((await refresh(fixture, client, refreshed.refresh_token)).status).toBe(400);
  });

  it('does not burn a refresh token on a wrong client or resource', async () => {
    const fixture = await startServer();
    const client = await registerClient(fixture.baseUrl);
    const otherClient = await registerClient(fixture.baseUrl);
    const verifier = 'b'.repeat(64);
    const consent = await getConsent(fixture, client, verifier);
    await approveConsent(fixture, consent);
    const callback = await fetch(`${fixture.baseUrl}/oauth/google/callback?state=s&code=c`, {
      redirect: 'manual',
    });
    const code = new URL(requiredHeader(callback, 'location')).searchParams.get('code') ?? '';
    const initial = await exchangeCode(fixture, client, code, verifier);

    const wrongClient = await refresh(fixture, otherClient, initial.refresh_token);
    expect(wrongClient.status).toBe(400);
    await expect(wrongClient.json()).resolves.toMatchObject({ error: 'invalid_grant' });

    const wrongTarget = await fetch(`${fixture.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: client.client_id,
        refresh_token: initial.refresh_token,
        resource: `${fixture.baseUrl}/wrong`,
      }),
    });
    expect(wrongTarget.status).toBe(400);
    await expect(wrongTarget.json()).resolves.toMatchObject({ error: 'invalid_target' });

    expect((await refresh(fixture, client, initial.refresh_token)).status).toBe(200);
  });

  it('redirects a state-bound server_error when atomic callback issuance fails', async () => {
    const fixture = await startServer();
    const client = await registerClient(fixture.baseUrl);
    const consent = await getConsent(fixture, client, 'f'.repeat(64));
    await approveConsent(fixture, consent);
    fixture.store.failNextAuthorizationCodeIssue = true;

    const callback = await fetch(`${fixture.baseUrl}/oauth/google/callback?state=s&code=c`, {
      redirect: 'manual',
    });
    expect(callback.status).toBe(302);
    const location = new URL(requiredHeader(callback, 'location'));
    expect(location.searchParams.get('error')).toBe('server_error');
    expect(location.searchParams.get('state')).toBe('client-state');
    expect(location.searchParams.get('iss')).toBe(fixture.baseUrl);
    expect(fixture.store.getAuthorizationRequest(consent.requestId)).toBeUndefined();
  });

  it('rate limits by socket IP unless a fixed trusted proxy hop count is configured', async () => {
    const untrusted = await startServer({
      abuseProtection: {
        perIpRequestLimit: 1,
        globalRequestLimit: 100,
        perIpConcurrencyLimit: 8,
        globalConcurrencyLimit: 128,
        trustedProxyHops: 0,
      },
    });
    const metadataPath = '/.well-known/oauth-authorization-server';
    expect((await fetch(`${untrusted.baseUrl}${metadataPath}`, {
      headers: { 'x-forwarded-for': '198.51.100.1' },
    })).status).toBe(200);
    const spoofed = await fetch(`${untrusted.baseUrl}${metadataPath}`, {
      headers: { 'x-forwarded-for': '203.0.113.2' },
    });
    expect(spoofed.status).toBe(429);
    expect(spoofed.headers.get('retry-after')).toMatch(/^\d+$/u);
    expect(spoofed.headers.get('cache-control')).toBe('no-store');

    const trusted = await startServer({
      abuseProtection: {
        perIpRequestLimit: 1,
        globalRequestLimit: 100,
        perIpConcurrencyLimit: 8,
        globalConcurrencyLimit: 128,
        trustedProxyHops: 1,
      },
    });
    expect((await fetch(`${trusted.baseUrl}${metadataPath}`, {
      headers: { 'x-forwarded-for': '192.0.2.1, 198.51.100.10' },
    })).status).toBe(200);
    expect((await fetch(`${trusted.baseUrl}${metadataPath}`, {
      headers: { 'x-forwarded-for': '192.0.2.2, 198.51.100.10' },
    })).status).toBe(429);
    expect((await fetch(`${trusted.baseUrl}${metadataPath}`, {
      headers: { 'x-forwarded-for': '192.0.2.2, 198.51.100.11' },
    })).status).toBe(200);
  });

  it('limits in-flight requests globally and releases capacity when a response finishes', async () => {
    const gate = { started: createDeferred(), release: createDeferred() };
    const fixture = await startServer({
      abuseProtection: {
        perIpRequestLimit: 100,
        globalRequestLimit: 100,
        perIpConcurrencyLimit: 10,
        globalConcurrencyLimit: 1,
      },
      mcpGate: gate,
    });
    const first = fetch(`${fixture.baseUrl}/mcp`);
    await gate.started.promise;
    const overloaded = await fetch(`${fixture.baseUrl}/.well-known/oauth-authorization-server`);
    expect(overloaded.status).toBe(429);
    expect(overloaded.headers.get('retry-after')).toBe('1');
    gate.release.resolve();
    expect((await first).status).toBe(200);
    expect((await fetch(`${fixture.baseUrl}/.well-known/oauth-authorization-server`)).status).toBe(200);
  });

  it('applies a separate DCR quota before capacity and cannot bypass it with a trailing slash', async () => {
    const fixture = await startServer({
      abuseProtection: {
        perIpRequestLimit: 100,
        globalRequestLimit: 100,
        perIpConcurrencyLimit: 8,
        globalConcurrencyLimit: 128,
      },
      registrationAbuseProtection: {
        perIpRequestLimit: 2,
        globalRequestLimit: 100,
      },
      dynamicClientLimit: 20,
    });
    expect((await postRegistration(fixture.baseUrl)).status).toBe(201);
    expect((await postRegistration(fixture.baseUrl)).status).toBe(201);
    const limited = await postRegistration(fixture.baseUrl, '/oauth/register/');
    expect(limited.status).toBe(429);
    expect(limited.headers.get('retry-after')).toMatch(/^\d+$/u);
    expect(fixture.store.clientCount()).toBe(2);
    // The stricter registration bucket does not consume ordinary MCP capacity.
    expect((await fetch(`${fixture.baseUrl}/mcp`, { method: 'POST' })).status).toBe(401);
  });

  it('enforces the global DCR quota across trusted client IPs', async () => {
    const fixture = await startServer({
      abuseProtection: {
        perIpRequestLimit: 100,
        globalRequestLimit: 100,
        perIpConcurrencyLimit: 8,
        globalConcurrencyLimit: 128,
        trustedProxyHops: 1,
      },
      registrationAbuseProtection: {
        perIpRequestLimit: 100,
        globalRequestLimit: 2,
      },
      dynamicClientLimit: 20,
    });
    expect((await postRegistration(fixture.baseUrl, '/oauth/register', '198.51.100.1')).status).toBe(201);
    expect((await postRegistration(fixture.baseUrl, '/oauth/register', '198.51.100.2')).status).toBe(201);
    const globalLimit = await postRegistration(fixture.baseUrl, '/oauth/register', '198.51.100.3');
    expect(globalLimit.status).toBe(429);
    expect(globalLimit.headers.get('retry-after')).toMatch(/^\d+$/u);
  });

  it('caps DCR, prunes inactive clients, ignores client-supplied trust, and touches authorization use', async () => {
    const fixture = await startServer({
      abuseProtection: {
        perIpRequestLimit: 100,
        globalRequestLimit: 100,
        perIpConcurrencyLimit: 8,
        globalConcurrencyLimit: 128,
      },
      registrationAbuseProtection: {
        perIpRequestLimit: 100,
        globalRequestLimit: 100,
      },
      dynamicClientLimit: 1,
      dynamicClientMaxIdleMs: 1_000,
    });
    const firstResponse = await postRegistration(fixture.baseUrl, '/oauth/register', undefined, {
      trust_level: 'verified',
      registration_source: 'admin',
      last_used_at: Number.MAX_SAFE_INTEGER,
    });
    expect(firstResponse.status).toBe(201);
    const first = await firstResponse.json() as RegisteredClient;
    expect(fixture.store.getOAuthClient(first.client_id)).toMatchObject({
      trustLevel: 'unverified',
      registrationSource: 'dynamic',
    });

    const capped = await postRegistration(fixture.baseUrl);
    expect(capped.status).toBe(429);
    expect(capped.headers.get('retry-after')).toBe('3600');

    fixture.store.ageOAuthClient(first.client_id, Date.now() - 2_000);
    const secondResponse = await postRegistration(fixture.baseUrl);
    expect(secondResponse.status).toBe(201);
    const second = await secondResponse.json() as RegisteredClient;
    expect(fixture.store.getOAuthClient(first.client_id)).toBeUndefined();

    fixture.store.ageOAuthClient(second.client_id, 1);
    const consent = await getConsent(fixture, second, 't'.repeat(64));
    expect(consent.response.status).toBe(200);
    expect(fixture.store.getOAuthClient(second.client_id)?.lastUsedAt).toBeGreaterThan(1);
  });

  it('returns invalid_target for refresh resource errors and invalid_client for unknown clients', async () => {
    const fixture = await startServer();
    const wrongTarget = await fetch(`${fixture.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'unknown',
        refresh_token: 'opaque-token',
        resource: `${fixture.baseUrl}/wrong`,
      }),
    });
    expect(wrongTarget.status).toBe(400);
    await expect(wrongTarget.json()).resolves.toMatchObject({ error: 'invalid_target' });

    const unknown = await fetch(`${fixture.baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: 'unknown',
        refresh_token: 'opaque-token',
        resource: fixture.resource,
      }),
    });
    expect(unknown.status).toBe(401);
    await expect(unknown.json()).resolves.toMatchObject({ error: 'invalid_client' });
  });
});

interface FakeRefreshRecord extends OAuthRefreshGrant {
  revoked: boolean;
}

class FakeOAuthStore implements OAuthStore {
  readonly #clients = new Map<string, OAuthClient>();
  readonly #requests = new Map<string, OAuthAuthorizationRequest>();
  readonly #codes = new Map<string, OAuthAuthorizationCode>();
  readonly #accessTokens = new Map<string, OAuthAccessGrant>();
  readonly #refreshTokens = new Map<string, FakeRefreshRecord>();
  public failNextAuthorizationCodeIssue = false;

  public saveOAuthClient(client: OAuthClient): void {
    this.#clients.set(client.clientId, client);
  }

  public registerDynamicOAuthClient(
    client: OAuthClient,
    options: { maxClients: number; inactiveBefore: number; now?: number },
  ): boolean {
    const now = options.now ?? Date.now();
    this.pruneInactiveClients(options.inactiveBefore, now);
    if (this.#clients.size >= options.maxClients) {
      return false;
    }
    this.saveOAuthClient(client);
    return true;
  }

  public saveCimdOAuthClient(client: OAuthClient, options: { maxClients: number; inactiveBefore: number; now?: number }): boolean {
    if (this.#clients.has(client.clientId)) { this.saveOAuthClient(client); return true; }
    return this.registerDynamicOAuthClient(client, options);
  }

  public getOAuthClient(clientId: string): OAuthClient | undefined {
    return this.#clients.get(clientId);
  }

  public touchOAuthClient(clientId: string, now = Date.now()): boolean {
    const client = this.#clients.get(clientId);
    if (client === undefined) {
      return false;
    }
    this.#clients.set(clientId, { ...client, lastUsedAt: Math.max(client.lastUsedAt, now) });
    return true;
  }

  public ageOAuthClient(clientId: string, lastUsedAt: number): void {
    const client = this.#clients.get(clientId);
    if (client !== undefined) {
      this.#clients.set(clientId, { ...client, lastUsedAt });
    }
  }

  public clientCount(): number {
    return this.#clients.size;
  }

  public saveAuthorizationRequest(request: OAuthAuthorizationRequest): void {
    this.#requests.set(request.id, request);
  }

  public getAuthorizationRequest(id: string, now = Date.now()): OAuthAuthorizationRequest | undefined {
    const request = this.#requests.get(id);
    return request !== undefined && request.expiresAt > now ? request : undefined;
  }

  public confirmAuthorizationRequest(
    id: string,
    now = Date.now(),
  ): OAuthAuthorizationRequest | undefined {
    const request = this.getAuthorizationRequest(id, now);
    if (request === undefined) {
      return undefined;
    }
    const confirmed = { ...request, redirectConfirmed: true };
    this.#requests.set(id, confirmed);
    return confirmed;
  }

  public consumeAuthorizationRequest(id: string, now = Date.now()): OAuthAuthorizationRequest | undefined {
    const request = this.getAuthorizationRequest(id, now);
    if (request !== undefined) {
      this.#requests.delete(id);
    }
    return request;
  }

  public consumeAuthorizationRequestAndSaveCode(
    input: IssueAuthorizationCodeInput,
  ): OAuthAuthorizationRequest | undefined {
    const request = this.getAuthorizationRequest(input.authorizationRequestId, input.now);
    if (request === undefined || !request.redirectConfirmed) {
      return undefined;
    }
    if (this.failNextAuthorizationCodeIssue) {
      this.failNextAuthorizationCodeIssue = false;
      throw new Error('Simulated transactional authorization-code insert failure.');
    }
    this.#codes.set(input.rawCode, {
      clientId: request.clientId,
      principalId: input.principalId,
      redirectUri: request.redirectUri,
      codeChallenge: request.codeChallenge,
      scope: request.scope,
      resource: request.resource,
      expiresAt: input.expiresAt,
    });
    this.#requests.delete(input.authorizationRequestId);
    return request;
  }

  public saveAuthorizationCode(rawCode: string, grant: OAuthAuthorizationCode): void {
    this.#codes.set(rawCode, grant);
  }

  public consumeAuthorizationCode(rawCode: string, now = Date.now()): OAuthAuthorizationCode | undefined {
    const code = this.#codes.get(rawCode);
    if (code !== undefined) {
      this.#codes.delete(rawCode);
    }
    return code !== undefined && code.expiresAt > now ? code : undefined;
  }

  public redeemAuthorizationCode(
    input: RedeemAuthorizationCodeInput,
  ): OAuthIssuedTokenGrants | undefined {
    const now = input.now ?? Date.now();
    const code = this.#codes.get(input.rawCode);
    if (
      code === undefined
      || code.expiresAt <= now
      || code.clientId !== input.clientId
      || code.redirectUri !== input.redirectUri
      || code.codeChallenge !== input.codeChallenge
      || code.resource !== input.resource
      || code.scope.split(' ').some((scope) => !input.supportedScopes.includes(scope))
    ) {
      return undefined;
    }
    const accessGrant: OAuthAccessGrant = {
      clientId: code.clientId,
      principalId: code.principalId,
      scope: code.scope,
      resource: code.resource,
      ...(input.refresh === undefined ? {} : { refreshFamilyId: input.refresh.familyId }),
      expiresAt: input.accessExpiresAt,
    };
    this.#accessTokens.set(input.rawAccessToken, accessGrant);
    this.#codes.delete(input.rawCode);
    if (input.refresh === undefined) {
      return { accessGrant };
    }
    const refreshGrant: OAuthRefreshGrant = {
      familyId: input.refresh.familyId,
      clientId: code.clientId,
      principalId: code.principalId,
      scope: code.scope,
      resource: code.resource,
      expiresAt: input.refresh.expiresAt,
    };
    this.#refreshTokens.set(input.refresh.rawToken, { ...refreshGrant, revoked: false });
    return { accessGrant, refreshGrant };
  }

  public saveAccessToken(rawToken: string, grant: OAuthAccessGrant): void {
    this.#accessTokens.set(rawToken, grant);
  }

  public getAccessToken(rawToken: string, now = Date.now()): OAuthAccessGrant | undefined {
    const grant = this.#accessTokens.get(rawToken);
    return grant !== undefined && grant.expiresAt > now ? grant : undefined;
  }

  public saveRefreshToken(rawToken: string, grant: OAuthRefreshGrant): void {
    this.#refreshTokens.set(rawToken, { ...grant, revoked: false });
  }

  public getRefreshToken(rawToken: string, now = Date.now()): OAuthRefreshGrant | undefined {
    const grant = this.#refreshTokens.get(rawToken);
    return grant !== undefined && !grant.revoked && grant.expiresAt > now ? grant : undefined;
  }

  public redeemRefreshToken(input: RedeemRefreshTokenInput): OAuthRefreshRedemptionResult {
    const now = input.now ?? Date.now();
    const current = this.#refreshTokens.get(input.rawRefreshToken);
    if (
      current === undefined
      || current.expiresAt <= now
      || current.clientId !== input.clientId
      || current.resource !== input.resource
      || (input.requestedScope !== undefined && input.requestedScope !== current.scope)
    ) {
      return { status: 'invalid' };
    }
    if (current.revoked) {
      this.revokeFamily(current.familyId, current.clientId);
      return { status: 'replay' };
    }
    current.revoked = true;
    const refreshGrant: OAuthRefreshGrant = {
      familyId: current.familyId,
      clientId: current.clientId,
      principalId: current.principalId,
      scope: current.scope,
      resource: current.resource,
      expiresAt: input.refreshExpiresAt,
    };
    this.#refreshTokens.set(input.replacementRawRefreshToken, { ...refreshGrant, revoked: false });
    const accessGrant: OAuthAccessGrant = {
      clientId: current.clientId,
      principalId: current.principalId,
      scope: current.scope,
      resource: current.resource,
      refreshFamilyId: current.familyId,
      expiresAt: input.accessExpiresAt,
    };
    this.#accessTokens.set(input.rawAccessToken, accessGrant);
    return { status: 'issued', accessGrant, refreshGrant };
  }

  public rotateRefreshToken(
    rawToken: string,
    replacementRawToken: string,
    replacementExpiresAt: number,
    now = Date.now(),
  ): OAuthRefreshGrant | undefined {
    const current = this.#refreshTokens.get(rawToken);
    if (current === undefined || current.expiresAt <= now) {
      return undefined;
    }
    if (current.revoked) {
      this.revokeFamily(current.familyId, current.clientId);
      return undefined;
    }
    current.revoked = true;
    this.#refreshTokens.set(replacementRawToken, {
      clientId: current.clientId,
      principalId: current.principalId,
      scope: current.scope,
      resource: current.resource,
      familyId: current.familyId,
      expiresAt: replacementExpiresAt,
      revoked: false,
    });
    return current;
  }

  public revokeToken(rawToken: string): void {
    this.#accessTokens.delete(rawToken);
    const refresh = this.#refreshTokens.get(rawToken);
    if (refresh !== undefined) {
      this.revokeFamily(refresh.familyId, refresh.clientId);
    }
  }

  public revokeTokenForClient(rawToken: string, clientId: string): boolean {
    const access = this.#accessTokens.get(rawToken);
    if (access?.clientId === clientId) {
      this.#accessTokens.delete(rawToken);
      return true;
    }
    const refresh = this.#refreshTokens.get(rawToken);
    if (refresh?.clientId !== clientId) {
      return false;
    }
    this.revokeFamily(refresh.familyId, clientId);
    return true;
  }

  private revokeFamily(familyId: string, clientId: string): void {
    for (const record of this.#refreshTokens.values()) {
      if (record.familyId === familyId && record.clientId === clientId) {
        record.revoked = true;
      }
    }
    for (const [token, grant] of this.#accessTokens) {
      if (grant.refreshFamilyId === familyId && grant.clientId === clientId) {
        this.#accessTokens.delete(token);
      }
    }
  }

  private pruneInactiveClients(inactiveBefore: number, now: number): void {
    for (const [clientId, client] of this.#clients) {
      if (client.lastUsedAt >= inactiveBefore) {
        continue;
      }
      const hasRequest = [...this.#requests.values()]
        .some((request) => request.clientId === clientId && request.expiresAt > now);
      const hasCode = [...this.#codes.values()]
        .some((code) => code.clientId === clientId && code.expiresAt > now);
      const hasAccess = [...this.#accessTokens.values()]
        .some((grant) => grant.clientId === clientId && grant.expiresAt > now);
      const hasRefresh = [...this.#refreshTokens.values()]
        .some((grant) => grant.clientId === clientId && !grant.revoked && grant.expiresAt > now);
      if (!hasRequest && !hasCode && !hasAccess && !hasRefresh) {
        this.#clients.delete(clientId);
      }
    }
  }
}

class FakeGoogleBroker implements RemoteGoogleOAuthBroker {
  public authorizationRequestId: string | undefined;
  public redirectUri: string | undefined;
  public completedRedirectUri: string | undefined;
  public denyNext = false;

  public constructor(public readonly principal: Principal) {}

  public beginRemote(authorizationRequestId: string, redirectUri: string): GoogleAuthorizationStart {
    this.authorizationRequestId = authorizationRequestId;
    this.redirectUri = redirectUri;
    return {
      attemptId: 'google-attempt',
      authorizationUrl: new URL('https://accounts.google.test/authorize'),
      expiresAt: Date.now() + 60_000,
    };
  }

  public async completeRemote(expectedRedirectUri: string): Promise<GoogleAuthorizationResult> {
    this.completedRedirectUri = expectedRedirectUri;
    const authorizationRequestId = this.authorizationRequestId;
    if (authorizationRequestId === undefined || this.redirectUri === undefined) {
      throw new Error('No Google authorization attempt was started.');
    }
    const attempt = {
      id: 'google-attempt',
      flow: 'remote-login' as const,
      authorizationRequestId,
      redirectUri: this.redirectUri,
      codeVerifier: 'provider-verifier',
      nonce: 'provider-nonce',
      expiresAt: Date.now() + 60_000,
      createdAt: Date.now(),
    };
    if (this.denyNext) {
      this.denyNext = false;
      throw new GoogleAuthorizationError('access_denied', 'Denied by test provider.', { attempt });
    }
    return Promise.resolve({
      attempt,
      principal: this.principal,
      connection: {
        connectionId: 'fixture-generation',
        principalId: this.principal.id,
        googleClientId: 'google-client',
        googleSubject: 'google-subject',
        email: 'person@example.test',
        scopes: ['https://www.googleapis.com/auth/gmail.modify'],
        tokens: { refreshToken: 'not-exposed-by-router' },
        createdAt: Date.now(),
        updatedAt: Date.now(),
      },
    });
  }
}

async function startServer(options: StartServerOptions = {}): Promise<RunningServer> {
  const app = express();
  const server = createServer(app);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('The test server did not bind to TCP.');
  }
  const baseUrl = `http://127.0.0.1:${address.port}`;
  const store = new FakeOAuthStore();
  const principal: Principal = {
    id: `principal-${address.port}`,
    tenantId: 'default',
    issuer: 'https://accounts.google.com',
    subject: `subject-${address.port}`,
    email: 'person@example.test',
    createdAt: Date.now(),
    updatedAt: Date.now(),
  };
  const broker = new FakeGoogleBroker(principal);
  const oauth = createOAuthRouter({
    publicBaseUrl: baseUrl,
    allowInsecureHttp: true,
    store,
    googleBroker: broker,
    logger: new Logger('error'),
    ...(options.abuseProtection === undefined
      ? {}
      : { abuseProtection: options.abuseProtection }),
    ...(options.registrationAbuseProtection === undefined
      ? {}
      : { registrationAbuseProtection: options.registrationAbuseProtection }),
    ...(options.dynamicClientLimit === undefined
      ? {}
      : { dynamicClientLimit: options.dynamicClientLimit }),
    ...(options.dynamicClientMaxIdleMs === undefined
      ? {}
      : { dynamicClientMaxIdleMs: options.dynamicClientMaxIdleMs }),
    accessTokenTtlMs: 60_000,
    refreshTokenTtlMs: 120_000,
  });
  app.use(oauth.router);
  if (options.mcpGate !== undefined) {
    app.get('/mcp', (_request, response) => {
      options.mcpGate?.started.resolve();
      void options.mcpGate?.release.promise.then(() => response.json({ ok: true }));
    });
  }
  app.post('/mcp', requireOAuthAccessToken({
    store,
    urls: oauth.urls,
    requiredScopes: ['mcp'],
  }), (_request, response) => {
    const grant = response.locals['mcpGmailOAuthGrant'] as { principalId: string };
    response.json({ principalId: grant.principalId });
  });
  const fixture = { baseUrl, resource: `${baseUrl}/mcp`, store, broker, server };
  running.push(fixture);
  return fixture;
}

async function registerClient(baseUrl: string): Promise<RegisteredClient> {
  const response = await postRegistration(baseUrl);
  expect(response.status).toBe(201);
  return response.json() as Promise<RegisteredClient>;
}

function postRegistration(
  baseUrl: string,
  path = '/oauth/register',
  forwardedFor?: string,
  additionalMetadata: Record<string, unknown> = {},
): Promise<Response> {
  return fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(forwardedFor === undefined ? {} : { 'x-forwarded-for': forwardedFor }),
    },
    body: JSON.stringify({
      client_name: '<script>not executable</script>',
      redirect_uris: ['http://127.0.0.1:9876/callback'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
      ...additionalMetadata,
    }),
  });
}

async function getConsent(
  fixture: RunningServer,
  client: RegisteredClient,
  verifier: string,
): Promise<{
  response: Response;
  cookie: string;
  requestId: string;
  csrfToken: string;
  html: string;
}> {
  const url = new URL('/oauth/authorize', fixture.baseUrl);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: client.client_id,
    redirect_uri: client.redirect_uris[0] ?? '',
    code_challenge: pkceChallenge(verifier),
    code_challenge_method: 'S256',
    state: 'client-state',
    scope: 'mcp',
    resource: fixture.resource,
  }).toString();
  const response = await fetch(url);
  const html = await response.text();
  return {
    response,
    cookie: requiredHeader(response, 'set-cookie'),
    requestId: hiddenValue(html, 'request_id'),
    csrfToken: hiddenValue(html, 'csrf_token'),
    html,
  };
}

async function approveConsent(
  fixture: RunningServer,
  consent: { cookie: string; requestId: string; csrfToken: string },
): Promise<void> {
  const response = await fetch(`${fixture.baseUrl}/oauth/authorize`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: consent.cookie,
    },
    body: new URLSearchParams({
      request_id: consent.requestId,
      csrf_token: consent.csrfToken,
      decision: 'approve',
    }),
  });
  expect(response.status).toBe(303);
}

async function exchangeCode(
  fixture: RunningServer,
  client: RegisteredClient,
  code: string,
  verifier: string,
): Promise<TokenResponse> {
  const response = await fetch(`${fixture.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      code,
      redirect_uri: client.redirect_uris[0] ?? '',
      code_verifier: verifier,
      resource: fixture.resource,
    }),
  });
  expect(response.status).toBe(200);
  return response.json() as Promise<TokenResponse>;
}

function refresh(
  fixture: RunningServer,
  client: RegisteredClient,
  refreshToken: string,
): Promise<Response> {
  return fetch(`${fixture.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: refreshToken,
      resource: fixture.resource,
    }),
  });
}

async function fetchJson<T>(url: string): Promise<T> {
  const response = await fetch(url);
  expect(response.status).toBe(200);
  return response.json() as Promise<T>;
}

function hiddenValue(html: string, name: string): string {
  const match = new RegExp(`name="${name}" value="([^"]+)"`, 'u').exec(html);
  if (match?.[1] === undefined) {
    throw new Error(`Missing hidden field: ${name}`);
  }
  return match[1];
}

function requiredHeader(response: Response, name: string): string {
  const value = response.headers.get(name);
  if (value === null) {
    throw new Error(`Missing response header: ${name}`);
  }
  return value;
}

function createDeferred(): Deferred {
  let resolvePromise: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    resolvePromise = resolve;
  });
  return {
    promise,
    resolve: () => resolvePromise?.(),
  };
}
