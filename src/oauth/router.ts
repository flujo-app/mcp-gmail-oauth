import { randomUUID } from 'node:crypto';
import { CimdResolver, type CimdNetworkOptions } from './cimd.js';

import {
  Router,
  json,
  urlencoded,
  type ErrorRequestHandler,
  type Request,
  type Response,
} from 'express';

import {
  GoogleAuthorizationError,
  type GoogleAuthorizationCallback,
  type GoogleAuthorizationResult,
  type GoogleAuthorizationStart,
  type GoogleOAuthBroker,
} from '../auth/google-oauth.js';
import type { SqliteStore } from '../storage/sqlite-store.js';
import type { OAuthAuthorizationRequest, OAuthClient } from '../storage/types.js';
import { constantTimeEqual, pkceChallenge, randomToken, sha256 } from '../util/crypto.js';
import type { Logger } from '../util/logger.js';
import {
  createOAuthAbuseProtection,
  type OAuthAbuseProtectionOptions,
} from './abuse-protection.js';
import {
  DEFAULT_OAUTH_DYNAMIC_CLIENT_LIMIT,
  DEFAULT_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS,
  DEFAULT_OAUTH_DCR_RATE_LIMIT_PER_IP,
  DEFAULT_OAUTH_DCR_RATE_LIMIT_WINDOW_MS,
  DEFAULT_OAUTH_GLOBAL_DCR_RATE_LIMIT,
  MILLISECONDS_PER_DAY,
} from './defaults.js';
import {
  DEFAULT_MCP_RESOURCE_PATH,
  DEFAULT_MCP_SCOPE,
  createAuthorizationServerMetadata,
  createOAuthServerUrls,
  createProtectedResourceMetadata,
  type OAuthServerUrls,
} from './metadata.js';

const AUTHORIZATION_REQUEST_TTL_MS = 10 * 60 * 1_000;
const AUTHORIZATION_CODE_TTL_MS = 5 * 60 * 1_000;
const ACCESS_TOKEN_TTL_MS = 60 * 60 * 1_000;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1_000;
const MAX_FORM_BYTES = '16kb';
const MAX_JSON_BYTES = '32kb';
const PKCE_PATTERN = /^[A-Za-z0-9_-]{43}$/u;
const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/u;

export interface RemoteGoogleOAuthBroker {
  beginRemote(authorizationRequestId: string, redirectUri: string): GoogleAuthorizationStart;
  completeRemote(
    expectedRedirectUri: string,
    input: GoogleAuthorizationCallback,
  ): Promise<GoogleAuthorizationResult>;
}

export interface OAuthRouterOptions {
  publicBaseUrl: URL | string;
  store: OAuthStore;
  googleBroker: Pick<GoogleOAuthBroker, 'beginRemote' | 'completeRemote'> | RemoteGoogleOAuthBroker;
  logger: Logger;
  resourcePath?: string;
  scopes?: readonly string[];
  allowInsecureHttp?: boolean;
  abuseProtection?: OAuthAbuseProtectionOptions;
  registrationAbuseProtection?: OAuthAbuseProtectionOptions;
  dynamicClientLimit?: number;
  dynamicClientMaxIdleMs?: number;
  accessTokenTtlMs?: number;
  refreshTokenTtlMs?: number;
  cimdNetwork?: CimdNetworkOptions;
}

export type OAuthStore = Pick<
  SqliteStore,
  | 'saveOAuthClient'
  | 'saveCimdOAuthClient'
  | 'registerDynamicOAuthClient'
  | 'getOAuthClient'
  | 'touchOAuthClient'
  | 'saveAuthorizationRequest'
  | 'getAuthorizationRequest'
  | 'confirmAuthorizationRequest'
  | 'consumeAuthorizationRequest'
  | 'consumeAuthorizationRequestAndSaveCode'
  | 'redeemAuthorizationCode'
  | 'redeemRefreshToken'
  | 'getAccessToken'
  | 'revokeTokenForClient'
>;

export interface OAuthRouterResult {
  router: Router;
  urls: OAuthServerUrls;
  close(): void;
}

export function createOAuthRouter(options: OAuthRouterOptions): OAuthRouterResult {
  const urls = createOAuthServerUrls(
    options.publicBaseUrl,
    options.resourcePath ?? DEFAULT_MCP_RESOURCE_PATH,
    options.allowInsecureHttp ?? false,
  );
  const scopes = normalizeSupportedScopes(options.scopes ?? [DEFAULT_MCP_SCOPE]);
  const accessTokenTtlMs = positiveTtl(options.accessTokenTtlMs, ACCESS_TOKEN_TTL_MS);
  const refreshTokenTtlMs = positiveTtl(options.refreshTokenTtlMs, REFRESH_TOKEN_TTL_MS);
  const dynamicClientLimit = boundedPositiveInteger(
    'dynamicClientLimit',
    options.dynamicClientLimit ?? DEFAULT_OAUTH_DYNAMIC_CLIENT_LIMIT,
    1_000_000,
  );
  const dynamicClientMaxIdleMs = positiveTtl(
    options.dynamicClientMaxIdleMs,
    DEFAULT_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS * MILLISECONDS_PER_DAY,
  );
  const router = Router();
  const cimd = new CimdResolver((document) => {
    const metadata = parseClientMetadata(document);
    if ('error' in metadata) throw new Error(metadata.description);
    return metadata;
  }, options.cimdNetwork);
  const ensureCimd = async (value: unknown, response: Response): Promise<boolean> => {
    if (typeof value !== 'string' || !value.includes('://')) return true;
    try {
      const metadata = await cimd.resolve(value);
      const now = Date.now();
      if (!options.store.saveCimdOAuthClient({
        ...metadata, clientId: value, tokenEndpointAuthMethod: 'none',
        registrationSource: 'dynamic', registrationMethod: 'cimd', trustLevel: 'unverified',
        lastUsedAt: now, createdAt: now,
      }, { maxClients: dynamicClientLimit, inactiveBefore: now - dynamicClientMaxIdleMs, now })) {
        sendOAuthError(response, 'temporarily_unavailable', 'Client registration capacity reached.', 429);
        return false;
      }
      return true;
    } catch {
      sendOAuthError(response, 'invalid_client', 'Unable to validate the HTTPS client metadata document.');
      return false;
    }
  };

  const abuseProtection = createOAuthAbuseProtection(options.abuseProtection);
  const registrationAbuseProtection = createOAuthAbuseProtection({
    windowMs: DEFAULT_OAUTH_DCR_RATE_LIMIT_WINDOW_MS,
    perIpRequestLimit: DEFAULT_OAUTH_DCR_RATE_LIMIT_PER_IP,
    globalRequestLimit: DEFAULT_OAUTH_GLOBAL_DCR_RATE_LIMIT,
    ...(options.abuseProtection?.trustedProxyHops === undefined
      ? {}
      : { trustedProxyHops: options.abuseProtection.trustedProxyHops }),
    ...options.registrationAbuseProtection,
  });
  // The router is mounted at the application root and MCP is registered after
  // it, so this protects OAuth, metadata, MCP, and non-strict trailing-slash
  // route variants without relying on attacker-controlled path normalization.
  router.use(abuseProtection);

  router.get(new URL(urls.protectedResourceMetadata).pathname, (_request, response) => {
    response.set('Cache-Control', 'public, max-age=3600');
    response.json(createProtectedResourceMetadata(urls, scopes));
  });

  router.get(new URL(urls.authorizationServerMetadata).pathname, (_request, response) => {
    response.set('Cache-Control', 'public, max-age=3600');
    response.json(createAuthorizationServerMetadata(urls, scopes));
  });

  router.post(
    new URL(urls.registrationEndpoint).pathname,
    registrationAbuseProtection,
    json({ limit: MAX_JSON_BYTES, type: 'application/json' }),
    (request, response) => registerClient(
      request,
      response,
      options.store,
      dynamicClientLimit,
      dynamicClientMaxIdleMs,
    ),
  );

  router.get(new URL(urls.authorizationEndpoint).pathname, async (request, response) => {
    if (!await ensureCimd(singleValueRecord(request.query)['client_id'], response)) return;
    beginAuthorization(request, response, options.store, urls, scopes);
  });

  router.post(
    new URL(urls.authorizationEndpoint).pathname,
    urlencoded({ extended: false, limit: MAX_FORM_BYTES, type: 'application/x-www-form-urlencoded' }),
    (request, response) => {
      submitConsent(request, response, options.store, options.googleBroker, urls);
    },
  );

  router.get(new URL(urls.googleCallbackEndpoint).pathname, async (request, response) => {
    await completeGoogleAuthorization(
      request,
      response,
      options.store,
      options.googleBroker,
      options.logger,
      urls,
    );
  });

  router.post(
    new URL(urls.tokenEndpoint).pathname,
    urlencoded({ extended: false, limit: MAX_FORM_BYTES, type: 'application/x-www-form-urlencoded' }),
    async (request, response) => {
      if (!await ensureCimd(singleValueRecord(request.body)['client_id'], response)) return;
      exchangeToken(
        request,
        response,
        options.store,
        urls,
        scopes,
        accessTokenTtlMs,
        refreshTokenTtlMs,
      );
    },
  );

  router.post(
    new URL(urls.revocationEndpoint).pathname,
    urlencoded({ extended: false, limit: MAX_FORM_BYTES, type: 'application/x-www-form-urlencoded' }),
    (request, response) => revokeToken(request, response, options.store),
  );

  const parseErrorHandler: ErrorRequestHandler = (error, _request, response, _next) => {
    if (isBodyParseError(error)) {
      sendOAuthError(response, 'invalid_request', 'The request body is malformed.');
      return;
    }
    options.logger.error('Unhandled OAuth endpoint error.', {
      error: error instanceof Error ? error.message : 'Unknown error',
    });
    if (!response.headersSent) {
      sendOAuthError(response, 'server_error', 'The authorization server could not process the request.', 500);
    }
  };
  router.use(parseErrorHandler);

  return { router, urls, close: () => cimd.close() };
}

function registerClient(
  request: Request,
  response: Response,
  store: OAuthStore,
  dynamicClientLimit: number,
  dynamicClientMaxIdleMs: number,
): void {
  if (!request.is('application/json')) {
    sendOAuthError(response, 'invalid_client_metadata', 'Content-Type must be application/json.');
    return;
  }
  const metadata = parseClientMetadata(request.body as unknown);
  if ('error' in metadata) {
    sendOAuthError(response, metadata.error, metadata.description);
    return;
  }

  const now = Date.now();
  const client: OAuthClient = {
    clientId: randomToken(24),
    ...(metadata.clientName === undefined ? {} : { clientName: metadata.clientName }),
    ...(metadata.clientUri === undefined ? {} : { clientUri: metadata.clientUri }),
    redirectUris: metadata.redirectUris,
    grantTypes: metadata.grantTypes,
    responseTypes: metadata.responseTypes,
    tokenEndpointAuthMethod: 'none',
    registrationSource: 'dynamic',
    trustLevel: 'unverified',
    lastUsedAt: now,
    createdAt: now,
  };
  const registered = store.registerDynamicOAuthClient(client, {
    maxClients: dynamicClientLimit,
    inactiveBefore: now - dynamicClientMaxIdleMs,
    now,
  });
  if (!registered) {
    response.set('Cache-Control', 'no-store');
    response.set('Retry-After', '3600');
    response.status(429).json({
      error: 'temporarily_unavailable',
      error_description: 'The dynamic client registration capacity has been reached.',
    });
    return;
  }
  response.set('Cache-Control', 'no-store');
  response.status(201).json({
    client_id: client.clientId,
    client_id_issued_at: Math.floor(now / 1_000),
    ...(client.clientName === undefined ? {} : { client_name: client.clientName }),
    ...(client.clientUri === undefined ? {} : { client_uri: client.clientUri }),
    redirect_uris: client.redirectUris,
    grant_types: client.grantTypes,
    response_types: client.responseTypes,
    token_endpoint_auth_method: client.tokenEndpointAuthMethod,
  });
}

function beginAuthorization(
  request: Request,
  response: Response,
  store: OAuthStore,
  urls: OAuthServerUrls,
  supportedScopes: readonly string[],
): void {
  const query = singleValueRecord(request.query);
  const clientId = query['client_id'];
  const redirectUri = query['redirect_uri'];
  const client = clientId === undefined ? undefined : store.getOAuthClient(clientId);
  const safeRedirect = client !== undefined
    && redirectUri !== undefined
    && client.redirectUris.includes(redirectUri);

  const fail = (_error: string, description: string): void => {
    // DCR and CIMD client metadata remain unverified claims. RFC
    // 9700 section 4.11.2 permits a local error page in place of an automatic
    // redirect until the user has confirmed the exact destination.
    sendSecureHtml(response, 400, errorPage('Invalid authorization request', description));
  };

  if (client === undefined) {
    fail('invalid_request', 'The client_id is missing or unknown.');
    return;
  }
  if (!safeRedirect || redirectUri === undefined) {
    fail('invalid_request', 'The redirect_uri is not registered for this client.');
    return;
  }
  if (query['response_type'] !== 'code') {
    fail('unsupported_response_type', 'Only response_type=code is supported.');
    return;
  }
  if (query['code_challenge_method'] !== 'S256' || !PKCE_PATTERN.test(query['code_challenge'] ?? '')) {
    fail('invalid_request', 'A valid S256 PKCE code challenge is required.');
    return;
  }
  if (!isBoundedValue(query['state'], 1, 4_096)) {
    fail('invalid_request', 'A non-empty state parameter is required.');
    return;
  }
  if (query['resource'] !== urls.resource) {
    fail('invalid_target', 'The resource parameter does not identify this MCP server.');
    return;
  }
  const scope = validateRequestedScope(query['scope'], supportedScopes);
  if (scope === undefined) {
    fail('invalid_scope', 'The requested scope is not supported.');
    return;
  }

  const id = randomUUID();
  const browserSession = randomToken(32);
  const now = Date.now();
  if (!store.touchOAuthClient(client.clientId, now)) {
    fail('invalid_request', 'The client_id is missing or unknown.');
    return;
  }
  store.saveAuthorizationRequest({
    id,
    clientId: client.clientId,
    redirectUri,
    clientState: query['state'],
    codeChallenge: query['code_challenge'] ?? '',
    scope,
    resource: urls.resource,
    browserSessionHash: sha256(browserSession),
    redirectConfirmed: false,
    expiresAt: now + AUTHORIZATION_REQUEST_TTL_MS,
    createdAt: now,
  });

  response.append('Set-Cookie', serializeBrowserCookie(id, browserSession, urls, false));
  sendSecureHtml(response, 200, consentPage({
    requestId: id,
    csrfToken: browserSession,
    clientName: client.clientName ?? 'An MCP client',
    clientId: client.clientId,
    ...(client.clientUri === undefined ? {} : { clientUri: client.clientUri }),
    redirectUri,
    scope,
    renewableAccess: client.grantTypes.includes('refresh_token'),
    loopbackCallback: isLoopbackUrl(new URL(redirectUri)),
  }));
}

function submitConsent(
  request: Request,
  response: Response,
  store: OAuthStore,
  googleBroker: RemoteGoogleOAuthBroker,
  urls: OAuthServerUrls,
): void {
  if (!request.is('application/x-www-form-urlencoded')) {
    sendSecureHtml(response, 415, errorPage('Unsupported request', 'The consent form has an invalid content type.'));
    return;
  }
  const body = singleValueRecord(request.body as unknown);
  const requestId = body['request_id'];
  const csrfToken = body['csrf_token'];
  if (!isBoundedValue(requestId, 1, 100) || !isBoundedValue(csrfToken, 1, 256)) {
    sendSecureHtml(response, 400, errorPage('Invalid consent request', 'The consent form is incomplete.'));
    return;
  }
  const pending = store.getAuthorizationRequest(requestId);
  const cookie = readCookie(request.header('cookie'), browserCookieName(requestId));
  if (
    pending === undefined
    || cookie === undefined
    || !constantTimeEqual(cookie, csrfToken)
    || !constantTimeEqual(pending.browserSessionHash, sha256(csrfToken))
  ) {
    sendSecureHtml(response, 400, errorPage('Invalid consent request', 'The consent session is invalid or expired.'));
    return;
  }

  const decision = body['decision'];
  if (decision === 'deny') {
    const consumed = store.consumeAuthorizationRequest(requestId);
    if (consumed === undefined) {
      sendSecureHtml(response, 400, errorPage('Expired consent request', 'This authorization request can no longer be used.'));
      return;
    }
    response.append('Set-Cookie', serializeBrowserCookie(requestId, '', urls, true));
    redirectOAuthError(
      response,
      consumed.redirectUri,
      'access_denied',
      'The user denied the authorization request.',
      consumed.clientState,
      urls.issuer,
    );
    return;
  }
  if (decision !== 'approve') {
    sendSecureHtml(response, 400, errorPage('Invalid consent request', 'Choose approve or deny.'));
    return;
  }

  const confirmed = store.confirmAuthorizationRequest(requestId);
  if (confirmed === undefined) {
    sendSecureHtml(response, 400, errorPage(
      'Expired consent request',
      'This authorization request can no longer be used.',
    ));
    return;
  }
  const start = googleBroker.beginRemote(confirmed.id, urls.googleCallbackEndpoint);
  response.append('Set-Cookie', serializeBrowserCookie(requestId, '', urls, true));
  response.redirect(303, start.authorizationUrl.href);
}

async function completeGoogleAuthorization(
  request: Request,
  response: Response,
  store: OAuthStore,
  googleBroker: RemoteGoogleOAuthBroker,
  logger: Logger,
  urls: OAuthServerUrls,
): Promise<void> {
  const query = singleValueRecord(request.query);
  let completedAttempt: GoogleAuthorizationResult['attempt'] | undefined;
  let safeRedirect: OAuthAuthorizationRequest | undefined;
  try {
    const result = await googleBroker.completeRemote(urls.googleCallbackEndpoint, {
      ...(query['state'] === undefined ? {} : { state: query['state'] }),
      ...(query['code'] === undefined ? {} : { code: query['code'] }),
      ...(query['error'] === undefined ? {} : { error: query['error'] }),
      ...(query['error_description'] === undefined
        ? {}
        : { errorDescription: query['error_description'] }),
    });
    completedAttempt = result.attempt;
    const authorizationRequestId = result.attempt.authorizationRequestId;
    if (result.attempt.flow !== 'remote-login' || authorizationRequestId === undefined) {
      throw new Error('The Google callback is not bound to a remote authorization request.');
    }
    const confirmed = store.getAuthorizationRequest(authorizationRequestId);
    if (confirmed === undefined || !confirmed.redirectConfirmed) {
      throw new Error('The MCP authorization request is invalid, expired, or already used.');
    }
    safeRedirect = confirmed;

    const code = randomToken(32);
    const pending = store.consumeAuthorizationRequestAndSaveCode({
      authorizationRequestId,
      rawCode: code,
      principalId: result.principal.id,
      expiresAt: Date.now() + AUTHORIZATION_CODE_TTL_MS,
    });
    if (pending === undefined) {
      throw new Error('The MCP authorization request is invalid, expired, or already used.');
    }
    const location = new URL(pending.redirectUri);
    location.searchParams.set('code', code);
    location.searchParams.set('state', pending.clientState);
    location.searchParams.set('iss', urls.issuer);
    response.set('Cache-Control', 'no-store');
    response.redirect(302, location.href);
  } catch (error) {
    logger.warn('Remote Google authorization callback failed.', {
      reason: error instanceof Error ? error.message : 'Unknown error',
    });
    const boundAttempt = error instanceof GoogleAuthorizationError
      ? error.attempt
      : completedAttempt;
    const authorizationRequestId = boundAttempt?.flow === 'remote-login'
      ? boundAttempt.authorizationRequestId
      : undefined;
    if (authorizationRequestId !== undefined) {
      try {
        safeRedirect ??= store.getAuthorizationRequest(authorizationRequestId);
      } catch (lookupError) {
        logger.error('Unable to recover the state-bound MCP redirect.', {
          reason: lookupError instanceof Error ? lookupError.message : 'Unknown error',
        });
      }
      if (safeRedirect?.redirectConfirmed === true) {
        try {
          store.consumeAuthorizationRequest(authorizationRequestId);
        } catch (consumeError) {
          logger.error('Unable to finalize the failed MCP authorization request.', {
            reason: consumeError instanceof Error ? consumeError.message : 'Unknown error',
          });
        }
        redirectOAuthError(
          response,
          safeRedirect.redirectUri,
          error instanceof GoogleAuthorizationError && error.reason === 'access_denied'
            ? 'access_denied'
            : 'server_error',
          error instanceof GoogleAuthorizationError && error.reason === 'access_denied'
            ? 'Google authorization was denied.'
            : 'Google sign-in could not be completed.',
          safeRedirect.clientState,
          urls.issuer,
        );
        return;
      }
    }
    sendSecureHtml(
      response,
      400,
      errorPage('Google sign-in failed', 'The sign-in could not be completed. Return to your MCP client and try again.'),
    );
  }
}

function exchangeToken(
  request: Request,
  response: Response,
  store: OAuthStore,
  urls: OAuthServerUrls,
  supportedScopes: readonly string[],
  accessTokenTtlMs: number,
  refreshTokenTtlMs: number,
): void {
  response.set('Cache-Control', 'no-store');
  response.set('Pragma', 'no-cache');
  if (!request.is('application/x-www-form-urlencoded')) {
    sendOAuthError(response, 'invalid_request', 'Content-Type must be application/x-www-form-urlencoded.');
    return;
  }
  if (request.header('authorization') !== undefined) {
    sendOAuthError(response, 'invalid_client', 'Public clients must not use client authentication.', 401);
    return;
  }
  const body = singleValueRecord(request.body as unknown);
  if (body['grant_type'] === 'authorization_code') {
    exchangeAuthorizationCode(
      body,
      response,
      store,
      urls,
      supportedScopes,
      accessTokenTtlMs,
      refreshTokenTtlMs,
    );
    return;
  }
  if (body['grant_type'] === 'refresh_token') {
    exchangeRefreshToken(body, response, store, urls, accessTokenTtlMs, refreshTokenTtlMs);
    return;
  }
  sendOAuthError(response, 'unsupported_grant_type', 'Only authorization_code and refresh_token are supported.');
}

function exchangeAuthorizationCode(
  body: Record<string, string | undefined>,
  response: Response,
  store: OAuthStore,
  urls: OAuthServerUrls,
  supportedScopes: readonly string[],
  accessTokenTtlMs: number,
  refreshTokenTtlMs: number,
): void {
  const clientId = body['client_id'];
  const rawCode = body['code'];
  const redirectUri = body['redirect_uri'];
  const verifier = body['code_verifier'];
  if (
    clientId === undefined
    || rawCode === undefined
    || redirectUri === undefined
    || verifier === undefined
    || !PKCE_VERIFIER_PATTERN.test(verifier)
  ) {
    sendOAuthError(response, 'invalid_request', 'The authorization code request is incomplete or invalid.');
    return;
  }
  if (body['resource'] !== urls.resource) {
    sendOAuthError(response, 'invalid_target', 'The resource does not identify this MCP server.');
    return;
  }
  const client = store.getOAuthClient(clientId);
  if (client === undefined || !client.grantTypes.includes('authorization_code')) {
    sendOAuthError(response, 'invalid_client', 'The client_id is unknown.', 401);
    return;
  }

  const now = Date.now();
  const accessToken = randomToken(32);
  const refresh = client.grantTypes.includes('refresh_token')
    ? {
        rawToken: randomToken(48),
        familyId: randomToken(24),
        expiresAt: now + refreshTokenTtlMs,
      }
    : undefined;
  const issued = store.redeemAuthorizationCode({
    rawCode,
    clientId,
    redirectUri,
    codeChallenge: pkceChallenge(verifier),
    resource: urls.resource,
    supportedScopes,
    rawAccessToken: accessToken,
    accessExpiresAt: now + accessTokenTtlMs,
    ...(refresh === undefined ? {} : { refresh }),
    now,
  });
  if (issued === undefined) {
    sendOAuthError(response, 'invalid_grant', 'The authorization code is invalid, expired, or already used.');
    return;
  }
  response.json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: Math.floor(accessTokenTtlMs / 1_000),
    ...(refresh === undefined ? {} : { refresh_token: refresh.rawToken }),
    scope: issued.accessGrant.scope,
  });
}

function exchangeRefreshToken(
  body: Record<string, string | undefined>,
  response: Response,
  store: OAuthStore,
  urls: OAuthServerUrls,
  accessTokenTtlMs: number,
  refreshTokenTtlMs: number,
): void {
  const clientId = body['client_id'];
  const rawRefreshToken = body['refresh_token'];
  if (clientId === undefined || rawRefreshToken === undefined) {
    sendOAuthError(response, 'invalid_request', 'The refresh token request is incomplete or invalid.');
    return;
  }
  if (body['resource'] !== urls.resource) {
    sendOAuthError(response, 'invalid_target', 'The resource does not identify this MCP server.');
    return;
  }
  const client = store.getOAuthClient(clientId);
  if (client === undefined) {
    sendOAuthError(response, 'invalid_client', 'The client_id is unknown.', 401);
    return;
  }
  if (!client.grantTypes.includes('refresh_token')) {
    sendOAuthError(response, 'unauthorized_client', 'This client cannot use refresh tokens.');
    return;
  }

  const now = Date.now();
  const replacementRefreshToken = randomToken(48);
  const accessToken = randomToken(32);
  const issued = store.redeemRefreshToken({
    rawRefreshToken,
    replacementRawRefreshToken: replacementRefreshToken,
    rawAccessToken: accessToken,
    clientId,
    resource: urls.resource,
    ...(body['scope'] === undefined ? {} : { requestedScope: normalizeScope(body['scope']) }),
    accessExpiresAt: now + accessTokenTtlMs,
    refreshExpiresAt: now + refreshTokenTtlMs,
    now,
  });
  if (issued.status !== 'issued') {
    sendOAuthError(response, 'invalid_grant', 'The refresh token is invalid, expired, or already used.');
    return;
  }

  response.json({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: Math.floor(accessTokenTtlMs / 1_000),
    refresh_token: replacementRefreshToken,
    scope: issued.accessGrant.scope,
  });
}

function revokeToken(request: Request, response: Response, store: OAuthStore): void {
  response.set('Cache-Control', 'no-store');
  if (!request.is('application/x-www-form-urlencoded')) {
    sendOAuthError(response, 'invalid_request', 'Content-Type must be application/x-www-form-urlencoded.');
    return;
  }
  if (request.header('authorization') !== undefined) {
    sendOAuthError(response, 'invalid_client', 'Public clients must not use client authentication.', 401);
    return;
  }
  const body = singleValueRecord(request.body as unknown);
  const token = body['token'];
  const clientId = body['client_id'];
  if (!isBoundedValue(token, 1, 4_096) || !isBoundedValue(clientId, 1, 256)) {
    sendOAuthError(response, 'invalid_request', 'A token and client_id are required.');
    return;
  }
  const client = store.getOAuthClient(clientId);
  if (client === undefined || client.tokenEndpointAuthMethod !== 'none') {
    sendOAuthError(response, 'invalid_client', 'The client_id is unknown.', 401);
    return;
  }
  // Unknown tokens and ownership mismatches are deliberate 200 no-ops.
  store.revokeTokenForClient(token, clientId);
  response.status(200).end();
}

interface ParsedClientMetadata {
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  clientName?: string;
  clientUri?: string;
}

interface ParsedClientMetadataError {
  error: 'invalid_client_metadata' | 'invalid_redirect_uri';
  description: string;
}

function parseClientMetadata(value: unknown): ParsedClientMetadata | ParsedClientMetadataError {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return { error: 'invalid_client_metadata', description: 'Client metadata must be a JSON object.' };
  }
  const metadata = value as Record<string, unknown>;
  const redirectUris = readStringArray(metadata['redirect_uris'], 1, 20);
  if (redirectUris === undefined || !redirectUris.every(isSafeRedirectUri)) {
    return {
      error: 'invalid_redirect_uri',
      description: 'redirect_uris must contain absolute HTTPS or loopback HTTP URLs.',
    };
  }
  const grantTypes = metadata['grant_types'] === undefined
    ? ['authorization_code']
    : readStringArray(metadata['grant_types'], 1, 2);
  if (
    grantTypes === undefined
    || !grantTypes.includes('authorization_code')
    || grantTypes.some((grant) => grant !== 'authorization_code' && grant !== 'refresh_token')
  ) {
    return {
      error: 'invalid_client_metadata',
      description: 'Only authorization_code and refresh_token grant types are supported.',
    };
  }
  const responseTypes = metadata['response_types'] === undefined
    ? ['code']
    : readStringArray(metadata['response_types'], 1, 1);
  if (responseTypes === undefined || responseTypes.length !== 1 || responseTypes[0] !== 'code') {
    return { error: 'invalid_client_metadata', description: 'Only the code response type is supported.' };
  }
  if (
    metadata['token_endpoint_auth_method'] !== undefined
    && metadata['token_endpoint_auth_method'] !== 'none'
  ) {
    return {
      error: 'invalid_client_metadata',
      description: 'Only public clients using token_endpoint_auth_method=none are supported.',
    };
  }
  const clientName = optionalBoundedString(metadata['client_name'], 1, 200);
  if (clientName === null) {
    return {
      error: 'invalid_client_metadata',
      description: 'client_name must be a non-empty string no longer than 200 characters.',
    };
  }
  const clientUri = optionalBoundedString(metadata['client_uri'], 1, 2_048);
  if (clientUri === null || (clientUri !== undefined && !isSafeWebUri(clientUri))) {
    return {
      error: 'invalid_client_metadata',
      description: 'client_uri must be an absolute HTTPS or loopback HTTP URL.',
    };
  }
  return {
    redirectUris: [...new Set(redirectUris)],
    grantTypes: [...new Set(grantTypes)],
    responseTypes,
    ...(clientName === undefined ? {} : { clientName }),
    ...(clientUri === undefined ? {} : { clientUri }),
  };
}

function isSafeRedirectUri(value: string): boolean {
  if (value.length > 2_048) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.username === ''
    && url.password === ''
    && url.hash === ''
    && isSafeWebUrl(url);
}

function isSafeWebUri(value: string): boolean {
  try {
    const url = new URL(value);
    return url.username === '' && url.password === '' && url.hash === '' && isSafeWebUrl(url);
  } catch {
    return false;
  }
}

function isSafeWebUrl(url: URL): boolean {
  if (url.protocol === 'https:') {
    return true;
  }
  if (url.protocol !== 'http:') {
    return false;
  }
  return isLoopbackUrl(url);
}

function isLoopbackUrl(url: URL): boolean {
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/gu, '');
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

function readStringArray(value: unknown, minimum: number, maximum: number): string[] | undefined {
  if (
    !Array.isArray(value)
    || value.length < minimum
    || value.length > maximum
    || value.some((entry) => !isBoundedValue(entry, 1, 2_048))
  ) {
    return undefined;
  }
  return value as string[];
}

function optionalBoundedString(
  value: unknown,
  minimum: number,
  maximum: number,
): string | undefined | null {
  if (value === undefined) {
    return undefined;
  }
  return isBoundedValue(value, minimum, maximum) ? value : null;
}

function validateRequestedScope(
  rawScope: string | undefined,
  supportedScopes: readonly string[],
): string | undefined {
  const normalized = normalizeScope(rawScope ?? supportedScopes.join(' '));
  if (normalized === '') {
    return undefined;
  }
  const requested = normalized.split(' ');
  return requested.every((scope) => supportedScopes.includes(scope)) ? normalized : undefined;
}

function normalizeSupportedScopes(scopes: readonly string[]): string[] {
  const normalized = [...new Set(scopes.map((scope) => scope.trim()))];
  if (
    normalized.length === 0
    || normalized.some((scope) => scope === '' || /[\s"\\]/u.test(scope))
  ) {
    throw new Error('At least one valid OAuth scope is required.');
  }
  return normalized;
}

function normalizeScope(scope: string): string {
  return [...new Set(scope.split(/\s+/u).filter(Boolean))].join(' ');
}

function positiveTtl(value: number | undefined, fallback: number): number {
  const resolved = value ?? fallback;
  if (!Number.isSafeInteger(resolved) || resolved < 1_000) {
    throw new Error('OAuth token TTLs must be positive integer millisecond values.');
  }
  return resolved;
}

function boundedPositiveInteger(name: string, value: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum) {
    throw new Error(`${name} must be a positive integer no greater than ${maximum}.`);
  }
  return value;
}

function singleValueRecord(value: unknown): Record<string, string | undefined> {
  if (value === null || typeof value !== 'object') {
    return {};
  }
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).map(([key, entry]) => [
      key,
      typeof entry === 'string' ? entry : undefined,
    ]),
  );
}

function isBoundedValue(value: unknown, minimum: number, maximum: number): value is string {
  return typeof value === 'string' && value.length >= minimum && value.length <= maximum;
}

function redirectOAuthError(
  response: Response,
  redirectUri: string,
  error: string,
  description: string,
  state: string | undefined,
  issuer: string,
): void {
  const location = new URL(redirectUri);
  location.searchParams.set('error', error);
  location.searchParams.set('error_description', description);
  if (state !== undefined) {
    location.searchParams.set('state', state);
  }
  location.searchParams.set('iss', issuer);
  response.set('Cache-Control', 'no-store');
  response.redirect(302, location.href);
}

function sendOAuthError(
  response: Response,
  error: string,
  description: string,
  status = 400,
): void {
  response.set('Cache-Control', 'no-store');
  response.status(status).json({ error, error_description: description });
}

function sendSecureHtml(response: Response, status: number, html: string): void {
  response.set({
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  response.status(status).type('html').send(html);
}

function consentPage(input: {
  requestId: string;
  csrfToken: string;
  clientName: string;
  clientId: string;
  clientUri?: string;
  redirectUri: string;
  scope: string;
  renewableAccess: boolean;
  loopbackCallback: boolean;
}): string {
  const clientOrigin = input.clientUri === undefined ? undefined : new URL(input.clientUri).origin;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Connect Gmail</title></head>
<body><main><h1>Connect Gmail</h1><p><strong>Unverified OAuth client</strong></p>
<p>Client-supplied name: <strong>${escapeHtml(input.clientName)}</strong></p>
<p>Client ID: <code>${escapeHtml(input.clientId)}</code></p>
${clientOrigin === undefined ? '' : `<p>Client website origin: <code>${escapeHtml(clientOrigin)}</code></p>`}
<p>After approval, the authorization response will be sent to this exact callback:</p>
<p><code>${escapeHtml(input.redirectUri)}</code></p>
${input.loopbackCallback ? '<p><strong>Loopback callback warning:</strong> local processes can impersonate this callback. Verify that you recognize the client and callback before continuing.</p>' : ''}
<p>Requested MCP scope: <code>${escapeHtml(input.scope)}</code></p>
<p>Gmail capabilities include searching and reading mail and attachments; sending, replying, and forwarding; managing drafts; changing labels and read state; and archiving or moving messages to trash.</p>
${input.renewableAccess ? '<p><strong>Renewable unattended access:</strong> this client requested a rotating refresh token valid for up to 30 days, so it can continue using these Gmail capabilities without you present until access expires or is revoked.</p>' : ''}
<form method="post" action="/oauth/authorize">
<input type="hidden" name="request_id" value="${escapeHtml(input.requestId)}">
<input type="hidden" name="csrf_token" value="${escapeHtml(input.csrfToken)}">
<button type="submit" name="decision" value="approve">Continue with Google</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form></main></body></html>`;
}

function errorPage(title: string, message: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${escapeHtml(title)}</title></head><body><main><h1>${escapeHtml(title)}</h1><p>${escapeHtml(message)}</p></main></body></html>`;
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/gu, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character] ?? character);
}

function browserCookieName(requestId: string): string {
  return `mcp_oauth_${requestId}`;
}

function serializeBrowserCookie(
  requestId: string,
  value: string,
  urls: OAuthServerUrls,
  clear: boolean,
): string {
  const secure = new URL(urls.issuer).protocol === 'https:';
  return [
    `${browserCookieName(requestId)}=${value}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    ...(secure ? ['Secure'] : []),
    ...(clear ? ['Max-Age=0'] : [`Max-Age=${Math.floor(AUTHORIZATION_REQUEST_TTL_MS / 1_000)}`]),
  ].join('; ');
}

function readCookie(header: string | undefined, name: string): string | undefined {
  if (header === undefined) {
    return undefined;
  }
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator === -1 || part.slice(0, separator).trim() !== name) {
      continue;
    }
    return part.slice(separator + 1).trim();
  }
  return undefined;
}

function isBodyParseError(value: unknown): boolean {
  return value instanceof SyntaxError
    || (value !== null
      && typeof value === 'object'
      && 'type' in value
      && typeof (value as { type?: unknown }).type === 'string');
}
