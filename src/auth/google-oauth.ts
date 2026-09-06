import {
  ClientAuthentication,
  CodeChallengeMethod,
  type LoginTicket,
  OAuth2Client,
  type Credentials,
  type TokenPayload,
} from 'google-auth-library';

import type { GoogleClientConfig } from '../config/google-client.js';
import { SqliteStore } from '../storage/sqlite-store.js';
import type {
  GmailConnection,
  GoogleOAuthAttempt,
  GoogleOAuthAttemptBinding,
  GoogleTokens,
  Principal,
} from '../storage/types.js';
import { pkceChallenge, randomToken } from '../util/crypto.js';
import type { Logger } from '../util/logger.js';
import { abortable, providerBoundary } from '../util/provider-boundary.js';

export const GOOGLE_OPENID_ISSUER = 'https://accounts.google.com';
export const GMAIL_MODIFY_SCOPE = 'https://www.googleapis.com/auth/gmail.modify';
export const GOOGLE_SCOPES = ['openid', 'email', 'profile', GMAIL_MODIFY_SCOPE] as const;

const OAUTH_ATTEMPT_TTL_MS = 10 * 60 * 1_000;

export interface GoogleAuthorizationStart {
  attemptId: string;
  authorizationUrl: URL;
  expiresAt: number;
}

export interface GoogleAuthorizationResult {
  attempt: GoogleOAuthAttempt;
  principal: Principal;
  connection: GmailConnection;
}

export interface GoogleAuthorizationCallback {
  state?: string;
  code?: string;
  error?: string;
  errorDescription?: string;
}

export interface StdioGoogleOAuthAttemptBinding {
  attemptId: string;
  principalId: string;
  redirectUri: string;
}

export type GoogleOAuthClientFactory = (redirectUri: string) => OAuth2Client;

export class GoogleAuthorizationError extends Error {
  public readonly attempt: GoogleOAuthAttempt | undefined;

  public constructor(
    public readonly reason:
      | 'access_denied'
      | 'invalid_callback'
      | 'expired_attempt'
      | 'invalid_identity'
      | 'missing_scope'
      | 'missing_refresh_token'
      | 'server_error',
    message: string,
    options?: ErrorOptions & { attempt?: GoogleOAuthAttempt },
  ) {
    super(message, options);
    this.name = 'GoogleAuthorizationError';
    this.attempt = options?.attempt;
  }
}

export class GoogleOAuthBroker {
  readonly #shutdown = new AbortController();
  public close(): void { this.#shutdown.abort(new Error('Google OAuth broker closed.')); }
  public constructor(
    private readonly client: GoogleClientConfig,
    private readonly store: SqliteStore,
    private readonly logger: Logger,
    private readonly oauthClientFactory?: GoogleOAuthClientFactory,
  ) {}

  public get clientKind(): GoogleClientConfig['kind'] {
    return this.client.kind;
  }

  public get clientId(): string {
    return this.client.clientId;
  }

  public beginStdio(principalId: string, redirectUri: string): GoogleAuthorizationStart {
    return this.begin({ flow: 'stdio-link', principalId, redirectUri });
  }

  public beginRemote(
    authorizationRequestId: string,
    redirectUri: string,
  ): GoogleAuthorizationStart {
    return this.begin({ flow: 'remote-login', authorizationRequestId, redirectUri });
  }

  /** Completes only a remote attempt issued for this hosted callback endpoint. */
  public completeRemote(
    expectedRedirectUri: string,
    input: GoogleAuthorizationCallback,
    signal?: AbortSignal,
  ): Promise<GoogleAuthorizationResult> {
    return this.completeWithConsumer(
      input,
      (state) => this.store.consumeRemoteGoogleOAuthAttempt(state, expectedRedirectUri),
      signal,
    );
  }

  /** Completes only the exact attempt owned by this loopback listener. */
  public completeStdio(
    binding: StdioGoogleOAuthAttemptBinding,
    input: GoogleAuthorizationCallback,
    signal?: AbortSignal,
  ): Promise<GoogleAuthorizationResult> {
    return this.completeWithConsumer(
      input,
      (state) => this.store.consumeBoundGoogleOAuthAttempt(state, stdioBinding(binding)),
      signal,
    );
  }

  /** Invalidates a local attempt on cancellation, timeout, or shutdown. */
  public invalidateStdioAttempt(binding: StdioGoogleOAuthAttemptBinding): boolean {
    return this.store.invalidateGoogleOAuthAttempt(stdioBinding(binding));
  }

  private async completeWithConsumer(
    input: GoogleAuthorizationCallback,
    consumeAttempt: (state: string) => GoogleOAuthAttempt | undefined,
    parentSignal?: AbortSignal,
  ): Promise<GoogleAuthorizationResult> {
    const signal = AbortSignal.any([this.#shutdown.signal, AbortSignal.timeout(60_000), ...(parentSignal === undefined ? [] : [parentSignal])]);
    signal.throwIfAborted();
    if (input.state === undefined || input.state === '') {
      throw new GoogleAuthorizationError('invalid_callback', 'The Google callback did not contain state.');
    }
    const attempt = consumeAttempt(input.state);
    if (attempt === undefined) {
      throw new GoogleAuthorizationError(
        'expired_attempt',
        'The Google authorization attempt is invalid, expired, or already used.',
      );
    }
    try {
      if (input.error !== undefined) {
        throw new GoogleAuthorizationError(
          input.error === 'access_denied' ? 'access_denied' : 'invalid_callback',
          input.errorDescription ?? `Google authorization failed: ${input.error}`,
          { attempt },
        );
      }
      if (input.code === undefined || input.code === '') {
        throw new GoogleAuthorizationError(
          'invalid_callback',
          'The Google callback did not contain a code.',
          { attempt },
        );
      }

      const oauth = this.createClient(attempt.redirectUri);
      oauth.transporter.interceptors.request.add(providerBoundary(signal));
      let credentials: Credentials;
      try {
        const tokenResponse = await abortable(oauth.getToken({
          code: input.code,
          codeVerifier: attempt.codeVerifier,
          redirect_uri: attempt.redirectUri,
        }), signal);
        credentials = tokenResponse.tokens;
      } catch (error) {
        throw new GoogleAuthorizationError(
          'invalid_callback',
          'Google rejected the authorization code exchange.',
          { cause: error, attempt },
        );
      }

      if (credentials.id_token === undefined || credentials.id_token === null) {
        throw new GoogleAuthorizationError(
          'invalid_identity',
          'Google did not return an ID token.',
          { attempt },
        );
      }
      let payload: TokenPayload | undefined;
      try {
        const ticket = await abortable((oauth.verifyIdToken({
          idToken: credentials.id_token,
          audience: this.client.clientId,
        }) as Promise<LoginTicket>), signal);
        payload = ticket.getPayload();
      } catch (error) {
        throw new GoogleAuthorizationError(
          'invalid_identity',
          'Google returned an invalid identity token.',
          { cause: error, attempt },
        );
      }
      if (
        payload === undefined
        || payload.sub === undefined
        || payload.email === undefined
        || payload.email_verified !== true
        || payload.nonce !== attempt.nonce
        || (payload.iss !== GOOGLE_OPENID_ISSUER && payload.iss !== 'accounts.google.com')
      ) {
        throw new GoogleAuthorizationError(
          'invalid_identity',
          'The Google identity response did not match the authorization attempt.',
          { attempt },
        );
      }

      const scopes = parseScopes(credentials.scope);
      if (!scopes.includes(GMAIL_MODIFY_SCOPE)) {
        throw new GoogleAuthorizationError(
          'missing_scope',
          'The required Gmail permission was not granted.',
          { attempt },
        );
      }

      signal.throwIfAborted();
      const principal = this.resolvePrincipal(attempt, payload.sub, payload.email);
      const existing = this.store.getGmailConnection(principal.id);
      const refreshToken = credentials.refresh_token
        ?? (
          existing?.googleClientId === this.client.clientId
          && existing.googleSubject === payload.sub
            ? existing.tokens.refreshToken
            : undefined
        );
      if (refreshToken === undefined) {
        throw new GoogleAuthorizationError(
          'missing_refresh_token',
          'Google did not return a refresh token. Revoke the existing grant and authorize again.',
          { attempt },
        );
      }

      const tokens: GoogleTokens = {
        ...(credentials.access_token === null || credentials.access_token === undefined
          ? {}
          : { accessToken: credentials.access_token }),
        refreshToken,
        ...(credentials.token_type === null || credentials.token_type === undefined
          ? {}
          : { tokenType: credentials.token_type }),
        ...(credentials.expiry_date === null || credentials.expiry_date === undefined
          ? {}
          : { expiryDate: credentials.expiry_date }),
      };
      const connection = this.store.saveGmailConnection({
        principalId: principal.id,
        googleClientId: this.client.clientId,
        googleSubject: payload.sub,
        email: payload.email,
        scopes,
        tokens,
      });
      this.logger.info('Google account connected.', {
        principalId: principal.id,
        email: payload.email,
        flow: attempt.flow,
      });
      return { attempt, principal, connection };
    } catch (error) {
      if (error instanceof GoogleAuthorizationError) {
        throw error;
      }
      throw new GoogleAuthorizationError(
        'server_error',
        'Google authorization could not be completed.',
        { cause: error, attempt },
      );
    }
  }

  private begin(input: {
    flow: GoogleOAuthAttempt['flow'];
    principalId?: string;
    authorizationRequestId?: string;
    redirectUri: string;
  }): GoogleAuthorizationStart {
    this.#shutdown.signal.throwIfAborted();
    const state = randomToken(32);
    const codeVerifier = randomToken(64);
    const nonce = randomToken(32);
    const expiresAt = Date.now() + OAUTH_ATTEMPT_TTL_MS;
    const attemptId = this.store.createGoogleOAuthAttempt({
      state,
      flow: input.flow,
      ...(input.principalId === undefined ? {} : { principalId: input.principalId }),
      ...(input.authorizationRequestId === undefined
        ? {}
        : { authorizationRequestId: input.authorizationRequestId }),
      redirectUri: input.redirectUri,
      codeVerifier,
      nonce,
      expiresAt,
    });
    const oauth = this.createClient(input.redirectUri);
    const authorizationUrl = new URL(oauth.generateAuthUrl({
      access_type: 'offline',
      scope: [...GOOGLE_SCOPES],
      include_granted_scopes: true,
      prompt: 'consent',
      state,
      code_challenge: pkceChallenge(codeVerifier),
      code_challenge_method: CodeChallengeMethod.S256,
      nonce,
    }));
    return { attemptId, authorizationUrl, expiresAt };
  }

  private createClient(redirectUri: string): OAuth2Client {
    if (this.oauthClientFactory !== undefined) {
      return this.oauthClientFactory(redirectUri);
    }
    return new OAuth2Client({
      clientId: this.client.clientId,
      ...(this.client.clientSecret === undefined
        ? { clientAuthentication: ClientAuthentication.None }
        : { clientSecret: this.client.clientSecret }),
      redirectUri,
    });
  }

  private resolvePrincipal(attempt: GoogleOAuthAttempt, subject: string, email: string): Principal {
    if (attempt.flow === 'stdio-link') {
      if (attempt.principalId === undefined) {
        throw new GoogleAuthorizationError(
          'invalid_callback',
          'The local authorization attempt is not bound to a principal.',
          { attempt },
        );
      }
      const principal = this.store.getPrincipal(attempt.principalId);
      if (principal === undefined) {
        throw new GoogleAuthorizationError(
          'invalid_callback',
          'The local principal no longer exists.',
          { attempt },
        );
      }
      return principal;
    }

    return this.store.upsertPrincipal({
      issuer: GOOGLE_OPENID_ISSUER,
      subject,
      email,
    });
  }
}

function stdioBinding(binding: StdioGoogleOAuthAttemptBinding): GoogleOAuthAttemptBinding {
  return {
    id: binding.attemptId,
    flow: 'stdio-link',
    principalId: binding.principalId,
    redirectUri: binding.redirectUri,
  };
}

function parseScopes(value: string | null | undefined): string[] {
  return value?.split(/\s+/u).filter((scope) => scope !== '') ?? [];
}
