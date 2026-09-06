import { randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';

import Database from 'better-sqlite3';

import { constantTimeEqual, SecretCipher, sha256 } from '../util/crypto.js';
import { MIGRATIONS } from './migrations.js';
import type {
  GmailConnection,
  GoogleOAuthAttempt,
  GoogleOAuthAttemptBinding,
  GoogleOAuthFlow,
  GoogleTokens,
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
} from './types.js';

interface PrincipalRow {
  id: string;
  tenant_id: string;
  issuer: string;
  subject: string;
  email: string | null;
  created_at: number;
  updated_at: number;
}

interface GmailConnectionRow {
  connection_id: string;
  principal_id: string;
  google_client_id: string;
  google_subject: string;
  email: string;
  scopes_json: string;
  encrypted_tokens: string;
  created_at: number;
  updated_at: number;
}

interface GoogleOAuthAttemptRow {
  id: string;
  flow: GoogleOAuthFlow;
  principal_id: string | null;
  authorization_request_id: string | null;
  redirect_uri: string;
  encrypted_secrets: string;
  expires_at: number;
  created_at: number;
}

interface OAuthClientRow {
  client_id: string;
  client_name: string | null;
  client_uri: string | null;
  redirect_uris_json: string;
  grant_types_json: string;
  response_types_json: string;
  token_endpoint_auth_method: 'none';
  registration_source: 'dynamic';
  registration_method: 'dcr' | 'cimd';
  trust_level: 'unverified';
  last_used_at: number;
  created_at: number;
}

interface OAuthAuthorizationRequestRow {
  id: string;
  client_id: string;
  redirect_uri: string;
  client_state: string;
  code_challenge: string;
  scope: string;
  resource: string;
  browser_session_hash: string;
  redirect_confirmed: 0 | 1;
  expires_at: number;
  created_at: number;
}

interface OAuthAuthorizationCodeRow {
  client_id: string;
  principal_id: string;
  redirect_uri: string;
  code_challenge: string;
  scope: string;
  resource: string;
  expires_at: number;
}

interface OAuthTokenRow {
  client_id: string;
  principal_id: string;
  scope: string;
  resource: string;
  refresh_family_id?: string | null;
  expires_at: number;
}

interface OAuthRefreshTokenRow extends OAuthTokenRow {
  family_id: string;
  revoked_at: number | null;
}

export interface CreateGoogleOAuthAttemptInput {
  id?: string;
  state: string;
  flow: GoogleOAuthFlow;
  principalId?: string;
  authorizationRequestId?: string;
  redirectUri: string;
  codeVerifier: string;
  nonce: string;
  expiresAt: number;
}

type GoogleOAuthAttemptConstraint =
  | { kind: 'exact'; binding: GoogleOAuthAttemptBinding }
  | { kind: 'remote'; redirectUri: string };

export interface DynamicOAuthClientRegistrationOptions {
  maxClients: number;
  inactiveBefore: number;
  now?: number;
}

export class SqliteStore {
  readonly #database: Database.Database;
  readonly #cipher: SecretCipher;

  public constructor(databasePath: string, encryptionKey: Uint8Array) {
    mkdirSync(path.dirname(databasePath), { recursive: true });
    this.#database = new Database(databasePath);
    this.#cipher = new SecretCipher(encryptionKey);
    this.#configure();
    this.#migrate();
    this.ensureTenant('default', 'default');
  }

  public close(): void {
    this.#database.close();
  }

  public ensureTenant(id: string, slug: string): void {
    this.#database.prepare(`
      INSERT INTO tenants (id, slug, created_at)
      VALUES (?, ?, ?)
      ON CONFLICT(id) DO NOTHING
    `).run(id, slug, Date.now());
  }

  public ensureLocalPrincipal(localUserId: string): Principal {
    const id = `local:${sha256(localUserId).slice(0, 22)}`;
    const now = Date.now();
    this.#database.prepare(`
      INSERT INTO principals (id, tenant_id, issuer, subject, created_at, updated_at)
      VALUES (?, 'default', 'local', ?, ?, ?)
      ON CONFLICT(tenant_id, issuer, subject)
      DO UPDATE SET updated_at = excluded.updated_at
    `).run(id, localUserId, now, now);
    const principal = this.getPrincipalByIdentity('default', 'local', localUserId);
    if (principal === undefined) {
      throw new Error('Failed to create the local principal.');
    }
    return principal;
  }

  public upsertPrincipal(input: {
    tenantId?: string;
    issuer: string;
    subject: string;
    email?: string;
  }): Principal {
    const tenantId = input.tenantId ?? 'default';
    const now = Date.now();
    const id = randomUUID();
    this.#database.prepare(`
      INSERT INTO principals (id, tenant_id, issuer, subject, email, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(tenant_id, issuer, subject) DO UPDATE SET
        email = COALESCE(excluded.email, principals.email),
        updated_at = excluded.updated_at
    `).run(id, tenantId, input.issuer, input.subject, input.email ?? null, now, now);
    const principal = this.getPrincipalByIdentity(tenantId, input.issuer, input.subject);
    if (principal === undefined) {
      throw new Error('Failed to upsert the principal.');
    }
    return principal;
  }

  public getPrincipal(id: string): Principal | undefined {
    const row = this.#database.prepare('SELECT * FROM principals WHERE id = ?')
      .get(id) as PrincipalRow | undefined;
    return row === undefined ? undefined : mapPrincipal(row);
  }

  public getPrincipalByIdentity(
    tenantId: string,
    issuer: string,
    subject: string,
  ): Principal | undefined {
    const row = this.#database.prepare(`
      SELECT * FROM principals
      WHERE tenant_id = ? AND issuer = ? AND subject = ?
    `).get(tenantId, issuer, subject) as PrincipalRow | undefined;
    return row === undefined ? undefined : mapPrincipal(row);
  }

  public saveGmailConnection(input: {
    principalId: string;
    googleClientId: string;
    googleSubject: string;
    email: string;
    scopes: string[];
    tokens: GoogleTokens;
  }): GmailConnection {
    const now = Date.now();
    const encryptedTokens = this.#cipher.encrypt(
      input.tokens,
      gmailTokenAad(input.principalId),
    );
    this.#database.prepare(`
      INSERT INTO gmail_connections (
        principal_id, google_client_id, google_subject, email, scopes_json,
        encrypted_tokens, created_at, updated_at, connection_id
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(principal_id) DO UPDATE SET
        connection_id = excluded.connection_id,
        google_client_id = excluded.google_client_id,
        google_subject = excluded.google_subject,
        email = excluded.email,
        scopes_json = excluded.scopes_json,
        encrypted_tokens = excluded.encrypted_tokens,
        updated_at = CASE
          WHEN excluded.updated_at <= gmail_connections.updated_at
            THEN gmail_connections.updated_at + 1
          ELSE excluded.updated_at
        END
    `).run(
      input.principalId,
      input.googleClientId,
      input.googleSubject,
      input.email,
      JSON.stringify([...new Set(input.scopes)].sort()),
      encryptedTokens,
      now,
      now,
      randomUUID(),
    );
    const saved = this.getGmailConnection(input.principalId);
    if (saved === undefined) {
      throw new Error('Failed to save the Gmail connection.');
    }
    return saved;
  }

  public getGmailConnection(principalId: string): GmailConnection | undefined {
    const row = this.#database.prepare(`
      SELECT * FROM gmail_connections WHERE principal_id = ?
    `).get(principalId) as GmailConnectionRow | undefined;
    if (row === undefined) {
      return undefined;
    }
    return {
      connectionId: row.connection_id,
      principalId: row.principal_id,
      googleClientId: row.google_client_id,
      googleSubject: row.google_subject,
      email: row.email,
      scopes: parseStringArray(row.scopes_json),
      tokens: this.#cipher.decrypt<GoogleTokens>(
        row.encrypted_tokens,
        gmailTokenAad(row.principal_id),
      ),
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  /**
   * Merges a provider token event into the latest stored credentials only while
   * the connection still identifies the account that created the OAuth client.
   * A stale in-memory client must never recreate or overwrite a replacement
   * account connection.
   */
  public mergeGmailTokensIfCurrent(input: {
    connectionId: string;
    principalId: string;
    googleClientId: string;
    googleSubject: string;
    tokens: GoogleTokens;
  }): boolean {
    const merge = this.#database.transaction((): boolean => {
      const row = this.#database.prepare(`
        SELECT * FROM gmail_connections
        WHERE principal_id = ? AND google_client_id = ? AND google_subject = ? AND connection_id = ?
      `).get(
        input.principalId,
        input.googleClientId,
        input.googleSubject,
        input.connectionId,
      ) as GmailConnectionRow | undefined;
      if (row === undefined) {
        return false;
      }

      const current = this.#cipher.decrypt<GoogleTokens>(
        row.encrypted_tokens,
        gmailTokenAad(row.principal_id),
      );
      const tokens = mergeGoogleTokens(current, input.tokens);
      const result = this.#database.prepare(`
        UPDATE gmail_connections
        SET encrypted_tokens = ?, updated_at = MAX(updated_at + 1, ?)
        WHERE principal_id = ? AND google_client_id = ? AND google_subject = ? AND connection_id = ?
      `).run(
        this.#cipher.encrypt(tokens, gmailTokenAad(input.principalId)),
        Date.now(),
        input.principalId,
        input.googleClientId,
        input.googleSubject,
        input.connectionId,
      );
      return result.changes === 1;
    });
    return merge();
  }

  public deleteGmailConnection(principalId: string): boolean {
    return this.#database.prepare('DELETE FROM gmail_connections WHERE principal_id = ?')
      .run(principalId).changes > 0;
  }

  /**
   * Deletes only the exact connection snapshot that produced an authorization
   * failure. A stale request cannot remove a connection saved or refreshed later.
   */
  public deleteGmailConnectionIfCurrent(input: {
    principalId: string;
    googleClientId: string;
    googleSubject: string;
    updatedAt: number;
  }): boolean {
    return this.#database.prepare(`
      DELETE FROM gmail_connections
      WHERE principal_id = ? AND google_client_id = ? AND google_subject = ?
        AND updated_at = ?
    `).run(
      input.principalId,
      input.googleClientId,
      input.googleSubject,
      input.updatedAt,
    ).changes === 1;
  }

  public createGoogleOAuthAttempt(input: CreateGoogleOAuthAttemptInput): string {
    const id = input.id ?? randomUUID();
    this.#database.prepare(`
      INSERT INTO google_oauth_attempts (
        id, state_hash, flow, principal_id, authorization_request_id, redirect_uri,
        encrypted_secrets, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      sha256(input.state),
      input.flow,
      input.principalId ?? null,
      input.authorizationRequestId ?? null,
      input.redirectUri,
      this.#cipher.encrypt(
        { codeVerifier: input.codeVerifier, nonce: input.nonce },
        googleAttemptAad(id),
      ),
      input.expiresAt,
      Date.now(),
    );
    return id;
  }

  /**
   * Consumes state only when every callback-owner field matches in the same
   * transaction. A state issued for another listener remains untouched.
   */
  public consumeBoundGoogleOAuthAttempt(
    state: string,
    binding: GoogleOAuthAttemptBinding,
    now = Date.now(),
  ): GoogleOAuthAttempt | undefined {
    return this.consumeGoogleOAuthAttemptWhere(state, { kind: 'exact', binding }, now);
  }

  /** Rejects stdio state and callbacks sent to a different hosted endpoint. */
  public consumeRemoteGoogleOAuthAttempt(
    state: string,
    redirectUri: string,
    now = Date.now(),
  ): GoogleOAuthAttempt | undefined {
    return this.consumeGoogleOAuthAttemptWhere(state, { kind: 'remote', redirectUri }, now);
  }

  /** Marks a still-pending attempt unusable without requiring its raw state. */
  public invalidateGoogleOAuthAttempt(
    binding: GoogleOAuthAttemptBinding,
    now = Date.now(),
  ): boolean {
    return this.#database.prepare(`
      UPDATE google_oauth_attempts SET consumed_at = ?
      WHERE id = ? AND flow = ?
        AND principal_id IS ? AND authorization_request_id IS ?
        AND redirect_uri = ? AND consumed_at IS NULL
    `).run(
      now,
      binding.id,
      binding.flow,
      binding.principalId ?? null,
      binding.authorizationRequestId ?? null,
      binding.redirectUri,
    ).changes === 1;
  }

  private consumeGoogleOAuthAttemptWhere(
    state: string,
    constraint: GoogleOAuthAttemptConstraint,
    now: number,
  ): GoogleOAuthAttempt | undefined {
    const consume = this.#database.transaction((): GoogleOAuthAttemptRow | undefined => {
      const stateHash = sha256(state);
      const row = constraint.kind === 'exact'
        ? this.#database.prepare(`
          SELECT id, flow, principal_id, authorization_request_id, redirect_uri,
                 encrypted_secrets, expires_at, created_at
          FROM google_oauth_attempts
          WHERE state_hash = ? AND id = ? AND flow = ?
            AND principal_id IS ? AND authorization_request_id IS ?
            AND redirect_uri = ? AND consumed_at IS NULL AND expires_at > ?
        `).get(
          stateHash,
          constraint.binding.id,
          constraint.binding.flow,
          constraint.binding.principalId ?? null,
          constraint.binding.authorizationRequestId ?? null,
          constraint.binding.redirectUri,
          now,
        ) as GoogleOAuthAttemptRow | undefined
        : this.#database.prepare(`
          SELECT id, flow, principal_id, authorization_request_id, redirect_uri,
                 encrypted_secrets, expires_at, created_at
          FROM google_oauth_attempts
          WHERE state_hash = ? AND flow = 'remote-login'
            AND principal_id IS NULL AND authorization_request_id IS NOT NULL
            AND redirect_uri = ? AND consumed_at IS NULL AND expires_at > ?
        `).get(
          stateHash,
          constraint.redirectUri,
          now,
        ) as GoogleOAuthAttemptRow | undefined;
      if (row === undefined) {
        return undefined;
      }
      const update = constraint.kind === 'exact'
        ? this.#database.prepare(`
          UPDATE google_oauth_attempts SET consumed_at = ?
          WHERE id = ? AND state_hash = ? AND flow = ?
            AND principal_id IS ? AND authorization_request_id IS ?
            AND redirect_uri = ? AND consumed_at IS NULL AND expires_at > ?
        `).run(
          now,
          constraint.binding.id,
          stateHash,
          constraint.binding.flow,
          constraint.binding.principalId ?? null,
          constraint.binding.authorizationRequestId ?? null,
          constraint.binding.redirectUri,
          now,
        )
        : this.#database.prepare(`
          UPDATE google_oauth_attempts SET consumed_at = ?
          WHERE id = ? AND state_hash = ? AND flow = 'remote-login'
            AND principal_id IS NULL AND authorization_request_id IS NOT NULL
            AND redirect_uri = ? AND consumed_at IS NULL AND expires_at > ?
        `).run(
          now,
          row.id,
          stateHash,
          constraint.redirectUri,
          now,
        );
      return update.changes === 1 ? row : undefined;
    });
    const row = consume();
    if (row === undefined) {
      return undefined;
    }
    const secrets = this.#cipher.decrypt<{ codeVerifier: string; nonce: string }>(
      row.encrypted_secrets,
      googleAttemptAad(row.id),
    );
    return {
      id: row.id,
      flow: row.flow,
      ...(row.principal_id === null ? {} : { principalId: row.principal_id }),
      ...(row.authorization_request_id === null
        ? {}
        : { authorizationRequestId: row.authorization_request_id }),
      redirectUri: row.redirect_uri,
      codeVerifier: secrets.codeVerifier,
      nonce: secrets.nonce,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
    };
  }

  public saveOAuthClient(client: OAuthClient): void {
    this.#database.prepare(`
      INSERT INTO oauth_clients (
        client_id, client_name, client_uri, redirect_uris_json, grant_types_json,
        response_types_json, token_endpoint_auth_method, registration_source,
        trust_level, last_used_at, created_at, registration_method
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      client.clientId,
      client.clientName ?? null,
      client.clientUri ?? null,
      JSON.stringify(client.redirectUris),
      JSON.stringify(client.grantTypes),
      JSON.stringify(client.responseTypes),
      client.tokenEndpointAuthMethod,
      client.registrationSource,
      client.trustLevel,
      client.lastUsedAt,
      client.createdAt,
      client.registrationMethod ?? 'dcr',
    );
  }

  public registerDynamicOAuthClient(
    client: OAuthClient,
    options: DynamicOAuthClientRegistrationOptions,
  ): boolean {
    if (client.registrationSource !== 'dynamic' || client.trustLevel !== 'unverified') {
      throw new Error('Dynamic client registrations must be stored as unverified.');
    }
    assertPositiveInteger('maxClients', options.maxClients);
    const now = options.now ?? Date.now();
    const register = this.#database.transaction((): boolean => {
      this.#pruneInactiveOAuthClients(
        options.inactiveBefore,
        now,
        Math.min(options.maxClients, 10_000),
      );
      const count = this.countUnverifiedDynamicOAuthClients();
      if (count >= options.maxClients) {
        return false;
      }
      this.saveOAuthClient(client);
      return true;
    });
    return register();
  }

  /** Refresh CIMD metadata in place: never delete a client or cascade away its grants. */
  public saveCimdOAuthClient(client: OAuthClient, options: DynamicOAuthClientRegistrationOptions): boolean {
    return this.#database.transaction(() => {
      const existing = this.getOAuthClient(client.clientId);
      if (existing === undefined) {
        return this.registerDynamicOAuthClient({ ...client, registrationMethod: 'cimd' }, options);
      }
      if (existing.registrationMethod !== 'cimd') return false;
      this.#database.prepare(`
        UPDATE oauth_clients SET client_name = ?, client_uri = ?, redirect_uris_json = ?,
          grant_types_json = ?, response_types_json = ?, last_used_at = MAX(last_used_at, ?)
        WHERE client_id = ? AND registration_method = 'cimd'
      `).run(client.clientName ?? null, client.clientUri ?? null,
        JSON.stringify(client.redirectUris), JSON.stringify(client.grantTypes),
        JSON.stringify(client.responseTypes), client.lastUsedAt, client.clientId);
      return true;
    })();
  }

  public getOAuthClient(clientId: string): OAuthClient | undefined {
    const row = this.#database.prepare('SELECT * FROM oauth_clients WHERE client_id = ?')
      .get(clientId) as OAuthClientRow | undefined;
    if (row === undefined) {
      return undefined;
    }
    return {
      clientId: row.client_id,
      ...(row.client_name === null ? {} : { clientName: row.client_name }),
      ...(row.client_uri === null ? {} : { clientUri: row.client_uri }),
      redirectUris: parseStringArray(row.redirect_uris_json),
      grantTypes: parseStringArray(row.grant_types_json),
      responseTypes: parseStringArray(row.response_types_json),
      tokenEndpointAuthMethod: row.token_endpoint_auth_method,
      registrationSource: row.registration_source,
      registrationMethod: row.registration_method,
      trustLevel: row.trust_level,
      lastUsedAt: row.last_used_at,
      createdAt: row.created_at,
    };
  }

  public touchOAuthClient(clientId: string, now = Date.now()): boolean {
    return this.#database.prepare(`
      UPDATE oauth_clients
      SET last_used_at = MAX(last_used_at, ?)
      WHERE client_id = ?
    `).run(now, clientId).changes === 1;
  }

  public countUnverifiedDynamicOAuthClients(): number {
    const row = this.#database.prepare(`
      SELECT COUNT(*) AS count
      FROM oauth_clients
      WHERE registration_source = 'dynamic' AND trust_level = 'unverified'
    `).get() as { count: number };
    return row.count;
  }

  public pruneInactiveOAuthClients(
    inactiveBefore: number,
    now = Date.now(),
    limit = 1_000,
  ): number {
    assertPositiveInteger('limit', limit);
    return this.#pruneInactiveOAuthClients(inactiveBefore, now, limit);
  }

  public saveAuthorizationRequest(request: OAuthAuthorizationRequest): void {
    this.#database.prepare(`
      INSERT INTO oauth_authorization_requests (
        id, client_id, redirect_uri, client_state, code_challenge, scope, resource,
        browser_session_hash, redirect_confirmed, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      request.id,
      request.clientId,
      request.redirectUri,
      request.clientState,
      request.codeChallenge,
      request.scope,
      request.resource,
      request.browserSessionHash,
      request.redirectConfirmed ? 1 : 0,
      request.expiresAt,
      request.createdAt,
    );
  }

  public getAuthorizationRequest(id: string, now = Date.now()): OAuthAuthorizationRequest | undefined {
    const row = this.#database.prepare(`
      SELECT id, client_id, redirect_uri, client_state, code_challenge, scope, resource,
             browser_session_hash, redirect_confirmed, expires_at, created_at
      FROM oauth_authorization_requests
      WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
    `).get(id, now) as OAuthAuthorizationRequestRow | undefined;
    return row === undefined ? undefined : mapAuthorizationRequest(row);
  }

  public confirmAuthorizationRequest(
    id: string,
    now = Date.now(),
  ): OAuthAuthorizationRequest | undefined {
    const confirm = this.#database.transaction((): OAuthAuthorizationRequestRow | undefined => {
      const row = this.#database.prepare(`
        SELECT id, client_id, redirect_uri, client_state, code_challenge, scope, resource,
               browser_session_hash, redirect_confirmed, expires_at, created_at
        FROM oauth_authorization_requests
        WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
      `).get(id, now) as OAuthAuthorizationRequestRow | undefined;
      if (row === undefined) {
        return undefined;
      }
      const updated = this.#database.prepare(`
        UPDATE oauth_authorization_requests SET redirect_confirmed = 1
        WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
      `).run(id, now);
      return updated.changes === 1 ? { ...row, redirect_confirmed: 1 } : undefined;
    });
    const row = confirm();
    return row === undefined ? undefined : mapAuthorizationRequest(row);
  }

  public consumeAuthorizationRequest(id: string, now = Date.now()): OAuthAuthorizationRequest | undefined {
    const consume = this.#database.transaction((): OAuthAuthorizationRequestRow | undefined => {
      const row = this.#database.prepare(`
        SELECT id, client_id, redirect_uri, client_state, code_challenge, scope, resource,
               browser_session_hash, redirect_confirmed, expires_at, created_at
        FROM oauth_authorization_requests
        WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
      `).get(id, now) as OAuthAuthorizationRequestRow | undefined;
      if (row === undefined) {
        return undefined;
      }
      const update = this.#database.prepare(`
        UPDATE oauth_authorization_requests SET consumed_at = ?
        WHERE id = ? AND consumed_at IS NULL
      `).run(now, id);
      return update.changes === 1 ? row : undefined;
    });
    const row = consume();
    return row === undefined ? undefined : mapAuthorizationRequest(row);
  }

  /**
   * Completes a user-confirmed authorization request and persists its code as
   * one transaction. A failed insert leaves the request available for the
   * caller to turn into a state-bound server_error response.
   */
  public consumeAuthorizationRequestAndSaveCode(
    input: IssueAuthorizationCodeInput,
  ): OAuthAuthorizationRequest | undefined {
    const now = input.now ?? Date.now();
    const issue = this.#database.transaction((): OAuthAuthorizationRequestRow | undefined => {
      const row = this.#database.prepare(`
        SELECT id, client_id, redirect_uri, client_state, code_challenge, scope, resource,
               browser_session_hash, redirect_confirmed, expires_at, created_at
        FROM oauth_authorization_requests
        WHERE id = ? AND consumed_at IS NULL AND redirect_confirmed = 1 AND expires_at > ?
      `).get(input.authorizationRequestId, now) as OAuthAuthorizationRequestRow | undefined;
      if (row === undefined) {
        return undefined;
      }
      const consumed = this.#database.prepare(`
        UPDATE oauth_authorization_requests SET consumed_at = ?
        WHERE id = ? AND consumed_at IS NULL AND redirect_confirmed = 1 AND expires_at > ?
      `).run(now, input.authorizationRequestId, now);
      if (consumed.changes !== 1) {
        return undefined;
      }
      this.saveAuthorizationCode(input.rawCode, {
        clientId: row.client_id,
        principalId: input.principalId,
        redirectUri: row.redirect_uri,
        codeChallenge: row.code_challenge,
        scope: row.scope,
        resource: row.resource,
        expiresAt: input.expiresAt,
      });
      return row;
    });
    const row = issue();
    return row === undefined ? undefined : mapAuthorizationRequest(row);
  }

  public saveAuthorizationCode(rawCode: string, grant: OAuthAuthorizationCode): void {
    this.#database.prepare(`
      INSERT INTO oauth_authorization_codes (
        code_hash, client_id, principal_id, redirect_uri, code_challenge, scope,
        resource, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sha256(rawCode),
      grant.clientId,
      grant.principalId,
      grant.redirectUri,
      grant.codeChallenge,
      grant.scope,
      grant.resource,
      grant.expiresAt,
      Date.now(),
    );
  }

  public consumeAuthorizationCode(rawCode: string, now = Date.now()): OAuthAuthorizationCode | undefined {
    const consume = this.#database.transaction((): OAuthAuthorizationCodeRow | undefined => {
      const hash = sha256(rawCode);
      const row = this.#database.prepare(`
        SELECT client_id, principal_id, redirect_uri, code_challenge, scope, resource, expires_at
        FROM oauth_authorization_codes
        WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?
      `).get(hash, now) as OAuthAuthorizationCodeRow | undefined;
      if (row === undefined) {
        return undefined;
      }
      const update = this.#database.prepare(`
        UPDATE oauth_authorization_codes SET consumed_at = ?
        WHERE code_hash = ? AND consumed_at IS NULL
      `).run(now, hash);
      return update.changes === 1 ? row : undefined;
    });
    const row = consume();
    return row === undefined ? undefined : mapAuthorizationCode(row);
  }

  /** Validate, consume, and issue every token derived from one code atomically. */
  public redeemAuthorizationCode(
    input: RedeemAuthorizationCodeInput,
  ): OAuthIssuedTokenGrants | undefined {
    const now = input.now ?? Date.now();
    const redeem = this.#database.transaction((): OAuthIssuedTokenGrants | undefined => {
      const hash = sha256(input.rawCode);
      const row = this.#database.prepare(`
        SELECT client_id, principal_id, redirect_uri, code_challenge, scope, resource, expires_at
        FROM oauth_authorization_codes
        WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?
      `).get(hash, now) as OAuthAuthorizationCodeRow | undefined;
      if (
        row === undefined
        || row.client_id !== input.clientId
        || row.redirect_uri !== input.redirectUri
        || row.resource !== input.resource
        || !constantTimeEqual(row.code_challenge, input.codeChallenge)
        || !isSupportedScope(row.scope, input.supportedScopes)
      ) {
        return undefined;
      }

      const consumed = this.#database.prepare(`
        UPDATE oauth_authorization_codes SET consumed_at = ?
        WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?
      `).run(now, hash, now);
      if (consumed.changes !== 1) {
        return undefined;
      }

      const accessGrant: OAuthAccessGrant = {
        clientId: row.client_id,
        principalId: row.principal_id,
        scope: row.scope,
        resource: row.resource,
        ...(input.refresh === undefined ? {} : { refreshFamilyId: input.refresh.familyId }),
        expiresAt: input.accessExpiresAt,
      };
      this.saveAccessToken(input.rawAccessToken, accessGrant);

      if (input.refresh === undefined) {
        return { accessGrant };
      }
      const refreshGrant: OAuthRefreshGrant = {
        familyId: input.refresh.familyId,
        clientId: row.client_id,
        principalId: row.principal_id,
        scope: row.scope,
        resource: row.resource,
        expiresAt: input.refresh.expiresAt,
      };
      this.saveRefreshToken(input.refresh.rawToken, refreshGrant);
      return { accessGrant, refreshGrant };
    });
    return redeem();
  }

  public saveAccessToken(rawToken: string, grant: OAuthAccessGrant): void {
    this.#database.prepare(`
      INSERT INTO oauth_access_tokens (
        token_hash, client_id, principal_id, scope, resource, refresh_family_id,
        expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sha256(rawToken),
      grant.clientId,
      grant.principalId,
      grant.scope,
      grant.resource,
      grant.refreshFamilyId ?? null,
      grant.expiresAt,
      Date.now(),
    );
  }

  public getAccessToken(rawToken: string, now = Date.now()): OAuthAccessGrant | undefined {
    const row = this.#database.prepare(`
      SELECT client_id, principal_id, scope, resource, refresh_family_id, expires_at
      FROM oauth_access_tokens
      WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?
    `).get(sha256(rawToken), now) as OAuthTokenRow | undefined;
    return row === undefined ? undefined : mapAccessGrant(row);
  }

  public saveRefreshToken(rawToken: string, grant: OAuthRefreshGrant): void {
    this.#database.prepare(`
      INSERT INTO oauth_refresh_tokens (
        token_hash, family_id, client_id, principal_id, scope, resource, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sha256(rawToken),
      grant.familyId,
      grant.clientId,
      grant.principalId,
      grant.scope,
      grant.resource,
      grant.expiresAt,
      Date.now(),
    );
  }

  public getRefreshToken(rawToken: string, now = Date.now()): OAuthRefreshGrant | undefined {
    const row = this.#database.prepare(`
      SELECT family_id, client_id, principal_id, scope, resource, expires_at, revoked_at
      FROM oauth_refresh_tokens
      WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?
    `).get(sha256(rawToken), now) as OAuthRefreshTokenRow | undefined;
    return row === undefined ? undefined : {
      ...mapAccessGrant(row),
      familyId: row.family_id,
    };
  }

  /**
   * Validate a refresh grant before mutating it, then rotate the family and
   * issue its new access token in one transaction. Reuse revokes the complete
   * refresh family and every access token linked to it.
   */
  public redeemRefreshToken(input: RedeemRefreshTokenInput): OAuthRefreshRedemptionResult {
    const now = input.now ?? Date.now();
    const redeem = this.#database.transaction((): OAuthRefreshRedemptionResult => {
      const oldHash = sha256(input.rawRefreshToken);
      const row = this.#database.prepare(`
        SELECT family_id, client_id, principal_id, scope, resource, expires_at, revoked_at
        FROM oauth_refresh_tokens WHERE token_hash = ?
      `).get(oldHash) as OAuthRefreshTokenRow | undefined;
      if (
        row === undefined
        || row.expires_at <= now
        || row.client_id !== input.clientId
        || row.resource !== input.resource
        || (input.requestedScope !== undefined && input.requestedScope !== row.scope)
      ) {
        return { status: 'invalid' };
      }
      if (row.revoked_at !== null) {
        this.#revokeRefreshFamily(row.family_id, row.client_id, now);
        return { status: 'replay' };
      }

      const replacementHash = sha256(input.replacementRawRefreshToken);
      const rotated = this.#database.prepare(`
        UPDATE oauth_refresh_tokens
        SET revoked_at = ?, replaced_by_hash = ?
        WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?
      `).run(now, replacementHash, oldHash, now);
      if (rotated.changes !== 1) {
        return { status: 'invalid' };
      }

      const refreshGrant: OAuthRefreshGrant = {
        familyId: row.family_id,
        clientId: row.client_id,
        principalId: row.principal_id,
        scope: row.scope,
        resource: row.resource,
        expiresAt: input.refreshExpiresAt,
      };
      this.saveRefreshToken(input.replacementRawRefreshToken, refreshGrant);
      const accessGrant: OAuthAccessGrant = {
        clientId: row.client_id,
        principalId: row.principal_id,
        scope: row.scope,
        resource: row.resource,
        refreshFamilyId: row.family_id,
        expiresAt: input.accessExpiresAt,
      };
      this.saveAccessToken(input.rawAccessToken, accessGrant);
      return { status: 'issued', accessGrant, refreshGrant };
    });
    return redeem();
  }

  public rotateRefreshToken(
    rawToken: string,
    replacementRawToken: string,
    replacementExpiresAt: number,
    now = Date.now(),
  ): OAuthRefreshGrant | undefined {
    const rotate = this.#database.transaction((): OAuthRefreshTokenRow | undefined => {
      const oldHash = sha256(rawToken);
      const row = this.#database.prepare(`
        SELECT family_id, client_id, principal_id, scope, resource, expires_at, revoked_at
        FROM oauth_refresh_tokens WHERE token_hash = ?
      `).get(oldHash) as OAuthRefreshTokenRow | undefined;
      if (row === undefined || row.expires_at <= now) {
        return undefined;
      }
      if (row.revoked_at !== null) {
        this.#revokeRefreshFamily(row.family_id, row.client_id, now);
        return undefined;
      }

      const replacementHash = sha256(replacementRawToken);
      this.#database.prepare(`
        UPDATE oauth_refresh_tokens
        SET revoked_at = ?, replaced_by_hash = ?
        WHERE token_hash = ? AND revoked_at IS NULL
      `).run(now, replacementHash, oldHash);
      this.#database.prepare(`
        INSERT INTO oauth_refresh_tokens (
          token_hash, family_id, client_id, principal_id, scope, resource, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        replacementHash,
        row.family_id,
        row.client_id,
        row.principal_id,
        row.scope,
        row.resource,
        replacementExpiresAt,
        now,
      );
      return row;
    });
    const row = rotate();
    return row === undefined ? undefined : {
      ...mapAccessGrant(row),
      familyId: row.family_id,
    };
  }

  public revokeToken(rawToken: string, now = Date.now()): void {
    const hash = sha256(rawToken);
    const revoke = this.#database.transaction(() => {
      this.#database.prepare(`
        UPDATE oauth_access_tokens SET revoked_at = COALESCE(revoked_at, ?)
        WHERE token_hash = ?
      `).run(now, hash);
      const refresh = this.#database.prepare(`
        SELECT family_id, client_id FROM oauth_refresh_tokens WHERE token_hash = ?
      `).get(hash) as { family_id: string; client_id: string } | undefined;
      if (refresh !== undefined) {
        this.#revokeRefreshFamily(refresh.family_id, refresh.client_id, now);
      }
    });
    revoke();
  }

  public revokeTokenForClient(rawToken: string, clientId: string, now = Date.now()): boolean {
    const hash = sha256(rawToken);
    const revoke = this.#database.transaction((): boolean => {
      const access = this.#database.prepare(`
        UPDATE oauth_access_tokens SET revoked_at = COALESCE(revoked_at, ?)
        WHERE token_hash = ? AND client_id = ?
      `).run(now, hash, clientId);
      const refresh = this.#database.prepare(`
        SELECT family_id FROM oauth_refresh_tokens
        WHERE token_hash = ? AND client_id = ?
      `).get(hash, clientId) as { family_id: string } | undefined;
      if (refresh === undefined) {
        return access.changes > 0;
      }
      const familyChanges = this.#revokeRefreshFamily(refresh.family_id, clientId, now);
      return access.changes > 0 || familyChanges > 0;
    });
    return revoke();
  }

  public cleanupExpired(now = Date.now()): void {
    const cleanup = this.#database.transaction(() => {
      this.#database.prepare('DELETE FROM google_oauth_attempts WHERE expires_at <= ?').run(now);
      this.#database.prepare('DELETE FROM oauth_authorization_requests WHERE expires_at <= ?').run(now);
      this.#database.prepare('DELETE FROM oauth_authorization_codes WHERE expires_at <= ?').run(now);
      this.#database.prepare('DELETE FROM oauth_access_tokens WHERE expires_at <= ?').run(now);
      this.#database.prepare('DELETE FROM oauth_refresh_tokens WHERE expires_at <= ?').run(now);
    });
    cleanup();
  }

  #revokeRefreshFamily(familyId: string, clientId: string, now: number): number {
    const refresh = this.#database.prepare(`
      UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, ?)
      WHERE family_id = ? AND client_id = ?
    `).run(now, familyId, clientId);
    const access = this.#database.prepare(`
      UPDATE oauth_access_tokens SET revoked_at = COALESCE(revoked_at, ?)
      WHERE refresh_family_id = ? AND client_id = ?
    `).run(now, familyId, clientId);
    return refresh.changes + access.changes;
  }

  #pruneInactiveOAuthClients(inactiveBefore: number, now: number, limit: number): number {
    const result = this.#database.prepare(`
      DELETE FROM oauth_clients
      WHERE client_id IN (
        SELECT client.client_id
        FROM oauth_clients AS client
        WHERE client.registration_source = 'dynamic'
          AND client.trust_level = 'unverified'
          AND client.last_used_at < ?
          AND NOT EXISTS (
            SELECT 1 FROM oauth_authorization_requests AS request
            WHERE request.client_id = client.client_id
              AND request.consumed_at IS NULL
              AND request.expires_at > ?
          )
          AND NOT EXISTS (
            SELECT 1 FROM oauth_authorization_codes AS code
            WHERE code.client_id = client.client_id
              AND code.consumed_at IS NULL
              AND code.expires_at > ?
          )
          AND NOT EXISTS (
            SELECT 1 FROM oauth_access_tokens AS access
            WHERE access.client_id = client.client_id
              AND access.revoked_at IS NULL
              AND access.expires_at > ?
          )
          AND NOT EXISTS (
            SELECT 1 FROM oauth_refresh_tokens AS refresh
            WHERE refresh.client_id = client.client_id
              AND refresh.revoked_at IS NULL
              AND refresh.expires_at > ?
          )
        ORDER BY client.last_used_at, client.created_at
        LIMIT ?
      )
    `).run(inactiveBefore, now, now, now, now, limit);
    return result.changes;
  }

  #configure(): void {
    this.#database.pragma('journal_mode = WAL');
    this.#database.pragma('foreign_keys = ON');
    this.#database.pragma('busy_timeout = 5000');
    this.#database.pragma('synchronous = FULL');
  }

  #migrate(): void {
    const current = this.#database.pragma('user_version', { simple: true }) as number;
    for (let index = current; index < MIGRATIONS.length; index += 1) {
      const migration = MIGRATIONS[index];
      if (migration === undefined) {
        throw new Error(`Missing database migration ${index + 1}.`);
      }
      this.#database.transaction(() => {
        this.#database.exec(migration);
        this.#database.pragma(`user_version = ${index + 1}`);
      })();
    }
  }
}

function assertPositiveInteger(name: string, value: number): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${name} must be a positive integer.`);
  }
}

function isSupportedScope(scope: string, supportedScopes: readonly string[]): boolean {
  const values = scope.split(' ');
  return values.length > 0
    && values.every((value) => value !== '' && supportedScopes.includes(value))
    && new Set(values).size === values.length;
}

function mapPrincipal(row: PrincipalRow): Principal {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    issuer: row.issuer,
    subject: row.subject,
    ...(row.email === null ? {} : { email: row.email }),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapAuthorizationRequest(row: OAuthAuthorizationRequestRow): OAuthAuthorizationRequest {
  return {
    id: row.id,
    clientId: row.client_id,
    redirectUri: row.redirect_uri,
    clientState: row.client_state,
    codeChallenge: row.code_challenge,
    scope: row.scope,
    resource: row.resource,
    browserSessionHash: row.browser_session_hash,
    redirectConfirmed: row.redirect_confirmed === 1,
    expiresAt: row.expires_at,
    createdAt: row.created_at,
  };
}

function mapAuthorizationCode(row: OAuthAuthorizationCodeRow): OAuthAuthorizationCode {
  return {
    clientId: row.client_id,
    principalId: row.principal_id,
    redirectUri: row.redirect_uri,
    codeChallenge: row.code_challenge,
    scope: row.scope,
    resource: row.resource,
    expiresAt: row.expires_at,
  };
}

function mapAccessGrant(row: OAuthTokenRow): OAuthAccessGrant {
  return {
    clientId: row.client_id,
    principalId: row.principal_id,
    scope: row.scope,
    resource: row.resource,
    ...(typeof row.refresh_family_id === 'string'
      ? { refreshFamilyId: row.refresh_family_id }
      : {}),
    expiresAt: row.expires_at,
  };
}

function parseStringArray(value: string): string[] {
  const parsed = JSON.parse(value) as unknown;
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
    throw new Error('Stored JSON value is not a string array.');
  }
  return parsed;
}

function mergeGoogleTokens(current: GoogleTokens, update: GoogleTokens): GoogleTokens {
  return {
    ...current,
    ...(update.accessToken === undefined ? {} : { accessToken: update.accessToken }),
    ...(update.refreshToken === undefined ? {} : { refreshToken: update.refreshToken }),
    ...(update.tokenType === undefined ? {} : { tokenType: update.tokenType }),
    ...(update.expiryDate === undefined ? {} : { expiryDate: update.expiryDate }),
    ...(update.idToken === undefined ? {} : { idToken: update.idToken }),
  };
}

function gmailTokenAad(principalId: string): string {
  return `gmail_connections:${principalId}:tokens`;
}

function googleAttemptAad(id: string): string {
  return `google_oauth_attempts:${id}:code_verifier`;
}
