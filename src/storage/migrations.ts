export const MIGRATIONS: readonly string[] = [
  `
    CREATE TABLE tenants (
      id TEXT PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE TABLE principals (
      id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
      issuer TEXT NOT NULL,
      subject TEXT NOT NULL,
      email TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE (tenant_id, issuer, subject)
    ) STRICT;

    CREATE TABLE gmail_connections (
      principal_id TEXT PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
      google_client_id TEXT NOT NULL,
      google_subject TEXT NOT NULL,
      email TEXT NOT NULL,
      scopes_json TEXT NOT NULL,
      encrypted_tokens TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    ) STRICT;

    CREATE TABLE google_oauth_attempts (
      id TEXT PRIMARY KEY,
      state_hash TEXT NOT NULL UNIQUE,
      flow TEXT NOT NULL CHECK (flow IN ('stdio-link', 'remote-login')),
      principal_id TEXT REFERENCES principals(id) ON DELETE CASCADE,
      authorization_request_id TEXT,
      redirect_uri TEXT NOT NULL,
      encrypted_secrets TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      consumed_at INTEGER,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE INDEX google_oauth_attempts_expiry_idx
      ON google_oauth_attempts (expires_at);

    CREATE TABLE oauth_clients (
      client_id TEXT PRIMARY KEY,
      client_name TEXT,
      client_uri TEXT,
      redirect_uris_json TEXT NOT NULL,
      grant_types_json TEXT NOT NULL,
      response_types_json TEXT NOT NULL,
      token_endpoint_auth_method TEXT NOT NULL CHECK (token_endpoint_auth_method = 'none'),
      registration_source TEXT NOT NULL CHECK (registration_source = 'dynamic'),
      trust_level TEXT NOT NULL CHECK (trust_level = 'unverified'),
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE TABLE oauth_authorization_requests (
      id TEXT PRIMARY KEY,
      client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
      redirect_uri TEXT NOT NULL,
      client_state TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      scope TEXT NOT NULL,
      resource TEXT NOT NULL,
      browser_session_hash TEXT NOT NULL,
      redirect_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (redirect_confirmed IN (0, 1)),
      expires_at INTEGER NOT NULL,
      consumed_at INTEGER,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE INDEX oauth_authorization_requests_expiry_idx
      ON oauth_authorization_requests (expires_at);

    CREATE TABLE oauth_authorization_codes (
      code_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
      principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
      redirect_uri TEXT NOT NULL,
      code_challenge TEXT NOT NULL,
      scope TEXT NOT NULL,
      resource TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      consumed_at INTEGER,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE INDEX oauth_authorization_codes_expiry_idx
      ON oauth_authorization_codes (expires_at);

    CREATE TABLE oauth_access_tokens (
      token_hash TEXT PRIMARY KEY,
      client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
      principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
      scope TEXT NOT NULL,
      resource TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE INDEX oauth_access_tokens_expiry_idx
      ON oauth_access_tokens (expires_at);

    CREATE TABLE oauth_refresh_tokens (
      token_hash TEXT PRIMARY KEY,
      family_id TEXT NOT NULL,
      client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
      principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
      scope TEXT NOT NULL,
      resource TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked_at INTEGER,
      replaced_by_hash TEXT,
      created_at INTEGER NOT NULL
    ) STRICT;

    CREATE INDEX oauth_refresh_tokens_family_idx
      ON oauth_refresh_tokens (family_id);
    CREATE INDEX oauth_refresh_tokens_expiry_idx
      ON oauth_refresh_tokens (expires_at);
  `,
  `
    ALTER TABLE oauth_clients
      ADD COLUMN last_used_at INTEGER NOT NULL DEFAULT 0;

    UPDATE oauth_clients
      SET last_used_at = created_at
      WHERE last_used_at = 0;

    CREATE INDEX oauth_clients_lifecycle_idx
      ON oauth_clients (registration_source, trust_level, last_used_at);
  `,
  `
    ALTER TABLE oauth_access_tokens
      ADD COLUMN refresh_family_id TEXT;

    CREATE INDEX oauth_access_tokens_refresh_family_idx
      ON oauth_access_tokens (refresh_family_id);
  `,
  `
    ALTER TABLE gmail_connections ADD COLUMN connection_id TEXT NOT NULL DEFAULT '';
    UPDATE gmail_connections SET connection_id = lower(hex(randomblob(16)));
    ALTER TABLE oauth_clients ADD COLUMN registration_method TEXT NOT NULL DEFAULT 'dcr'
      CHECK (registration_method IN ('dcr', 'cimd'));
  `,
];
