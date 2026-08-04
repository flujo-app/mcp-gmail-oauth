import { ClientAuthentication } from 'google-auth-library';
import { google, type gmail_v1 } from 'googleapis';

import { GMAIL_MODIFY_SCOPE } from '../auth/google-oauth.js';
import type { GoogleClientConfig } from '../config/google-client.js';
import { SqliteStore } from '../storage/sqlite-store.js';
import type { GmailConnection, GoogleTokens } from '../storage/types.js';
import type { Logger } from '../util/logger.js';
import { GmailService } from './service.js';
import { GmailServiceError } from './types.js';

export type GmailApiFactory = (auth: InstanceType<typeof google.auth.OAuth2>) => gmail_v1.Gmail;

/**
 * Creates an account-scoped Gmail service from the encrypted connection in the shared store.
 * It never accepts provider credentials from an MCP request.
 */
export class GmailClientFactory {
  public constructor(
    private readonly clientConfig: GoogleClientConfig,
    private readonly store: SqliteStore,
    private readonly logger: Logger,
    private readonly gmailApiFactory: GmailApiFactory = (auth) => google.gmail({ version: 'v1', auth }),
  ) {}

  public create(principalId: string): GmailService {
    const connection = this.store.getGmailConnection(principalId);
    this.assertUsableConnection(connection);

    const oauth = new google.auth.OAuth2({
      clientId: this.clientConfig.clientId,
      ...(this.clientConfig.clientSecret === undefined
        ? { clientAuthentication: ClientAuthentication.None }
        : { clientSecret: this.clientConfig.clientSecret }),
    });
    oauth.setCredentials(toGoogleCredentials(connection.tokens));
    oauth.on('tokens', (tokens) => {
      try {
        this.store.mergeGmailTokensIfCurrent({
          principalId: connection.principalId,
          googleClientId: connection.googleClientId,
          googleSubject: connection.googleSubject,
          tokens: fromGoogleTokenUpdate(tokens),
        });
      } catch {
        // A refresh token remains usable in memory. Do not leak credential details in logs.
        this.logger.error('Unable to persist refreshed Google credentials.', {
          principalId: connection.principalId,
        });
      }
    });

    const gmail = this.gmailApiFactory(oauth);
    return new GmailService(gmail, connection.email, this.logger, () => {
      this.invalidateConnection(connection);
    });
  }

  private assertUsableConnection(
    connection: GmailConnection | undefined,
  ): asserts connection is GmailConnection {
    if (connection === undefined) {
      throw new GmailServiceError(
        'authorization_required',
        'Connect a Google account before using Gmail operations.',
      );
    }
    if (connection.googleClientId !== this.clientConfig.clientId) {
      this.invalidateConnection(connection);
      throw new GmailServiceError(
        'authorization_required',
        'The Google account must be reconnected for the configured OAuth client.',
      );
    }
    if (!connection.scopes.includes(GMAIL_MODIFY_SCOPE)) {
      this.invalidateConnection(connection);
      throw new GmailServiceError(
        'authorization_required',
        'The connected Google account has not granted the required Gmail permission.',
      );
    }
    if (connection.tokens.refreshToken === undefined && connection.tokens.accessToken === undefined) {
      this.invalidateConnection(connection);
      throw new GmailServiceError(
        'authorization_required',
        'The connected Google account has no usable credentials.',
      );
    }
  }

  private invalidateConnection(connection: GmailConnection): void {
    try {
      this.store.deleteGmailConnectionIfCurrent({
        principalId: connection.principalId,
        googleClientId: connection.googleClientId,
        googleSubject: connection.googleSubject,
        updatedAt: connection.updatedAt,
      });
    } catch {
      this.logger.error('Unable to invalidate unusable Google credentials.', {
        principalId: connection.principalId,
      });
    }
  }
}

interface ProviderCredentials {
  access_token?: string | null;
  refresh_token?: string | null;
  token_type?: string | null;
  expiry_date?: number | null;
  id_token?: string | null;
}

function toGoogleCredentials(tokens: GoogleTokens): ProviderCredentials {
  return {
    ...(tokens.accessToken === undefined ? {} : { access_token: tokens.accessToken }),
    ...(tokens.refreshToken === undefined ? {} : { refresh_token: tokens.refreshToken }),
    ...(tokens.tokenType === undefined ? {} : { token_type: tokens.tokenType }),
    ...(tokens.expiryDate === undefined ? {} : { expiry_date: tokens.expiryDate }),
    ...(tokens.idToken === undefined ? {} : { id_token: tokens.idToken }),
  };
}

function fromGoogleTokenUpdate(update: ProviderCredentials): GoogleTokens {
  return {
    ...(update.access_token === null || update.access_token === undefined
      ? {}
      : { accessToken: update.access_token }),
    ...(update.refresh_token === null || update.refresh_token === undefined
      ? {}
      : { refreshToken: update.refresh_token }),
    ...(update.token_type === null || update.token_type === undefined
      ? {}
      : { tokenType: update.token_type }),
    ...(update.expiry_date === null || update.expiry_date === undefined
      ? {}
      : { expiryDate: update.expiry_date }),
    ...(update.id_token === null || update.id_token === undefined
      ? {}
      : { idToken: update.id_token }),
  };
}
