import { requireBearerAuth } from '@modelcontextprotocol/express';
import {
  OAuthError,
  OAuthErrorCode,
  type AuthInfo,
  type OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import type { Request, RequestHandler } from 'express';

import type { SqliteStore } from '../storage/sqlite-store.js';
import type { OAuthAccessGrant } from '../storage/types.js';
import type { OAuthServerUrls } from './metadata.js';

export const OAUTH_GRANT_LOCAL = 'mcpGmailOAuthGrant';

export interface BearerAuthenticationOptions {
  store: Pick<SqliteStore, 'getAccessToken'>;
  urls: OAuthServerUrls;
  requiredScopes?: readonly string[];
}

/** Authenticate an MCP request and expose its grant through res.locals. */
export function requireOAuthAccessToken(options: BearerAuthenticationOptions): RequestHandler {
  const middleware = requireBearerAuth({
    verifier: createOAuthTokenVerifier(options),
    requiredScopes: [...(options.requiredScopes ?? [])],
    resourceMetadataUrl: options.urls.protectedResourceMetadata,
  });

  return (request, response, next): void => {
    void middleware(request, response, (error?: unknown) => {
      if (error !== undefined) {
        next(error);
        return;
      }
      const auth = (request as AuthenticatedRequest).auth;
      const grant = auth === undefined ? undefined : options.store.getAccessToken(auth.token);
      if (grant !== undefined) {
        (response.locals as Record<string, unknown>)[OAUTH_GRANT_LOCAL] = grant;
      }
      next();
    });
  };
}

export function createOAuthTokenVerifier(
  options: Pick<BearerAuthenticationOptions, 'store' | 'urls'>,
): OAuthTokenVerifier {
  return {
    verifyAccessToken: async (token): Promise<AuthInfo> => {
      const grant = options.store.getAccessToken(token);
      if (grant === undefined || grant.resource !== options.urls.resource) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'The access token is invalid or expired.');
      }
      return Promise.resolve({
        token,
        clientId: grant.clientId,
        scopes: grant.scope.split(/\s+/u).filter(Boolean),
        expiresAt: Math.floor(grant.expiresAt / 1_000),
        resource: new URL(grant.resource),
        extra: { principalId: grant.principalId },
      });
    },
  };
}

export function getOAuthAccessGrant(locals: Record<string, unknown>): OAuthAccessGrant | undefined {
  const value = locals[OAUTH_GRANT_LOCAL];
  return isOAuthAccessGrant(value) ? value : undefined;
}

function isOAuthAccessGrant(value: unknown): value is OAuthAccessGrant {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const grant = value as Partial<OAuthAccessGrant>;
  return typeof grant.clientId === 'string'
    && typeof grant.principalId === 'string'
    && typeof grant.scope === 'string'
    && typeof grant.resource === 'string'
    && typeof grant.expiresAt === 'number';
}

type AuthenticatedRequest = Request & { auth?: AuthInfo };
