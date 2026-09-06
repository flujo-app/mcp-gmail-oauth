import { hostHeaderValidation } from '@modelcontextprotocol/express';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, type McpHttpHandler } from '@modelcontextprotocol/server';
import express, { type ErrorRequestHandler, type Express } from 'express';

import type { GoogleOAuthBroker } from './auth/google-oauth.js';
import type { AppConfig } from './config/config.js';
import type { GmailClientFactory } from './gmail/client.js';
import {
  createOAuthRouter,
  MILLISECONDS_PER_DAY,
  requireOAuthAccessToken,
  type OAuthServerUrls,
} from './oauth/index.js';
import type { SqliteStore } from './storage/sqlite-store.js';
import type { Logger } from './util/logger.js';
import { createGmailMcpServer, principalIdFromRequestContext } from './mcp/server.js';

const MCP_JSON_LIMIT = '32mb';

export interface CreateHttpAppOptions {
  config: AppConfig & { publicBaseUrl: URL };
  store: SqliteStore;
  googleBroker: GoogleOAuthBroker;
  gmail: GmailClientFactory;
  logger: Logger;
}

export interface HttpAppResult {
  app: Express;
  handler: McpHttpHandler;
  urls: OAuthServerUrls;
  close(): Promise<void>;
}

export function createHttpApp(options: CreateHttpAppOptions): HttpAppResult {
  const { config, logger } = options;
  const app = express();
  app.disable('x-powered-by');
  app.use(hostHeaderValidation(config.allowedHosts));
  const origins = new Set([config.publicBaseUrl.origin, ...(config.allowedOrigins ?? [])]);
  app.use((request, response, next) => {
    const origin = request.headers.origin;
    if (origin !== undefined && !origins.has(origin)) {
      response.set('Cache-Control', 'no-store').status(403).json({ error: 'invalid_origin' });
      return;
    }
    next();
  });
  app.use((_request, response, next) => {
    response.set('X-Content-Type-Options', 'nosniff');
    response.set('Referrer-Policy', 'no-referrer');
    if (config.publicBaseUrl.protocol === 'https:') {
      response.set('Strict-Transport-Security', 'max-age=31536000');
    }
    next();
  });

  const oauth = createOAuthRouter({
    publicBaseUrl: config.publicBaseUrl,
    store: options.store,
    googleBroker: options.googleBroker,
    logger,
    allowInsecureHttp: config.allowInsecureHttp,
    abuseProtection: {
      perIpRequestLimit: config.oauthRateLimitPerMinute,
      globalRequestLimit: config.oauthGlobalRateLimitPerMinute,
      perIpConcurrencyLimit: config.oauthMaxConcurrentPerIp,
      globalConcurrencyLimit: config.oauthMaxConcurrent,
      trustedProxyHops: config.oauthTrustedProxyHops,
    },
    registrationAbuseProtection: {
      perIpRequestLimit: config.oauthDcrRateLimitPerHour,
      globalRequestLimit: config.oauthGlobalDcrRateLimitPerHour,
      trustedProxyHops: config.oauthTrustedProxyHops,
    },
    dynamicClientLimit: config.oauthDynamicClientLimit,
    dynamicClientMaxIdleMs: config.oauthDynamicClientMaxIdleDays * MILLISECONDS_PER_DAY,
  });
  app.use(oauth.router);

  const handler = createMcpHandler((context) => createGmailMcpServer({
    principalId: principalIdFromRequestContext(context),
    gmail: options.gmail,
    logger,
  }), {
    legacy: 'stateless',
    responseMode: 'auto',
    onerror: (error) => logger.error('MCP HTTP request failed.', { error: error.message }),
  });
  const nodeHandler = toNodeHandler(handler, {
    onerror: (error) => logger.error('MCP HTTP adapter failed.', { error: error.message }),
  });
  const requireAccessToken = requireOAuthAccessToken({
    store: options.store,
    urls: oauth.urls,
    requiredScopes: ['mcp'],
  });

  app.all(
    '/mcp',
    requireAccessToken,
    express.json({ limit: MCP_JSON_LIMIT, type: ['application/json', 'application/*+json'] }),
    (request, response, next) => {
      void nodeHandler(request, response, request.body as unknown).catch(next);
    },
  );

  const errorHandler: ErrorRequestHandler = (error, _request, response, _next) => {
    logger.warn('HTTP request rejected.', {
      error: error instanceof Error ? error.message : String(error),
    });
    if (!response.headersSent) {
      response.status(isBodyTooLarge(error) ? 413 : 400).json({
        jsonrpc: '2.0',
        error: {
          code: -32_700,
          message: isBodyTooLarge(error) ? 'Request body too large' : 'Invalid request body',
        },
        id: null,
      });
    }
  };
  app.use(errorHandler);

  return { app, handler, urls: oauth.urls, close: async () => { oauth.close(); await handler.close(); } };
}

function isBodyTooLarge(error: unknown): boolean {
  return error !== null
    && typeof error === 'object'
    && (error as { type?: unknown }).type === 'entity.too.large';
}
