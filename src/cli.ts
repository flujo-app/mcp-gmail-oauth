#!/usr/bin/env node

import { type Server } from 'node:http';

import { Command } from 'commander';
import { StdioServerTransport, serveStdio, type StdioServerHandle } from '@modelcontextprotocol/server/stdio';

import { loadOrCreateEncryptionKey } from './auth/encryption-key.js';
import { GoogleOAuthBroker } from './auth/google-oauth.js';
import { LocalOAuthCoordinator } from './auth/local-oauth-coordinator.js';
import { resolveConfig, isLoopbackHost, type RawConfig } from './config/config.js';
import {
  bundledGoogleDesktopClient,
  loadGoogleClientConfig,
  type GoogleClientConfig,
} from './config/google-client.js';
import { GmailClientFactory } from './gmail/client.js';
import { createHttpApp } from './http-app.js';
import { MILLISECONDS_PER_DAY } from './oauth/defaults.js';
import { createGmailMcpServer } from './mcp/server.js';
import { StdioOAuthMrtrTransport } from './mcp/stdio-oauth-extension.js';
import { SqliteStore } from './storage/sqlite-store.js';
import { Logger } from './util/logger.js';

interface CliOptions {
  transport?: string;
  database?: string;
  googleClient?: string;
  localUserId?: string;
  listen?: string;
  publicBaseUrl?: string;
  allowInsecureHttp?: boolean;
  oauthRateLimitPerMinute?: string;
  oauthGlobalRateLimitPerMinute?: string;
  oauthDcrRateLimitPerHour?: string;
  oauthGlobalDcrRateLimitPerHour?: string;
  oauthMaxConcurrentPerIp?: string;
  oauthMaxConcurrent?: string;
  oauthTrustedProxyHops?: string;
  oauthDynamicClientLimit?: string;
  oauthDynamicClientMaxIdleDays?: string;
  allowedHost: string[];
  allowedOrigin: string[];
  logLevel?: string;
}

interface RuntimeResources {
  store: SqliteStore;
  googleBroker: GoogleOAuthBroker;
  gmail: GmailClientFactory;
  coordinator?: LocalOAuthCoordinator;
  stdioHandle?: StdioServerHandle;
  httpServer?: Server;
  httpHandlerClose?: () => Promise<void>;
  cleanupTimer: NodeJS.Timeout;
}

async function main(): Promise<void> {
  const cli = createCommand().parse();
  const values = cli.opts<CliOptions>();
  const raw: RawConfig = {
    ...(values.transport === undefined ? {} : { transport: values.transport }),
    ...(values.database === undefined ? {} : { databasePath: values.database }),
    ...(values.googleClient === undefined ? {} : { googleClientPath: values.googleClient }),
    ...(values.localUserId === undefined ? {} : { localUserId: values.localUserId }),
    ...(values.listen === undefined ? {} : { listen: values.listen }),
    ...(values.publicBaseUrl === undefined ? {} : { publicBaseUrl: values.publicBaseUrl }),
    ...(values.allowInsecureHttp === true ? { allowInsecureHttp: true } : {}),
    ...(values.oauthRateLimitPerMinute === undefined
      ? {}
      : { oauthRateLimitPerMinute: values.oauthRateLimitPerMinute }),
    ...(values.oauthGlobalRateLimitPerMinute === undefined
      ? {}
      : { oauthGlobalRateLimitPerMinute: values.oauthGlobalRateLimitPerMinute }),
    ...(values.oauthDcrRateLimitPerHour === undefined
      ? {}
      : { oauthDcrRateLimitPerHour: values.oauthDcrRateLimitPerHour }),
    ...(values.oauthGlobalDcrRateLimitPerHour === undefined
      ? {}
      : { oauthGlobalDcrRateLimitPerHour: values.oauthGlobalDcrRateLimitPerHour }),
    ...(values.oauthMaxConcurrentPerIp === undefined
      ? {}
      : { oauthMaxConcurrentPerIp: values.oauthMaxConcurrentPerIp }),
    ...(values.oauthMaxConcurrent === undefined
      ? {}
      : { oauthMaxConcurrent: values.oauthMaxConcurrent }),
    ...(values.oauthTrustedProxyHops === undefined
      ? {}
      : { oauthTrustedProxyHops: values.oauthTrustedProxyHops }),
    ...(values.oauthDynamicClientLimit === undefined
      ? {}
      : { oauthDynamicClientLimit: values.oauthDynamicClientLimit }),
    ...(values.oauthDynamicClientMaxIdleDays === undefined
      ? {}
      : { oauthDynamicClientMaxIdleDays: values.oauthDynamicClientMaxIdleDays }),
    ...(values.allowedHost.length === 0 ? {} : { allowedHosts: values.allowedHost }),
    ...(values.allowedOrigin.length === 0 ? {} : { allowedOrigins: values.allowedOrigin }),
    ...(values.logLevel === undefined ? {} : { logLevel: values.logLevel }),
  };
  const config = resolveConfig(raw);
  const logger = new Logger(config.logLevel);
  if (config.transport === 'http' && config.allowInsecureHttp) {
    logger.warn(
      'DANGEROUS DEVELOPMENT MODE: OAuth endpoints are using loopback HTTP and are not MCP authorization compliant.',
    );
  }
  validateHostedSecrets(config);
  const key = await loadOrCreateEncryptionKey(config.databasePath, config.encryptionKey);
  const googleClient = config.googleClientPath === undefined
    ? bundledGoogleDesktopClient()
    : await loadGoogleClientConfig(config.googleClientPath);
  validateGoogleClientForTransport(googleClient, config.transport, config.publicBaseUrl);
  const store = new SqliteStore(config.databasePath, key);
  const googleBroker = new GoogleOAuthBroker(googleClient, store, logger);
  const gmail = new GmailClientFactory(googleClient, store, logger);
  const cleanupTimer = setInterval(() => {
    try {
      const now = Date.now();
      store.cleanupExpired(now);
      store.pruneInactiveOAuthClients(
        now - config.oauthDynamicClientMaxIdleDays * MILLISECONDS_PER_DAY,
        now,
      );
    } catch (error) {
      logger.error('Scheduled storage cleanup failed.', {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }, 60 * 60 * 1_000);
  cleanupTimer.unref();
  const resources: RuntimeResources = { store, cleanupTimer, googleBroker, gmail };

  try {
    if (config.transport === 'stdio') {
      const principal = store.ensureLocalPrincipal(config.localUserId);
      const coordinator = new LocalOAuthCoordinator(googleBroker, logger);
      resources.coordinator = coordinator;
      resources.stdioHandle = serveStdio(({ era }) => createGmailMcpServer({
        principalId: principal.id,
        gmail,
        logger,
        stdioOAuth: {
          era,
          store,
          coordinator,
          googleClientId: googleClient.clientId,
          requestStateKey: key,
        },
      }), {
        legacy: 'serve',
        transport: new StdioOAuthMrtrTransport(new StdioServerTransport(
          process.stdin,
          process.stdout,
          { maxBufferSize: 32 * 1024 * 1024 },
        )),
        onerror: (error) => logger.error('MCP stdio transport failed.', { error: error.message }),
      });
      logger.info('Gmail MCP server started.', { transport: 'stdio' });
    } else {
      const publicBaseUrl = config.publicBaseUrl;
      if (publicBaseUrl === undefined) {
        throw new Error('HTTP transport requires a public base URL.');
      }
      const result = createHttpApp({
        config: { ...config, publicBaseUrl },
        store,
        googleBroker,
        gmail,
        logger,
      });
      resources.httpHandlerClose = result.close;
      resources.httpServer = await listen(result.app, config.listenHost, config.listenPort);
      logger.info('Gmail MCP server started.', {
        transport: 'http',
        listenHost: config.listenHost,
        listenPort: config.listenPort,
        publicBaseUrl: publicBaseUrl.href,
        mcpResource: result.urls.resource,
      });
    }
  } catch (error) {
    await closeResources(resources);
    throw error;
  }

  installShutdownHandlers(resources, logger);
}

function createCommand(): Command {
  return new Command()
    .name('mcp-gmail-oauth')
    .description('Self-hostable Gmail MCP server over stdio or Streamable HTTP')
    .version('0.1.0')
    .option('--transport <mode>', 'stdio, http, or remote (alias for http)')
    .option('--database <path>', 'path to the shared SQLite database')
    .option('--google-client <path>', 'override the bundled Desktop client, or provide an HTTP Web client JSON file')
    .option('--local-user-id <id>', 'stable local principal identifier for stdio mode')
    .option('--listen <host:port>', 'HTTP bind address')
    .option('--public-base-url <url>', 'externally visible HTTP(S) origin')
    .option('--allow-insecure-http', 'allow non-compliant loopback HTTP for development only')
    .option('--oauth-rate-limit-per-minute <count>', 'per-IP OAuth/MCP HTTP request limit per minute')
    .option('--oauth-global-rate-limit-per-minute <count>', 'global OAuth/MCP HTTP request limit per minute')
    .option('--oauth-dcr-rate-limit-per-hour <count>', 'per-IP dynamic client registrations per hour')
    .option('--oauth-global-dcr-rate-limit-per-hour <count>', 'global dynamic client registrations per hour')
    .option('--oauth-max-concurrent-per-ip <count>', 'per-IP OAuth/MCP in-flight request limit')
    .option('--oauth-max-concurrent <count>', 'global OAuth/MCP in-flight request limit')
    .option('--oauth-trusted-proxy-hops <count>', 'fixed number of trusted reverse-proxy hops')
    .option('--oauth-dynamic-client-limit <count>', 'maximum unverified dynamic OAuth clients')
    .option('--oauth-dynamic-client-max-idle-days <days>', 'days before an inactive dynamic client can be pruned')
    .option('--allowed-host <hostname>', 'additional allowed Host hostname', collect, [])
    .option('--allowed-origin <origin>', 'additional exact browser origin (scheme, hostname and port)', collect, [])
    .option('--log-level <level>', 'debug, info, warn, or error');
}

function collect(value: string, previous: string[]): string[] {
  return [...previous, value];
}

function validateHostedSecrets(config: ReturnType<typeof resolveConfig>): void {
  if (
    config.transport === 'http'
    && config.publicBaseUrl !== undefined
    && !isLoopbackHost(config.publicBaseUrl.hostname)
    && config.encryptionKey === undefined
  ) {
    throw new Error(
      'Hosted HTTP mode requires MCP_GMAIL_ENCRYPTION_KEY (32 random bytes encoded as base64url or hex).',
    );
  }
}

function validateGoogleClientForTransport(
  client: GoogleClientConfig,
  transport: 'stdio' | 'http',
  publicBaseUrl: URL | undefined,
): void {
  if (transport === 'stdio') {
    if (client.kind !== 'desktop') {
      throw new Error('Stdio mode requires a Google OAuth Desktop application client JSON file.');
    }
    return;
  }
  if (client.kind !== 'web') {
    throw new Error('HTTP mode requires a Google OAuth Web application client JSON file.');
  }
  if (publicBaseUrl === undefined) {
    throw new Error('HTTP mode requires a public base URL.');
  }
  const callback = new URL('/oauth/google/callback', publicBaseUrl).href;
  if (!client.redirectUris.includes(callback)) {
    throw new Error(`The Google Web client must register this exact redirect URI: ${callback}`);
  }
}

async function listen(app: import('express').Express, host: string, port: number): Promise<Server> {
  return new Promise<Server>((resolve, reject) => {
    const server = app.listen(port, host);
    server.once('error', reject);
    server.once('listening', () => {
      server.off('error', reject);
      resolve(server);
    });
  });
}

function installShutdownHandlers(resources: RuntimeResources, logger: Logger): void {
  let closing = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (closing) {
      return;
    }
    closing = true;
    logger.info('Stopping Gmail MCP server.', { signal });
    try {
      await closeResources(resources);
      process.exitCode = 0;
    } catch (error) {
      logger.error('Graceful shutdown failed.', {
        error: error instanceof Error ? error.message : String(error),
      });
      process.exitCode = 1;
    }
  };
  if (resources.stdioHandle !== undefined) {
    process.stdin.once('end', () => void shutdown('stdin EOF'));
    process.stdin.once('close', () => void shutdown('stdin closed'));
    if (process.stdin.readableEnded) void shutdown('stdin EOF');
  }
  process.once('SIGINT', () => void shutdown('SIGINT'));
  process.once('SIGTERM', () => void shutdown('SIGTERM'));
}

async function closeResources(resources: RuntimeResources): Promise<void> {
  clearInterval(resources.cleanupTimer);
  resources.googleBroker.close();
  resources.gmail.close();
  await resources.coordinator?.close();
  await resources.stdioHandle?.close();
  await resources.httpHandlerClose?.();
  if (resources.httpServer !== undefined) {
    await new Promise<void>((resolve, reject) => {
      resources.httpServer?.close((error) => error === undefined ? resolve() : reject(error));
      resources.httpServer?.closeAllConnections();
    });
  }
  resources.store.close();
}

void main().catch((error: unknown) => {
  // Do not serialize config objects here: they may contain an encryption key.
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
