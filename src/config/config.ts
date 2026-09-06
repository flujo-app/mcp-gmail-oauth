import { homedir } from 'node:os';
import path from 'node:path';

import { z } from 'zod';

import {
  DEFAULT_OAUTH_DYNAMIC_CLIENT_LIMIT,
  DEFAULT_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS,
  DEFAULT_OAUTH_DCR_RATE_LIMIT_PER_IP,
  DEFAULT_OAUTH_GLOBAL_RATE_LIMIT,
  DEFAULT_OAUTH_GLOBAL_DCR_RATE_LIMIT,
  DEFAULT_OAUTH_MAX_CONCURRENT,
  DEFAULT_OAUTH_MAX_CONCURRENT_PER_IP,
  DEFAULT_OAUTH_RATE_LIMIT_PER_IP,
  DEFAULT_OAUTH_TRUSTED_PROXY_HOPS,
} from '../oauth/defaults.js';
import type { LogLevel } from '../util/logger.js';

export type TransportMode = 'stdio' | 'http';

export interface AppConfig {
  transport: TransportMode;
  databasePath: string;
  googleClientPath?: string;
  localUserId: string;
  listenHost: string;
  listenPort: number;
  publicBaseUrl?: URL;
  allowInsecureHttp: boolean;
  oauthRateLimitPerMinute: number;
  oauthGlobalRateLimitPerMinute: number;
  oauthDcrRateLimitPerHour: number;
  oauthGlobalDcrRateLimitPerHour: number;
  oauthMaxConcurrentPerIp: number;
  oauthMaxConcurrent: number;
  oauthTrustedProxyHops: number;
  oauthDynamicClientLimit: number;
  oauthDynamicClientMaxIdleDays: number;
  allowedHosts: string[];
  allowedOrigins?: string[];
  encryptionKey?: string;
  logLevel: LogLevel;
}

const LogLevelSchema = z.enum(['debug', 'info', 'warn', 'error']);
const TransportSchema = z.enum(['stdio', 'http']);

export interface RawConfig {
  transport?: string;
  databasePath?: string;
  googleClientPath?: string;
  localUserId?: string;
  listen?: string;
  publicBaseUrl?: string;
  allowInsecureHttp?: boolean;
  oauthRateLimitPerMinute?: string | number;
  oauthGlobalRateLimitPerMinute?: string | number;
  oauthDcrRateLimitPerHour?: string | number;
  oauthGlobalDcrRateLimitPerHour?: string | number;
  oauthMaxConcurrentPerIp?: string | number;
  oauthMaxConcurrent?: string | number;
  oauthTrustedProxyHops?: string | number;
  oauthDynamicClientLimit?: string | number;
  oauthDynamicClientMaxIdleDays?: string | number;
  allowedHosts?: string[];
  allowedOrigins?: string[];
  encryptionKey?: string;
  logLevel?: string;
}

export function resolveConfig(raw: RawConfig): AppConfig {
  const requestedTransport = raw.transport ?? process.env['MCP_GMAIL_TRANSPORT'] ?? 'stdio';
  const transport = TransportSchema.parse(requestedTransport === 'remote' ? 'http' : requestedTransport);
  const defaultDatabasePath = path.join(homedir(), '.mcp-gmail-oauth', 'mcp-gmail-oauth.sqlite');
  const databasePath = path.resolve(
    raw.databasePath ?? process.env['MCP_GMAIL_DB_PATH'] ?? defaultDatabasePath,
  );
  const googleClientPath = raw.googleClientPath ?? process.env['GOOGLE_OAUTH_CLIENT_FILE'];
  if (
    transport === 'http'
    && (googleClientPath === undefined || googleClientPath.trim() === '')
  ) {
    throw new Error(
      'HTTP transport requires a Google Web OAuth client JSON file. Pass --google-client or GOOGLE_OAUTH_CLIENT_FILE.',
    );
  }

  const listen = raw.listen ?? process.env['MCP_GMAIL_LISTEN'] ?? '127.0.0.1:3000';
  const { host: listenHost, port: listenPort } = parseListenAddress(listen);
  const allowInsecureHttp = raw.allowInsecureHttp
    ?? parseBoolean('MCP_GMAIL_ALLOW_INSECURE_HTTP', process.env['MCP_GMAIL_ALLOW_INSECURE_HTTP'])
    ?? false;
  const publicBaseUrlValue = raw.publicBaseUrl ?? process.env['MCP_GMAIL_PUBLIC_BASE_URL'];
  const publicBaseUrl = transport === 'http'
    ? normalizePublicBaseUrl(
        publicBaseUrlValue ?? `http://${formatHost(listenHost)}:${listenPort}`,
        allowInsecureHttp,
      )
    : undefined;

  if (transport === 'http' && !isLoopbackHost(listenHost) && publicBaseUrlValue === undefined) {
    throw new Error('--public-base-url is required when the HTTP listener is not bound to loopback.');
  }

  const allowedHosts = (raw.allowedHosts ?? parseCsv(process.env['MCP_GMAIL_ALLOWED_HOSTS']))
    .map(normalizeAllowedHostname);
  // Host aliases do not implicitly trust browser origins on other ports or schemes.
  const derivedAllowedHosts = publicBaseUrl === undefined ? [] : [publicBaseUrl.hostname];
  const encryptionKey = raw.encryptionKey ?? process.env['MCP_GMAIL_ENCRYPTION_KEY'];
  const oauthRateLimitPerMinute = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_RATE_LIMIT_PER_MINUTE',
    raw.oauthRateLimitPerMinute ?? process.env['MCP_GMAIL_OAUTH_RATE_LIMIT_PER_MINUTE'],
    DEFAULT_OAUTH_RATE_LIMIT_PER_IP,
    1,
    1_000_000,
  );
  const oauthGlobalRateLimitPerMinute = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_GLOBAL_RATE_LIMIT_PER_MINUTE',
    raw.oauthGlobalRateLimitPerMinute ?? process.env['MCP_GMAIL_OAUTH_GLOBAL_RATE_LIMIT_PER_MINUTE'],
    DEFAULT_OAUTH_GLOBAL_RATE_LIMIT,
    1,
    10_000_000,
  );
  const oauthDcrRateLimitPerHour = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_DCR_RATE_LIMIT_PER_HOUR',
    raw.oauthDcrRateLimitPerHour ?? process.env['MCP_GMAIL_OAUTH_DCR_RATE_LIMIT_PER_HOUR'],
    DEFAULT_OAUTH_DCR_RATE_LIMIT_PER_IP,
    1,
    100_000,
  );
  const oauthGlobalDcrRateLimitPerHour = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_GLOBAL_DCR_RATE_LIMIT_PER_HOUR',
    raw.oauthGlobalDcrRateLimitPerHour
      ?? process.env['MCP_GMAIL_OAUTH_GLOBAL_DCR_RATE_LIMIT_PER_HOUR'],
    DEFAULT_OAUTH_GLOBAL_DCR_RATE_LIMIT,
    1,
    1_000_000,
  );
  const oauthMaxConcurrentPerIp = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_MAX_CONCURRENT_PER_IP',
    raw.oauthMaxConcurrentPerIp ?? process.env['MCP_GMAIL_OAUTH_MAX_CONCURRENT_PER_IP'],
    DEFAULT_OAUTH_MAX_CONCURRENT_PER_IP,
    1,
    10_000,
  );
  const oauthMaxConcurrent = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_MAX_CONCURRENT',
    raw.oauthMaxConcurrent ?? process.env['MCP_GMAIL_OAUTH_MAX_CONCURRENT'],
    DEFAULT_OAUTH_MAX_CONCURRENT,
    1,
    100_000,
  );
  const oauthTrustedProxyHops = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_TRUSTED_PROXY_HOPS',
    raw.oauthTrustedProxyHops ?? process.env['MCP_GMAIL_OAUTH_TRUSTED_PROXY_HOPS'],
    DEFAULT_OAUTH_TRUSTED_PROXY_HOPS,
    0,
    16,
  );
  const oauthDynamicClientLimit = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_DYNAMIC_CLIENT_LIMIT',
    raw.oauthDynamicClientLimit ?? process.env['MCP_GMAIL_OAUTH_DYNAMIC_CLIENT_LIMIT'],
    DEFAULT_OAUTH_DYNAMIC_CLIENT_LIMIT,
    1,
    1_000_000,
  );
  const oauthDynamicClientMaxIdleDays = parseBoundedInteger(
    'MCP_GMAIL_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS',
    raw.oauthDynamicClientMaxIdleDays ?? process.env['MCP_GMAIL_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS'],
    DEFAULT_OAUTH_DYNAMIC_CLIENT_MAX_IDLE_DAYS,
    1,
    3_650,
  );

  return {
    transport,
    databasePath,
    ...(googleClientPath === undefined || googleClientPath.trim() === ''
      ? {}
      : { googleClientPath: path.resolve(googleClientPath) }),
    localUserId: raw.localUserId ?? process.env['MCP_GMAIL_LOCAL_USER_ID'] ?? 'local',
    listenHost,
    listenPort,
    ...(publicBaseUrl === undefined ? {} : { publicBaseUrl }),
    allowInsecureHttp,
    oauthRateLimitPerMinute,
    oauthGlobalRateLimitPerMinute,
    oauthDcrRateLimitPerHour,
    oauthGlobalDcrRateLimitPerHour,
    oauthMaxConcurrentPerIp,
    oauthMaxConcurrent,
    oauthTrustedProxyHops,
    oauthDynamicClientLimit,
    oauthDynamicClientMaxIdleDays,
    allowedHosts: [...new Set([...allowedHosts, ...derivedAllowedHosts])],
    allowedOrigins: (raw.allowedOrigins ?? parseCsv(process.env['MCP_GMAIL_ALLOWED_ORIGINS']))
      .map((origin) => normalizePublicBaseUrl(origin, allowInsecureHttp).origin),
    ...(encryptionKey === undefined ? {} : { encryptionKey }),
    logLevel: LogLevelSchema.parse(raw.logLevel ?? process.env['MCP_GMAIL_LOG_LEVEL'] ?? 'info'),
  };
}

function parseListenAddress(value: string): { host: string; port: number } {
  let url: URL;
  try {
    url = new URL(`http://${value}`);
  } catch (error) {
    throw new Error(`Invalid listen address: ${value}. Expected host:port.`, { cause: error });
  }
  const address = /^(\[[0-9a-fA-F:]+\]|[^:/\\\\?#@\s]+):(\d+)$/u.exec(value);
  if (address === null || url.pathname !== '/' || url.username || url.password || url.search || url.hash) {
    throw new Error('Invalid listen address. Expected host:port without credentials or a path.');
  }
  const port = Number(address[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`Invalid listen port in ${value}.`);
  }
  return { host: url.hostname.replace(/^\[|\]$/g, ''), port };
}

function normalizePublicBaseUrl(value: string, allowInsecureHttp: boolean): URL {
  const url = new URL(value);
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    throw new Error('The public base URL cannot contain credentials, a query, or a fragment.');
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new Error('The public base URL must be an origin without a path.');
  }
  if (
    url.protocol !== 'https:'
    && !(
      allowInsecureHttp
      && url.protocol === 'http:'
      && isLoopbackHost(url.hostname)
    )
  ) {
    throw new Error(
      'The public base URL must use HTTPS. For loopback-only development, explicitly enable --allow-insecure-http.',
    );
  }
  url.pathname = '/';
  return url;
}

function parseBoolean(name: string, value: string | undefined): boolean | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (value === 'true' || value === '1') {
    return true;
  }
  if (value === 'false' || value === '0') {
    return false;
  }
  throw new Error(`${name} must be true, false, 1, or 0.`);
}

function parseBoundedInteger(
  name: string,
  value: string | number | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
): number {
  const parsed = value === undefined
    ? fallback
    : typeof value === 'number'
      ? value
      : Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new Error(`${name} must be an integer from ${minimum} through ${maximum}.`);
  }
  return parsed;
}

export function isLoopbackHost(host: string): boolean {
  const normalized = host.toLowerCase().replace(/^\[|\]$/g, '');
  return normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1';
}

function formatHost(host: string): string {
  return host.includes(':') ? `[${host}]` : host;
}

function parseCsv(value: string | undefined): string[] {
  return value === undefined
    ? []
    : value.split(',').map((item) => item.trim()).filter((item) => item !== '');
}

function normalizeAllowedHostname(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed === ''
    || trimmed.includes('://')
    || /[/\\?#@]/u.test(trimmed)
    || (!trimmed.startsWith('[') && trimmed.includes(':'))
  ) {
    throw new Error(`Invalid allowed hostname: ${value}. Use a hostname without a scheme, port, or path.`);
  }
  let url: URL;
  try {
    url = new URL(`http://${trimmed}`);
  } catch (error) {
    throw new Error(`Invalid allowed hostname: ${value}.`, { cause: error });
  }
  if (
    url.username !== ''
    || url.password !== ''
    || url.port !== ''
    || url.pathname !== '/'
    || url.search !== ''
    || url.hash !== ''
    || url.hostname === ''
  ) {
    throw new Error(`Invalid allowed hostname: ${value}. Use a hostname without a scheme, port, or path.`);
  }
  return url.hostname;
}
