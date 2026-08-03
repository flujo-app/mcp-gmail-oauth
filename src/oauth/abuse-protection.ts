import { isIP, SocketAddress } from 'node:net';

import type { Request, RequestHandler, Response } from 'express';

import {
  DEFAULT_OAUTH_GLOBAL_RATE_LIMIT,
  DEFAULT_OAUTH_MAX_CONCURRENT,
  DEFAULT_OAUTH_MAX_CONCURRENT_PER_IP,
  DEFAULT_OAUTH_MAX_TRACKED_IPS,
  DEFAULT_OAUTH_RATE_LIMIT_PER_IP,
  DEFAULT_OAUTH_RATE_LIMIT_WINDOW_MS,
  DEFAULT_OAUTH_TRUSTED_PROXY_HOPS,
} from './defaults.js';

interface IpBucket {
  windowStartedAt: number;
  requests: number;
  active: number;
}

export interface OAuthAbuseProtectionOptions {
  windowMs?: number;
  perIpRequestLimit?: number;
  globalRequestLimit?: number;
  perIpConcurrencyLimit?: number;
  globalConcurrencyLimit?: number;
  maxTrackedIps?: number;
  trustedProxyHops?: number;
  now?: () => number;
}

/**
 * A bounded, process-local guard for public OAuth and MCP HTTP routes.
 * Deployments with multiple processes should also enforce limits at the edge.
 */
export function createOAuthAbuseProtection(
  options: OAuthAbuseProtectionOptions = {},
): RequestHandler {
  const windowMs = boundedInteger(
    'windowMs',
    options.windowMs ?? DEFAULT_OAUTH_RATE_LIMIT_WINDOW_MS,
    1_000,
    60 * 60 * 1_000,
  );
  const perIpRequestLimit = boundedInteger(
    'perIpRequestLimit',
    options.perIpRequestLimit ?? DEFAULT_OAUTH_RATE_LIMIT_PER_IP,
    1,
    1_000_000,
  );
  const globalRequestLimit = boundedInteger(
    'globalRequestLimit',
    options.globalRequestLimit ?? DEFAULT_OAUTH_GLOBAL_RATE_LIMIT,
    1,
    10_000_000,
  );
  const perIpConcurrencyLimit = boundedInteger(
    'perIpConcurrencyLimit',
    options.perIpConcurrencyLimit ?? DEFAULT_OAUTH_MAX_CONCURRENT_PER_IP,
    1,
    10_000,
  );
  const globalConcurrencyLimit = boundedInteger(
    'globalConcurrencyLimit',
    options.globalConcurrencyLimit ?? DEFAULT_OAUTH_MAX_CONCURRENT,
    1,
    100_000,
  );
  const maxTrackedIps = boundedInteger(
    'maxTrackedIps',
    options.maxTrackedIps ?? DEFAULT_OAUTH_MAX_TRACKED_IPS,
    1,
    1_000_000,
  );
  const trustedProxyHops = boundedInteger(
    'trustedProxyHops',
    options.trustedProxyHops ?? DEFAULT_OAUTH_TRUSTED_PROXY_HOPS,
    0,
    16,
  );
  const now = options.now ?? Date.now;
  const ipBuckets = new Map<string, IpBucket>();
  const overflowBucket: IpBucket = { windowStartedAt: 0, requests: 0, active: 0 };
  const globalBucket: IpBucket = { windowStartedAt: 0, requests: 0, active: 0 };
  let lastPrunedAt = 0;

  return (request, response, next): void => {
    const timestamp = now();
    if (timestamp - lastPrunedAt >= windowMs) {
      pruneExpiredBuckets(ipBuckets, timestamp, windowMs);
      lastPrunedAt = timestamp;
    }
    const address = resolveOAuthClientIp(request, trustedProxyHops);
    const ipBucket = getIpBucket(ipBuckets, overflowBucket, address, timestamp, maxTrackedIps);
    resetWindowIfNeeded(globalBucket, timestamp, windowMs);
    resetWindowIfNeeded(ipBucket, timestamp, windowMs);

    const globalRetryMs = consumeRate(globalBucket, globalRequestLimit, timestamp, windowMs);
    const ipRetryMs = consumeRate(ipBucket, perIpRequestLimit, timestamp, windowMs);
    const rateRetryMs = Math.max(globalRetryMs, ipRetryMs);
    if (rateRetryMs > 0) {
      rejectOverloaded(response, rateRetryMs);
      return;
    }
    if (
      globalBucket.active >= globalConcurrencyLimit
      || ipBucket.active >= perIpConcurrencyLimit
    ) {
      rejectOverloaded(response, 1_000);
      return;
    }

    globalBucket.active += 1;
    ipBucket.active += 1;
    let released = false;
    const release = (): void => {
      if (released) {
        return;
      }
      released = true;
      globalBucket.active = Math.max(0, globalBucket.active - 1);
      ipBucket.active = Math.max(0, ipBucket.active - 1);
    };
    response.once('finish', release);
    response.once('close', release);
    next();
  };
}

/** Resolve one normalized address without trusting forwarding headers by default. */
export function resolveOAuthClientIp(request: Request, trustedProxyHops = 0): string {
  const remoteAddress = normalizeIpAddress(request.socket.remoteAddress) ?? 'unknown';
  if (trustedProxyHops === 0) {
    return remoteAddress;
  }
  const forwarded = request.header('x-forwarded-for');
  if (forwarded === undefined) {
    return remoteAddress;
  }
  const entries = forwarded.split(',').map((entry) => entry.trim());
  const candidate = entries[entries.length - trustedProxyHops];
  return candidate === undefined ? remoteAddress : normalizeIpAddress(candidate) ?? remoteAddress;
}

function normalizeIpAddress(value: string | undefined): string | undefined {
  if (value === undefined || value === '') {
    return undefined;
  }
  const trimmed = value.trim().replace(/^\[|\]$/gu, '');
  const mappedIpv4 = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/iu.exec(trimmed)?.[1];
  if (mappedIpv4 !== undefined && isIP(mappedIpv4) === 4) {
    return mappedIpv4;
  }
  const family = isIP(trimmed);
  if (family === 4) {
    return trimmed;
  }
  if (family !== 6) {
    return undefined;
  }
  return SocketAddress.parse(`[${trimmed}]:0`)?.address.toLowerCase();
}

function getIpBucket(
  buckets: Map<string, IpBucket>,
  overflow: IpBucket,
  address: string,
  now: number,
  maximum: number,
): IpBucket {
  const existing = buckets.get(address);
  if (existing !== undefined) {
    return existing;
  }
  if (buckets.size >= maximum) {
    return overflow;
  }
  const created: IpBucket = { windowStartedAt: now, requests: 0, active: 0 };
  buckets.set(address, created);
  return created;
}

function resetWindowIfNeeded(bucket: IpBucket, now: number, windowMs: number): void {
  if (bucket.windowStartedAt === 0 || now >= bucket.windowStartedAt + windowMs) {
    bucket.windowStartedAt = now;
    bucket.requests = 0;
  }
}

function consumeRate(bucket: IpBucket, limit: number, now: number, windowMs: number): number {
  bucket.requests += 1;
  return bucket.requests > limit
    ? Math.max(1, bucket.windowStartedAt + windowMs - now)
    : 0;
}

function pruneExpiredBuckets(buckets: Map<string, IpBucket>, now: number, windowMs: number): void {
  for (const [address, bucket] of buckets) {
    if (bucket.active === 0 && now >= bucket.windowStartedAt + windowMs) {
      buckets.delete(address);
    }
  }
}

function rejectOverloaded(response: Response, retryAfterMs: number): void {
  response.set('Cache-Control', 'no-store');
  response.set('Retry-After', String(Math.max(1, Math.ceil(retryAfterMs / 1_000))));
  response.status(429).json({
    error: 'temporarily_unavailable',
    error_description: 'Too many requests. Retry later.',
  });
}

function boundedInteger(name: string, value: number, minimum: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} must be an integer from ${minimum} through ${maximum}.`);
  }
  return value;
}
