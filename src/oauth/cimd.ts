import { Resolver } from 'node:dns/promises';
import { isIP } from 'node:net';
import { request as httpsRequest, type RequestOptions } from 'node:https';
import ipaddr from 'ipaddr.js';
import { abortable } from '../util/provider-boundary.js';

export interface CimdNetworkOptions {
  resolve?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
  request?: typeof httpsRequest;
  timeoutMs?: number;
  now?: () => number;
}

export function isPublicAddress(value: string): boolean {
  try { return ipaddr.process(value).range() === 'unicast'; }
  catch { return false; }
}

export function metadataUrl(clientId: string): URL {
  if (clientId.length > 2048 || /[\\\s\u0000-\u001f\u007f]/u.test(clientId)) throw new Error('Invalid CIMD URL.');
  const url = new URL(clientId);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.pathname === '/') {
    throw new Error('CIMD client_id must be an HTTPS URL with a path.');
  }
  return url;
}

async function publicLookup(hostname: string, signal: AbortSignal): Promise<Array<{ address: string; family: number }>> {
  const family = isIP(hostname);
  if (family !== 0) return [{ address: hostname, family }];
  const resolver = new Resolver({ timeout: 1500, tries: 1 });
  const cancel = () => resolver.cancel();
  signal.throwIfAborted();
  signal.addEventListener('abort', cancel, { once: true });
  try {
    const answers = await Promise.allSettled([resolver.resolve4(hostname), resolver.resolve6(hostname)]);
    signal.throwIfAborted();
    return answers.flatMap((answer, index) => answer.status === 'fulfilled'
      ? answer.value.map((address) => ({ address, family: index === 0 ? 4 : 6 })) : []);
  } finally { signal.removeEventListener('abort', cancel); }
}

/** HTTPS retrieval pins a verified public DNS answer; redirects and ambient credentials are never used. */
export async function fetchCimd(
  url: URL, signal: AbortSignal, options: CimdNetworkOptions = {},
): Promise<{ document: Record<string, unknown>; ttlMs: number }> {
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const resolve = options.resolve ?? ((host: string) => publicLookup(host, signal));
  const records = await abortable(resolve(hostname), signal);
  if (!records.length || records.some((entry) => !isPublicAddress(entry.address))) {
    throw new Error('CIMD DNS resolved to a prohibited address.');
  }
  const pinned = records[0]!;
  signal.throwIfAborted();
  return new Promise((resolveResult, reject) => {
    const requestOptions: RequestOptions = {
      method: 'GET', agent: false, signal, family: pinned.family,
      headers: { Accept: 'application/json', 'Accept-Encoding': 'identity' },
      lookup: (_host, _options, callback) => callback(null, pinned.address, pinned.family),
    };
    const request = (options.request ?? httpsRequest)(url, requestOptions, (response) => {
      const fail = (message: string) => { response.destroy(); reject(new Error(message)); };
      if (response.statusCode !== 200) { fail('CIMD endpoint must return HTTP 200 without redirects.'); return; }
      const mime = response.headers['content-type']?.split(';')[0]?.trim().toLowerCase();
      if (mime !== 'application/json' && mime !== 'application/oauth-client-metadata+json') {
        fail('CIMD response must be JSON.'); return;
      }
      if (response.headers['content-encoding'] && response.headers['content-encoding'] !== 'identity') {
        fail('Compressed CIMD responses are not accepted.'); return;
      }
      if (Number(response.headers['content-length'] ?? 0) > 32_768) {
        fail('CIMD response is too large.'); return;
      }
      let size = 0;
      const chunks: Buffer[] = [];
      response.on('error', reject);
      response.on('aborted', () => reject(new Error('CIMD response was truncated.')));
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 32_768) { fail('CIMD response is too large.'); return; }
        chunks.push(chunk);
      });
      response.on('end', () => {
        try {
          const document: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
          if (document === null || typeof document !== 'object' || Array.isArray(document)) throw new Error('Invalid CIMD JSON.');
          const control = response.headers['cache-control'] ?? '';
          const maxAge = /(?:^|,)\s*max-age\s*=\s*"?(\d+)"?/iu.exec(control)?.[1];
          const age = Number(response.headers.age ?? 0);
          const dateAge = Math.max(0, Date.now() - Date.parse(response.headers.date ?? ''));
          const remaining = (maxAge === undefined ? 60 : Math.min(300, Number(maxAge))) * 1000
            - Math.max(Number.isFinite(age) ? age * 1000 : 0, Number.isFinite(dateAge) ? dateAge : 0);
          const ttlMs = /(?:^|,)\s*(?:no-store|no-cache)(?:\s|,|=|$)/iu.test(control) ? 0 : Math.max(0, remaining);
          resolveResult({ document: document as Record<string, unknown>, ttlMs });
        } catch { reject(new Error('Invalid CIMD JSON.')); }
      });
    });
    request.on('error', () => reject(new Error('CIMD HTTPS retrieval failed.')));
    request.end();
  });
}

/** Fixed resource limits apply before DNS, including concurrent cache misses. */
export class CimdResolver<T> {
  readonly #cache = new Map<string, { value: T; expiresAt: number }>();
  readonly #pending = new Map<string, Promise<T>>();
  readonly #shutdown = new AbortController();
  public constructor(private readonly validate: (document: Record<string, unknown>) => T,
    private readonly options: CimdNetworkOptions = {}) {}
  public close(): void { this.#shutdown.abort(); this.#cache.clear(); }
  public async resolve(clientId: string): Promise<T> {
    this.#shutdown.signal.throwIfAborted();
    const url = metadataUrl(clientId);
    const now = this.options.now ?? Date.now;
    const cached = this.#cache.get(clientId);
    if (cached && cached.expiresAt > now()) return structuredClone(cached.value);
    this.#cache.delete(clientId);
    const pending = this.#pending.get(clientId);
    if (pending) return structuredClone(await pending);
    if (this.#pending.size >= 8) throw new Error('CIMD request capacity reached.');
    const signal = AbortSignal.any([this.#shutdown.signal, AbortSignal.timeout(this.options.timeoutMs ?? 5000)]);
    const promise = (async () => {
      const { document, ttlMs } = await fetchCimd(url, signal, this.options);
      if (document['client_id'] !== clientId || typeof document['client_name'] !== 'string'
        || document['client_name'].length === 0 || document['client_name'].length > 200) {
        throw new Error('CIMD client_id must match exactly and client_name is required.');
      }
      const value = this.validate(document);
      if (ttlMs > 0) {
        while (this.#cache.size >= 128) this.#cache.delete(this.#cache.keys().next().value!);
        this.#cache.set(clientId, { value, expiresAt: now() + ttlMs });
      }
      return value;
    })();
    this.#pending.set(clientId, promise);
    try { return structuredClone(await promise); }
    finally { this.#pending.delete(clientId); }
  }
}
