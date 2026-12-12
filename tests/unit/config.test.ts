import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { resolveConfig, type RawConfig } from '../../src/config/config.js';

describe('resolveConfig', () => {
  it('starts stdio with the bundled FLUJO Desktop OAuth client by default', () => {
    expect(resolveConfig({ transport: 'stdio' }).googleClientPath).toBeUndefined();
  });

  it('still requires an explicit Web OAuth client for HTTP transport', () => {
    expect(() => resolveConfig({
      transport: 'http',
      allowInsecureHttp: true,
    })).toThrow(/HTTP transport requires a Google Web OAuth client/u);
  });

  it('preserves a self-hosted Desktop OAuth client override', () => {
    expect(resolveConfig({
      transport: 'stdio',
      googleClientPath: 'google.json',
    }).googleClientPath).toBe(path.resolve('google.json'));
  });

  it('derives port-agnostic host allowlists for localhost and hosted origins', () => {
    expect(resolveConfig({
      transport: 'http',
      googleClientPath: 'google.json',
      listen: '127.0.0.1:3000',
      allowInsecureHttp: true,
      allowedHosts: [],
    }).allowedHosts).toEqual(['127.0.0.1']);

    expect(resolveConfig({
      transport: 'remote',
      googleClientPath: 'google.json',
      listen: '0.0.0.0:3000',
      publicBaseUrl: 'https://Mail.Example:8443',
      allowedHosts: ['Internal.Example'],
    }).allowedHosts).toEqual(['internal.example', 'mail.example']);
  });

  it('requires explicit dangerous mode for loopback HTTP OAuth endpoints', () => {
    expect(() => resolveConfig({
      transport: 'http',
      googleClientPath: 'google.json',
      listen: '127.0.0.1:3000',
    })).toThrow(/explicitly enable --allow-insecure-http/u);

    expect(resolveConfig({
      transport: 'http',
      googleClientPath: 'google.json',
      listen: '127.0.0.1:3000',
      allowInsecureHttp: true,
    }).publicBaseUrl?.href).toBe('http://127.0.0.1:3000/');
  });

  it.each([
    'https://example.com',
    'example.com:8443',
    'example.com/path',
  ])('rejects non-hostname allowlist entry %s', (allowedHost) => {
    expect(() => resolveConfig({
      transport: 'http',
      googleClientPath: 'google.json',
      allowInsecureHttp: true,
      allowedHosts: [allowedHost],
    })).toThrow(/allowed hostname/u);
  });

  it('uses bounded OAuth abuse and DCR lifecycle defaults', () => {
    expect(resolveConfig({
      transport: 'stdio',
      googleClientPath: 'google.json',
    })).toMatchObject({
      oauthRateLimitPerMinute: 120,
      oauthGlobalRateLimitPerMinute: 10_000,
      oauthDcrRateLimitPerHour: 10,
      oauthGlobalDcrRateLimitPerHour: 100,
      oauthMaxConcurrentPerIp: 8,
      oauthMaxConcurrent: 128,
      oauthTrustedProxyHops: 0,
      oauthDynamicClientLimit: 1_000,
      oauthDynamicClientMaxIdleDays: 30,
    });
  });

  it.each([
    ['oauthRateLimitPerMinute', 0],
    ['oauthGlobalRateLimitPerMinute', -1],
    ['oauthDcrRateLimitPerHour', 0],
    ['oauthGlobalDcrRateLimitPerHour', 0],
    ['oauthMaxConcurrentPerIp', 0],
    ['oauthMaxConcurrent', -1],
    ['oauthDynamicClientLimit', 0],
    ['oauthDynamicClientMaxIdleDays', 0],
    ['oauthTrustedProxyHops', -1],
  ] as const)('rejects invalid abuse-control setting %s=%s', (name, value) => {
    const raw: RawConfig = {
      transport: 'stdio',
      googleClientPath: 'google.json',
      [name]: value,
    };
    expect(() => resolveConfig(raw)).toThrow(/must be an integer/u);
  });

  it('accepts zero trusted proxy hops explicitly', () => {
    expect(resolveConfig({
      transport: 'stdio',
      googleClientPath: 'google.json',
      oauthTrustedProxyHops: 0,
    }).oauthTrustedProxyHops).toBe(0);
  });
});

it('accepts explicit port 80 and exact browser origin configuration', () => {
  const config = resolveConfig({transport:'http',googleClientPath:'unused',listen:'127.0.0.1:80',
    allowInsecureHttp:true,allowedOrigins:['https://Client.Example:443']});
  expect(config.listenPort).toBe(80);
  expect(config.allowedOrigins).toEqual(['https://client.example']);
});
it.each(['user@localhost:3000','localhost:3000/path','localhost:3000?query','localhost:3000#fragment'])('rejects malformed listener %s', listen => {
  expect(() => resolveConfig({transport:'stdio',listen})).toThrow();
});
