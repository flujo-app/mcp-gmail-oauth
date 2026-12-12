import { readFileSync } from 'node:fs';
import { createServer as createTlsServer, request as httpsRequest, type RequestOptions } from 'node:https';
import { createServer, type IncomingMessage } from 'node:http';
import express from 'express';
import { afterEach, expect, it, vi } from 'vitest';
import { CimdResolver, fetchCimd, isPublicAddress, metadataUrl } from '../../src/oauth/cimd.js';
import { createOAuthRouter } from '../../src/oauth/router.js';
import { SqliteStore } from '../../src/storage/sqlite-store.js';
import { Logger } from '../../src/util/logger.js';
import { pkceChallenge } from '../../src/util/crypto.js';

const tls = JSON.parse(readFileSync(new URL('../fixtures/cimd-tls.json', import.meta.url), 'utf8')) as { key: string; cert: string };
const id = 'https://client.example.test/metadata.json';
const metadata = { client_id: id, client_name: 'Fixture client', redirect_uris: ['http://127.0.0.1:9876/callback'], token_endpoint_auth_method: 'none' };
const cleanup: Array<() => Promise<void> | void> = [];
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close(); });

async function fixture() {
  let hits = 0;
  let mode = 'ok';
  let document: unknown = metadata;
  const server = createTlsServer(tls, (request, response) => {
    hits++;
    expect(request.headers.authorization).toBeUndefined();
    expect(request.headers.cookie).toBeUndefined();
    expect(request.headers['accept-encoding']).toBe('identity');
    if (mode === 'hang') return;
    if (mode === 'redirect') { response.writeHead(302, { Location: 'http://127.0.0.1/private' }); response.end(); return; }
    response.setHeader('content-type', mode === 'html' ? 'text/html' : 'application/json');
    response.setHeader('cache-control', mode === 'no-store' ? 'no-store' : 'max-age=60');
    if (mode === 'compressed') response.setHeader('content-encoding', 'gzip');
    if (mode === 'oversized') { response.write('"'); response.end('x'.repeat(33_000)); return; }
    if (mode === 'invalid') { response.end('{'); return; }
    response.end(JSON.stringify(document));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  cleanup.push(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); });
  const port = (server.address() as { port: number }).port;
  const request = ((url: URL, options: RequestOptions, callback: (response: IncomingMessage) => void) => {
    // Assert production pins the vetted address, then route this test's trusted TLS endpoint locally.
    const pinned = options.lookup as (host: string, opts: object, cb: (error: Error | null, address: string, family: number) => void) => void;
    pinned(url.hostname, {}, (error, address, family) => { expect(error).toBeNull(); expect(address).toBe('93.184.216.34'); expect(family).toBe(4); });
    expect(options.agent).toBe(false);
    return httpsRequest(url, { ...options, port, ca: tls.cert, servername: 'client.example.test',
      lookup: (_host, _options, cb) => cb(null, '127.0.0.1', 4) }, callback);
  }) as typeof httpsRequest;
  const options = { resolve: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]), request };
  return { options, get hits() { return hits; }, set mode(value: string) { mode = value; }, set document(value: unknown) { document = value; } };
}

it.each(['127.0.0.1','10.0.0.1','169.254.169.254','192.168.1.1','100.64.0.1','192.0.2.4','198.18.0.1','224.0.0.1','0.0.0.0','::1','::ffff:127.0.0.1','fc00::1','fe80::1','ff00::1','2001:db8::1'])('rejects non-public address %s', (address) => {
  expect(isPublicAddress(address)).toBe(false);
});
it('accepts public IPv4 and IPv6', () => {
  expect(isPublicAddress('1.1.1.1')).toBe(true); expect(isPublicAddress('2606:4700:4700::1111')).toBe(true);
});
it.each(['http://client.example.test/meta','https://user:password@client.example.test/meta','https://client.example.test/','https://client.example.test/meta#fragment','https://client.example.test/\\private','https://client.example.test/meta\n'])('rejects invalid CIMD URL %s', value => {
  expect(() => metadataUrl(value)).toThrow();
});
it('rejects mixed DNS answers before opening a connection', async () => {
  const request = vi.fn() as unknown as typeof httpsRequest;
  await expect(fetchCimd(new URL(id), AbortSignal.timeout(1000), { request,
    resolve: async () => [{ address: '1.1.1.1', family: 4 }, { address: '127.0.0.1', family: 4 }] })).rejects.toThrow(/prohibited/u);
  expect(request).not.toHaveBeenCalled();
});
it('fetches real TLS JSON, pins DNS and obeys cache expiry/no-store', async () => {
  const f = await fixture(); let now = Date.now();
  const resolver = new CimdResolver(value => value, { ...f.options, now: () => now });
  cleanup.push(() => resolver.close());
  expect(await resolver.resolve(id)).toEqual(metadata);
  const copy = await resolver.resolve(id); copy['client_name'] = 'changed by caller';
  expect((await resolver.resolve(id))['client_name']).toBe('Fixture client'); expect(f.hits).toBe(1);
  now += 61_000; await resolver.resolve(id); expect(f.hits).toBe(2);
  f.mode = 'no-store'; now += 61_000; await resolver.resolve(id); await resolver.resolve(id);
  expect(f.hits).toBe(4);
});
it.each(['redirect','html','compressed','oversized','invalid'])('rejects a real HTTPS %s response', async mode => {
  const f = await fixture(); f.mode = mode;
  const resolver = new CimdResolver(value => value, f.options); cleanup.push(() => resolver.close());
  await expect(resolver.resolve(id)).rejects.toThrow(); expect(f.hits).toBe(1);
});
it('rejects mismatched client IDs and missing names', async () => {
  const f = await fixture(); f.mode = 'no-store';
  const resolver = new CimdResolver(value => value, f.options); cleanup.push(() => resolver.close());
  f.document = { ...metadata, client_id: id + '?different' }; await expect(resolver.resolve(id)).rejects.toThrow(/match/u);
  f.document = { ...metadata, client_name: undefined }; await expect(resolver.resolve(id)).rejects.toThrow(/required/u);
});
it('aborts real hanging HTTPS and bounds simultaneous DNS work', async () => {
  const f = await fixture(); f.mode = 'hang';
  const resolver = new CimdResolver(value => value, { ...f.options, timeoutMs: 500 }); cleanup.push(() => resolver.close());
  await expect(resolver.resolve(id)).rejects.toThrow();
  const stalled = new CimdResolver(value => value, { timeoutMs: 100, resolve: () => new Promise(() => undefined) });
  cleanup.push(() => stalled.close());
  const pending = Array.from({ length: 8 }, (_, n) => stalled.resolve(id + '?n=' + n).catch(() => undefined));
  await expect(stalled.resolve(id + '?overflow')).rejects.toThrow(/capacity/u);
  await Promise.all(pending);
  stalled.close(); await expect(stalled.resolve(id)).rejects.toThrow();
});
it('uses CIMD in actual OAuth routes, shares the client cap, and refreshes metadata without deleting grants', async () => {
  const f = await fixture(); f.mode = 'no-store';
  const store = new SqliteStore(':memory:', Buffer.alloc(32, 23)); cleanup.push(() => store.close());
  const broker = { beginRemote: vi.fn(), completeRemote: vi.fn() };
  const oauth = createOAuthRouter({ publicBaseUrl: 'https://gmail.example.test', store, logger: new Logger('error'),
    googleBroker: broker, cimdNetwork: f.options, dynamicClientLimit: 1 });
  cleanup.push(() => oauth.close());
  const app = express(); app.use(oauth.router); const server = createServer(app);
  await new Promise<void>(resolve => server.listen(0,'127.0.0.1',resolve));
  cleanup.push(async () => { server.closeAllConnections(); await new Promise<void>(resolve=>server.close(()=>resolve())); });
  const base = 'http://127.0.0.1:' + (server.address() as {port:number}).port;
  const query = new URLSearchParams({ client_id:id,redirect_uri:metadata.redirect_uris[0]!,response_type:'code',
    code_challenge_method:'S256',code_challenge:pkceChallenge('v'.repeat(43)),state:'fixture-state',scope:'mcp',resource:oauth.urls.resource });
  const consent = await fetch(base+'/oauth/authorize?'+query);
  expect(consent.status).toBe(200); expect(await consent.text()).toContain('Unverified OAuth client');
  expect(broker.beginRemote).not.toHaveBeenCalled();
  expect(store.getOAuthClient(id)?.registrationMethod).toBe('cimd');
  const principal=store.ensureLocalPrincipal('fixture');
  store.saveAccessToken('fixture-token', {clientId:id,principalId:principal.id,scope:'mcp',resource:oauth.urls.resource,expiresAt:Date.now()+60000});
  f.document = {...metadata,client_name:'Updated name'};
  expect((await fetch(base+'/oauth/authorize?'+query)).status).toBe(200);
  expect(store.getAccessToken('fixture-token')?.principalId).toBe(principal.id);
  expect(store.getOAuthClient(id)?.clientName).toBe('Updated name');
  const dcr = await fetch(base+'/oauth/register',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(metadata)});
  expect(dcr.status).toBe(429);
  f.document = {...metadata,redirect_uris:['https://different.example.test/callback']};
  expect((await fetch(base+'/oauth/authorize?'+query)).status).toBe(400);
  f.mode = 'redirect';
  const token = await fetch(base+'/oauth/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({client_id:id,grant_type:'authorization_code',code:'invalid',code_verifier:'v'.repeat(43),redirect_uri:metadata.redirect_uris[0]!,resource:oauth.urls.resource})});
  expect(token.status).toBe(400); expect(await token.json()).toMatchObject({error:'invalid_client'});
  const revoke = await fetch(base+'/oauth/revoke',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:id,token:'fixture-token'})});
  expect(revoke.status).toBe(200); expect(store.getAccessToken('fixture-token')).toBeUndefined();
});
