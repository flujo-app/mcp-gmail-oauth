import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { createServer, request as httpRequest } from 'node:http';

const extension = 'co.com.flujo/mcp-stdio-oauth';
const capabilities = { extensions: { [extension]: { version: '0.1', urlElicitation: true } }, elicitation: { url: {} } };
const envelope = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': { name: 'installed-artifact-smoke', version: '1.0.0' },
  'io.modelcontextprotocol/clientCapabilities': capabilities };
function urlIn(value) {
  if (!value || typeof value !== 'object') return undefined;
  if (typeof value.url === 'string' && value.url.startsWith('https://accounts.google.com/')) return value.url;
  for (const item of Object.values(value)) { const found = urlIn(item); if (found) return found; }
}
function deadline(promise, ms, message) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })])
    .finally(() => clearTimeout(timer));
}

export async function exerciseCli(cli, cwd = process.cwd()) {
  const temporary = await mkdtemp(path.join(tmpdir(), 'gmail-wire-'));
  try {
    for (const era of ['modern', 'legacy']) {
      const db = path.join(temporary, era + '.sqlite');
      const child = spawn(process.execPath, [cli, '--transport', 'stdio', '--database', db, '--log-level', 'error'], {
        cwd, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env,
          MCP_GMAIL_ENCRYPTION_KEY: Buffer.alloc(32, 31).toString('base64url') },
      });
      let stderr = '';
      child.stderr.setEncoding('utf8'); child.stderr.on('data', text => { stderr += text; });
      const exit = new Promise((resolve, reject) => { child.once('error', reject); child.once('exit', (code, signal) => resolve({ code, signal })); });
      const messages = [];
      const observers = new Set();
      const lines = createInterface({ input: child.stdout });
      lines.on('line', line => { const message = JSON.parse(line); messages.push(message); for (const notify of observers) notify(); });
      const wait = (predicate) => deadline(new Promise(resolve => {
        const check = () => { const found = messages.find(predicate); if (found) { observers.delete(check); resolve(found); } };
        observers.add(check); check();
      }), 20_000, era + ' wire response timed out');
      let nextId = 1;
      const send = message => child.stdin.write(JSON.stringify(message) + '\n');
      const call = async (method, params = {}) => {
        const id = nextId++;
        send({ jsonrpc: '2.0', id, method, params: era === 'modern' ? { ...params, _meta: envelope } : params });
        return wait(message => message.id === id && !message.method);
      };
      try {
        if (era === 'modern') {
          const discovery = await call('server/discover');
          assert.equal(discovery.result._meta['io.modelcontextprotocol/serverInfo'].name, 'mcp-gmail-oauth');
        } else {
          const initialized = await call('initialize', { protocolVersion: '2025-11-25',
            clientInfo: { name: 'installed-artifact-smoke', version: '1.0.0' }, capabilities });
          assert.equal(initialized.result.protocolVersion, '2025-11-25');
          send({ jsonrpc: '2.0', method: 'notifications/initialized' });
        }
        const listed = await call('tools/list');
        assert.equal(listed.result.tools.length, 18);
        const invalid = await call('tools/call', { name: 'gmail_send_message',
          arguments: { to: ['recipient@example.test'], subject: 'bad\r\nBcc: injected@example.test', text: 'fixture' } });
        assert.ok(invalid.error || invalid.result?.isError);
        const unavailable = await call('tools/call', { name: 'gmail_list_labels', arguments: {} });
        assert.equal(unavailable.error.code, -32042);
        assert.equal(unavailable.error.data[extension].state, 'authorization_required');
        let authorizationUrl;
        if (era === 'modern') {
          const started = await call(extension + '/start', { authorizationId: 'google-workspace' });
          assert.equal(started.result.resultType, 'input_required');
          authorizationUrl = urlIn(started.result);
        } else {
          const starting = call(extension + '/start', { authorizationId: 'google-workspace' });
          const elicitation = await wait(message => message.method === 'elicitation/create');
          authorizationUrl = elicitation.params.url;
          send({ jsonrpc: '2.0', id: elicitation.id, result: { action: 'accept' } });
          assert.equal((await starting).result.state, 'authorization_pending');
        }
        assert.ok(authorizationUrl);
        const callback = new URL(authorizationUrl).searchParams.get('redirect_uri');
        assert.ok(callback?.startsWith('http://127.0.0.1:'));
        assert.equal((await fetch(callback + '/unused', { signal: AbortSignal.timeout(2000) })).status, 404);
        child.stdin.end();
        assert.deepEqual(await deadline(exit, 7000, 'CLI did not close pending OAuth on stdin EOF'), { code: 0, signal: null });
        await assert.rejects(fetch(callback, { signal: AbortSignal.timeout(1000) }));
        assert.equal((await readFile(db)).subarray(0, 16).toString(), 'SQLite format 3\0');
        assert.ok(!stderr.includes('accounts.google.com') && !stderr.includes('code_verifier') && !stderr.includes('refresh_token'));
        console.log(era + ': 18 tools, invalid input, negotiated auth error, pending loopback and EOF cleanup passed');
      } finally { if (child.exitCode === null) child.kill(); lines.close(); observers.clear(); await exit; }
    }
  } finally { await rm(temporary, { recursive: true, force: true }); }
}

export async function exerciseHttp(entry) {
  const api = await import(pathToFileURL(entry).href);
  const store = new api.SqliteStore(':memory:', Buffer.alloc(32, 32));
  const config = api.resolveConfig({ transport: 'http', googleClientPath: 'unused.json',
    publicBaseUrl: 'http://127.0.0.1:4444', allowInsecureHttp: true });
  const client = { kind: 'web', clientId: 'fixture-web', clientSecret: 'fixture-secret',
    authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenEndpoint: 'https://oauth2.googleapis.com/token', redirectUris: ['http://127.0.0.1:4444/oauth/google/callback'] };
  const logger = new api.Logger('error');
  const broker = new api.GoogleOAuthBroker(client, store, logger);
  const gmail = new api.GmailClientFactory(client, store, logger);
  const principal = store.ensureLocalPrincipal('fixture-http');
  store.saveOAuthClient({ clientId: 'fixture-client', redirectUris: ['http://127.0.0.1:9876/callback'],
    grantTypes: ['authorization_code'], responseTypes: ['code'], tokenEndpointAuthMethod: 'none',
    registrationSource: 'dynamic', trustLevel: 'unverified', createdAt: Date.now(), lastUsedAt: Date.now() });
  store.saveAccessToken('fixture-access', { clientId: 'fixture-client', principalId: principal.id,
    resource: 'http://127.0.0.1:4444/mcp', scope: 'mcp', expiresAt: Date.now() + 60_000 });
  const result = api.createHttpApp({ config, store, googleBroker: broker, gmail, logger });
  const server = createServer(result.app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port;
  try {
    const missing = await fetch(base + '/mcp'); assert.equal(missing.status, 401);
    assert.match(missing.headers.get('www-authenticate'), /resource_metadata/);
    const metadata = await (await fetch(base + '/.well-known/oauth-authorization-server')).json();
    assert.equal(metadata.client_id_metadata_document_supported, true);
    for (const origin of ['http://127.0.0.1:7777', 'https://127.0.0.1:4444', 'null']) {
      const blocked = await fetch(base + '/mcp', { headers: { Origin: origin, Authorization: 'Bearer fixture-access' } });
      assert.equal(blocked.status, 403);
    }
    const hostileHost = await new Promise((resolve, reject) => {
      const req = httpRequest(base + '/mcp', { headers: { Host: 'evil.example.test', Authorization: 'Bearer fixture-access' } },
        res => { res.resume(); resolve(res.statusCode); }); req.on('error', reject); req.end();
    });
    assert.equal(hostileHost, 403);
    const rpc = async (method, params, modern) => {
      const response = await fetch(base + '/mcp', { method: 'POST', headers: {
        Authorization: 'Bearer fixture-access', Origin: 'http://127.0.0.1:4444',
        'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'Mcp-Method': method,
        ...(modern ? { 'Mcp-Protocol-Version': '2026-07-28' } : { 'Mcp-Protocol-Version': '2025-11-25' }),
      }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
      assert.equal(response.status, 200);
      assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
      const text = await response.text();
      return JSON.parse(text.startsWith('event:') || text.startsWith('data:') ? text.split('\n').find(line => line.startsWith('data:')).slice(5) : text);
    };
    assert.ok((await rpc('server/discover', { _meta: envelope }, true)).result);
    const initialized = await rpc('initialize', { protocolVersion: '2025-11-25', clientInfo: { name: 'fixture', version: '1' }, capabilities: {} }, false);
    assert.equal(initialized.result.protocolVersion, '2025-11-25');
    for (const modern of [true, false]) {
      const listed = await rpc('tools/list', modern ? { _meta: envelope } : {}, modern);
      assert.equal(listed.result.tools.length, 18);
    }
    console.log('HTTP: actual SDK modern/legacy, native SQLite bearer, exact Origin/Host and CIMD discovery passed');
  } finally { broker.close(); gmail.close(); server.closeAllConnections(); await new Promise(resolve => server.close(() => resolve())); await result.close(); store.close(); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  if (process.argv[2] === '--http-only') {
    assert.ok(process.argv[3], 'An installed HTTP entry point is required.');
    await exerciseHttp(path.resolve(process.argv[3]));
  } else {
    await exerciseCli(path.resolve('dist/cli.js'));
    await exerciseHttp(path.resolve('dist/index.js'));
  }
}
