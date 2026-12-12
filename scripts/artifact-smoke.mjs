import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, writeFile, access, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { exerciseCli } from './wire-smoke.mjs';

const npmCli = process.env.npm_execpath;
assert.ok(npmCli, 'Run this gate with npm run test:package.');
function npm(args, cwd) {
  const result = spawnSync(process.execPath, [npmCli, ...args], { cwd, encoding: 'utf8', timeout: 600_000,
    maxBuffer: 16 * 1024 * 1024, env: process.env });
  assert.equal(result.status, 0, 'npm ' + args[0] + ' failed: ' + (result.error?.message ?? result.stderr));
  return result.stdout;
}
const root = process.cwd();
const temporary = await mkdtemp(path.join(tmpdir(), 'gmail-installed-'));
try {
  const packed = JSON.parse(npm(['pack', '--json', '--pack-destination', temporary], root))[0];
  assert.ok(packed.size < 1_000_000);
  assert.ok(packed.files.some(file => file.path === 'dist/cli.js'));
  assert.ok(!packed.files.some(file => /(?:^|\/)(?:tests|node_modules)\//u.test(file.path) || /\.(?:sqlite|key|pem)$/u.test(file.path)));
  await writeFile(path.join(temporary, 'package.json'), JSON.stringify({ name: 'gmail-artifact-consumer', private: true, type: 'module' }));
  npm(['install', '--omit=dev', '--no-fund', '--no-audit', path.join(temporary, packed.filename)], temporary);
  const installed = path.join(temporary, 'node_modules', 'mcp-gmail-oauth');
  const manifest = JSON.parse(await readFile(path.join(installed, 'package.json'), 'utf8'));
  assert.equal(manifest.version, packed.version);
  for (const dev of ['typescript','vitest','tsx']) await assert.rejects(access(path.join(temporary, 'node_modules', dev)));
  assert.match(npm(['exec', '--offline', '--', 'mcp-gmail-oauth', '--help'], temporary), /Gmail MCP server/);
  await exerciseCli(path.join(installed, manifest.bin['mcp-gmail-oauth']), temporary);
  // Windows cannot unload a native .node DLL from this process before cleanup.
  const http = spawnSync(process.execPath, [path.join(root, 'scripts/wire-smoke.mjs'), '--http-only', path.join(installed, 'dist/index.js')],
    { cwd: temporary, encoding: 'utf8', timeout: 60_000, maxBuffer: 4 * 1024 * 1024, env: process.env });
  assert.equal(http.status, 0, 'Installed HTTP process failed: ' + (http.error?.message ?? http.stderr));
  process.stdout.write(http.stdout);
  const audit = JSON.parse(npm(['audit', '--omit=dev', '--json'], temporary));
  assert.equal(audit.metadata.vulnerabilities.total, 0);
  console.log('Installed production-only tarball passed; ' + packed.size + ' compressed bytes; native SQLite, both transports/eras, pending OAuth EOF and audit 0.');
} finally { await rm(temporary, { recursive: true, force: true }); }
