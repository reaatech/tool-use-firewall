import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const scratch = process.env.RUNNER_TEMP ?? path.resolve(root, '..', '.work');
await mkdir(scratch, { recursive: true });
const temporary = await mkdtemp(path.join(scratch, 'tool-use-firewall-packed-'));
const packages = [
  '@reaatech/tool-use-firewall-approvals',
  '@reaatech/tool-use-firewall-audit',
  '@reaatech/tool-use-firewall-config',
  '@reaatech/tool-use-firewall-core',
  '@reaatech/tool-use-firewall-policies',
  '@reaatech/tool-use-firewall-server',
  'tool-use-firewall',
];
const run = (command, args, options = {}) =>
  execFileSync(command, args, { encoding: 'utf8', ...options });

try {
  for (const name of packages) {
    run('pnpm', ['--filter', name, 'pack', '--pack-destination', temporary], {
      cwd: root,
      stdio: 'inherit',
    });
  }
  const archives = (await readdir(temporary))
    .filter((file) => file.endsWith('.tgz'))
    .map((file) => path.join(temporary, file));
  assert.equal(archives.length, packages.length);

  const consumer = path.join(temporary, 'consumer');
  await mkdir(consumer);
  await writeFile(
    path.join(consumer, 'package.json'),
    JSON.stringify({ private: true, type: 'module' }),
  );
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', ...archives], {
    cwd: consumer,
    stdio: 'inherit',
  });

  await writeFile(
    path.join(consumer, 'esm.mjs'),
    `import assert from 'node:assert/strict';
const names = ${JSON.stringify(packages)};
const modules = await Promise.all(names.map((name) => import(name)));
assert.equal(modules.length, 7);
for (const module of modules) assert.equal(Object.keys(module).length > 0, true);
const parsed = modules[2].policyConfigSchema.parse({ rules: [], transports: { http: { enabled: true, token_env: 'TOKEN', allowed_hosts: ['mcp.example.com'] } } });
assert.equal(parsed.transports.http.token_env, 'TOKEN');
const bucket = new modules[4].TokenBucket(1, 0);
assert.equal(bucket.consume(), true);
assert.equal(bucket.consume(), false);
assert.equal(typeof modules[5].MCPProxyServer, 'function');
console.log('esm ok');
`,
  );
  run('node', ['esm.mjs'], { cwd: consumer, stdio: 'inherit' });

  await writeFile(
    path.join(consumer, 'cjs.cjs'),
    `const assert = require('node:assert/strict');
const names = ${JSON.stringify(packages)};
const modules = names.map((name) => require(name));
assert.equal(modules.length, 7);
for (const module of modules) assert.equal(Object.keys(module).length > 0, true);
assert.equal(typeof modules[0].ApprovalWorkflow, 'function');
assert.equal(typeof modules[1].AuditLogger, 'function');
assert.equal(typeof modules[3].createRequestContext, 'function');
assert.equal(typeof modules[6].MCPProxyServer, 'function');
console.log('cjs ok');
`,
  );
  run('node', ['cjs.cjs'], { cwd: consumer, stdio: 'inherit' });

  await writeFile(
    path.join(consumer, 'types.ts'),
    `import { ApprovalWorkflow } from '@reaatech/tool-use-firewall-approvals';
import { AuditLogger } from '@reaatech/tool-use-firewall-audit';
import { policyConfigSchema, type PolicyConfig } from '@reaatech/tool-use-firewall-config';
import { createRequestContext } from '@reaatech/tool-use-firewall-core';
import { RateLimiter, TokenBucket } from '@reaatech/tool-use-firewall-policies';
import { MCPProxyServer } from '@reaatech/tool-use-firewall-server';
const config: PolicyConfig = policyConfigSchema.parse({ rules: [], transports: { http: { enabled: true, token_env: 'TOKEN' } } });
void config; void ApprovalWorkflow; void AuditLogger; void createRequestContext; void RateLimiter; void TokenBucket; void MCPProxyServer;
`,
  );
  run(
    'pnpm',
    [
      'exec',
      'tsc',
      '--ignoreConfig',
      '--noEmit',
      '--strict',
      '--skipLibCheck',
      '--module',
      'nodenext',
      '--moduleResolution',
      'nodenext',
      '--target',
      'es2022',
      path.join(consumer, 'types.ts'),
    ],
    { cwd: root, stdio: 'inherit' },
  );

  const helpResult = spawnSync(
    process.execPath,
    [path.join(consumer, 'node_modules', 'tool-use-firewall', 'dist', 'cli.js'), '--help'],
    { encoding: 'utf8' },
  );
  const help = `${helpResult.stdout}${helpResult.stderr}`;
  assert.equal(helpResult.status, 0, help);
  assert.match(help, /validate|start/);
  console.log('types and CLI ok');
  console.log('Packed packages verified.');
} finally {
  await rm(temporary, { recursive: true, force: true });
}
