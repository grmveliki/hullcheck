import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scan } from '../src/index.js';
import { fixPrompt, html, sarif, terminal } from '../src/report.js';
import { checkDependencies, compareVersions, inRange, readLock } from '../src/rules/deps.js';
import { splitSql } from '../src/rules/sql.js';
import { FAKE } from './cases.js';

const CLI = fileURLToPath(new URL('../bin/hullcheck.js', import.meta.url));

function tmp(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hullcheck-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [rel, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), text); }
  return dir;
}
const git = (dir, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-C', dir, ...args], { stdio: 'pipe' });

test('keys never show up in any report', async (t) => {
  const dir = tmp(t, { 'lib/pay.js': `export const key = '${FAKE.stripe}';\nconst cfg = { adminPassword: "Blue!Falcon77" };`, '.env': `NEXT_PUBLIC_KEY=${FAKE.jwt('service_role')}` });
  const r = await scan(dir, { offline: true });
  assert.ok(r.findings.length >= 3);
  for (const text of [terminal(r, { color: false }), fixPrompt(r), html(r, 'x'), JSON.stringify(sarif(r, '1')), JSON.stringify(r)]) {
    assert.ok(!text.includes(FAKE.stripe)); assert.ok(!text.includes('Blue!Falcon77')); assert.ok(!text.includes(FAKE.jwt('service_role')));
  }
});

test('secret-in-history: a deleted key is found in an old commit', async (t) => {
  const dir = tmp(t, { 'a.js': `const k = '${FAKE.openai}';` });
  git(dir, 'init', '-q'); git(dir, 'add', '.'); git(dir, 'commit', '-qm', 'one');
  fs.writeFileSync(path.join(dir, 'a.js'), 'const k = process.env.KEY;');
  git(dir, 'commit', '-qam', 'two');
  assert.deepEqual((await scan(dir, { offline: true })).findings, []);
  const r = await scan(dir, { offline: true, history: true });
  assert.equal(r.findings[0].rule, 'secret-in-history');
});

test('a committed .env file is critical, an ignored one is fine', async (t) => {
  const dir = tmp(t, { '.env': `OPENAI_API_KEY=${FAKE.openai}`, '.gitignore': '.env' });
  git(dir, 'init', '-q');
  assert.deepEqual((await scan(dir, { offline: true })).findings, []);
  git(dir, 'add', '-f', '.env');
  const r = await scan(dir, { offline: true });
  assert.equal(r.findings[0].rule, 'env-file-exposed');
  assert.equal(r.findings[0].severity, 'critical');
});

test('packages are compared with advisories, and made-up names are found', async (t) => {
  const project = (dir, files) => ({ files, byRel: new Map(files.map((f) => [f.rel, f])), all: files.map((f) => f.rel) });
  const files = [{ rel: 'package.json', name: 'package.json', text: '{"dependencies":{"next":"^15.0.0","react-super-auth-helperz":"^1.0.0"}}' }];
  const real = globalThis.fetch;
  t.after(() => { globalThis.fetch = real; });
  globalThis.fetch = async (url, o) => (o.method === 'POST'
    ? { ok: true, status: 200, json: async () => ({ next: [{ title: 'Remote code execution', severity: 'critical', url: 'https://github.com/advisories/GHSA-x', vulnerable_versions: '>=15.0.0 <15.0.5' }] }) }
    : { ok: true, status: String(url).includes('helperz') ? 404 : 200 });
  const found = [];
  await checkDependencies(project('.', files), (rule, f) => found.push({ rule, ...f }), []);
  assert.deepEqual(found.map((f) => f.rule).sort(), ['made-up-package', 'no-lockfile', 'vulnerable-package']);
  assert.match(found.find((f) => f.rule === 'vulnerable-package').fix, /15\.0\.5 or newer/);
});

test('a failed package check is said out loud', async (t) => {
  const dir = tmp(t, { 'package.json': '{"dependencies":{"next":"15.0.0"}}' });
  const real = globalThis.fetch;
  t.after(() => { globalThis.fetch = real; });
  globalThis.fetch = async () => { throw new Error('no network'); };
  const r = await scan(dir);
  assert.ok(r.notes.some((n) => /NOT checked/.test(n)));
});

test('versions', () => {
  assert.ok(compareVersions('15.0.0-canary.2', '15.0.0') < 0);
  assert.ok(compareVersions('1.10.0', '1.9.9') > 0);
  assert.ok(inRange('14.2.3', '>=14.0.0 <14.2.10 || >=15.0.0 <15.1.0'));
  assert.ok(!inRange('14.2.10', '>=14.0.0 <14.2.10'));
  assert.ok(inRange('4.0.0', '<=4.17.20'));
});

test('lockfiles of every package manager', () => {
  const want = [{ name: '@scope/a', version: '1.2.3', dev: false }, { name: 'b', version: '2.0.0', dev: false }];
  assert.deepEqual(readLock('package-lock.json', '{"packages":{"":{},"node_modules/@scope/a":{"version":"1.2.3"},"node_modules/x/node_modules/b":{"version":"2.0.0"}}}'), want);
  assert.deepEqual(readLock('pnpm-lock.yaml', "lockfileVersion: '9.0'\n\npackages:\n\n  '@scope/a@1.2.3':\n    resolution: {}\n\n  b@2.0.0(react@19.0.0):\n    resolution: {}\n"), want);
  assert.deepEqual(readLock('yarn.lock', '"@scope/a@^1.0.0":\n  version "1.2.3"\n\nb@^2.0.0, b@~2.0.0:\n  version "2.0.0"\n'), want);
  assert.deepEqual(readLock('yarn.lock', '"@scope/a@npm:^1.0.0":\n  version: 1.2.3\n\n"b@npm:^2.0.0":\n  version: 2.0.0\n'), want);
  assert.deepEqual(readLock('bun.lock', '{ "packages": { "@scope/a": ["@scope/a@1.2.3", "", {}], "b": ["b@2.0.0", "", {}], } }'), want);
});

test('SQL is split correctly around quotes, comments and function bodies', () => {
  const parts = splitSql("-- a; b\nselect ';'; /* x; */ create function f() as $$ begin; end; $$; select 1");
  assert.equal(parts.length, 3);
});

test('ignore comments work and are counted', async (t) => {
  const dir = tmp(t, { 'a.js': "// hullcheck-ignore-next-line code-injection\neval(input);\neval(other);" });
  const r = await scan(dir, { offline: true });
  assert.equal(r.findings.length, 1); assert.equal(r.findings[0].line, 3); assert.equal(r.ignored, 1);
});

test('a broken file is listed instead of silently skipped', async (t) => {
  const dir = tmp(t, { 'a.js': 'const = = ;;; {{{', 'b.js': 'eval(x)' });
  const r = await scan(dir, { offline: true });
  assert.equal(r.unread[0].file, 'a.js'); assert.equal(r.findings.length, 1);
});

test('scanned files cannot put code into the reports or the terminal', async (t) => {
  const dir = tmp(t, { 'a.js': 'eval(x) // <img src=x onerror=alert(1)> \u001b[2J ```\n' });
  const r = await scan(dir, { offline: true });
  assert.ok(!html(r, '<script>').includes('<img src=x')); assert.ok(!html(r, '<script>').includes('for <script>'));
  assert.ok(!terminal(r, { color: false }).includes('\u001b'));
});

test('strange and recursive code does not break the check', async (t) => {
  const dir = tmp(t, { 'a.ts': "import { b } from './b';\nexport function a(x) { return b(x); }\nexport const deep = " + '('.repeat(200) + '1' + ')'.repeat(200) + ';', 'b.ts': "import { a } from './a';\nexport function b(x) { return a(x); }\nexport default b;", 'c.tsx': 'export const C = <T,>(p: T) => <div {...p}>{b(p)}</div>;', 'd.vue': '<script setup lang="ts">\nconst a: string = "x"\n</script>\n<template><p>{{ a }}</p></template>' });
  const r = await scan(dir, { offline: true, debug: true });
  assert.deepEqual(r.unread, []);
});

test('command line: exit codes, files and options', (t) => {
  const dir = tmp(t, { 'a.js': "import { exec } from 'child_process';\napp.get('/x', (req, res) => exec('ls ' + req.query.d));" });
  const run = (...a) => spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8', cwd: dir });
  assert.equal(run('--offline').status, 1);
  assert.equal(run('--offline', '--fail-on', 'none').status, 0);
  assert.equal(run('--offline', '--disable', 'command-injection').status, 0);
  assert.equal(run('nowhere').status, 2);
  assert.equal(run('--min', 'huge').status, 2);
  assert.equal(run('--help').status, 0);
  const all = run('--offline', '--fix-prompt', '--html', 'r.html', '--json', '--sarif');
  assert.equal(all.status, 1, all.stderr);
  for (const f of ['hullcheck-fixes.md', 'r.html', 'hullcheck.json', 'hullcheck.sarif']) assert.ok(fs.existsSync(path.join(dir, f)), f);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'hullcheck.sarif'), 'utf8')).runs[0].results.length, 1);
  assert.match(run('--offline', '--map').stdout, /GET\s+\/x\s+NO/);
});

test('all 26 holes in the example shop are found', async () => {
  const r = await scan(fileURLToPath(new URL('../examples/leaky-shop', import.meta.url)), { offline: true, debug: true });
  const want = `
    idor app/api/orders/[id]/route.ts
    missing-auth-admin-client app/api/orders/[id]/route.ts
    mass-assignment app/api/orders/[id]/route.ts
    path-traversal app/api/upload/route.ts
    unsafe-upload app/api/upload/route.ts
    open-paid-endpoint app/api/ai/route.ts
    missing-auth-admin-client app/api/admin/users/route.ts
    unsigned-webhook app/api/stripe/hook/route.ts
    sql-injection lib/search.ts
    ssrf app/api/preview/route.ts
    predictable-token app/api/reset/route.ts
    weak-password-storage app/api/login/route.ts
    no-rate-limit app/api/login/route.ts
    open-redirect app/api/login/route.ts
    weak-signing-secret lib/session.ts
    insecure-cookie lib/session.ts
    price-from-browser app/actions.ts
    missing-auth-admin-client app/actions.ts
    unsafe-html components/Review.tsx
    client-side-gate components/Review.tsx
    rls-self-promotion supabase/migrations/20260101_init.sql
    rls-open-read supabase/migrations/20260101_init.sql
    rls-open-write supabase/migrations/20260101_init.sql
    rls-off supabase/migrations/20260101_init.sql
    open-email-relay supabase/functions/send-mail/index.ts
    image-proxy-open next.config.mjs`.trim().split('\n').map((l) => l.trim());
  const got = new Set(r.findings.map((f) => `${f.rule} ${f.file}`));
  assert.deepEqual(want.filter((w) => !got.has(w)), []);
});
