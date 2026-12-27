import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { RULES, scan } from '../src/index.js';
import { CASES } from './cases.js';

function project(files, deps) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hullcheck-'));
  const all = { ...files };
  if (deps) all['package.json'] ??= JSON.stringify({ name: 'fixture', dependencies: deps });
  for (const [rel, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  }
  return dir;
}

async function run(files, deps) {
  const dir = project(files, deps);
  try { return await scan(dir, { offline: true, debug: true }); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

for (const c of CASES.filter((x) => !x.online)) {
  test(`${c.rule}: ${c.name} is found`, async () => {
    const r = await run(c.bad, c.deps);
    assert.ok(r.findings.some((f) => f.rule === c.rule), `expected ${c.rule}, got: ${r.findings.map((f) => `${f.rule} ${f.file}:${f.line}`).join(', ') || 'nothing'}`);
    assert.deepEqual(r.unread, [], 'every file must be readable');
  });
  test(`${c.rule}: ${c.name}, safe version stays quiet`, async () => {
    const r = await run(c.good, c.deps);
    // The safe version may only have reports about missing headers, which these tiny projects never have.
    const extra = r.findings.filter((f) => f.rule === c.rule || (['critical', 'high'].includes(f.severity)));
    assert.deepEqual(extra.map((f) => `${f.rule} ${f.file}:${f.line} ${f.detail}`), []);
  });
}

test('every rule has a test', () => {
  const covered = new Set(CASES.map((c) => c.rule));
  const elsewhere = new Set(['secret-in-history', 'vulnerable-package', 'made-up-package']); // see scan.test.js
  assert.deepEqual(Object.keys(RULES).filter((r) => !covered.has(r) && !elsewhere.has(r)), []);
});
