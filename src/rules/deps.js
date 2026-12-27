// Compares installed packages with the live advisory lists of npm and OSV.
// Only package names and versions are sent. Switch it off with --offline.
import path from 'node:path';
import { stripJsonComments } from '../ast.js';
import { lineAt } from '../files.js';

const REGISTRY = 'https://registry.npmjs.org';

// ------------------------------------------------------------------ versions
export function parseVersion(v) {
  const m = /^\D*(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([\w.-]+))?/.exec(v);
  return m && { n: [+m[1], +(m[2] ?? 0), +(m[3] ?? 0)], pre: m[4] ? m[4].split('.') : null };
}
export function compareVersions(a, b) {
  const x = parseVersion(a); const y = parseVersion(b);
  if (!x || !y) return 0;
  for (let i = 0; i < 3; i++) if (x.n[i] !== y.n[i]) return x.n[i] - y.n[i];
  if (!x.pre && !y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const [p, q] = [x.pre[i], y.pre[i]];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    if (p === q) continue;
    const [np, nq] = [/^\d+$/.test(p), /^\d+$/.test(q)];
    if (np && nq) return +p - +q;
    if (np !== nq) return np ? -1 : 1;
    return p < q ? -1 : 1;
  }
  return 0;
}
export function inRange(version, range) {
  return range.split('||').some((part) => {
    const conds = [...part.matchAll(/(<=|>=|<|>|=)?\s*(\d[\w.+-]*)/g)];
    if (!conds.length) return /^\s*\*?\s*$/.test(part);
    return conds.every(([, op, v]) => { const c = compareVersions(version, v); return op === '<' ? c < 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : op === '>=' ? c >= 0 : c === 0; });
  });
}
function fixedIn(version, ranges) {
  let best = null;
  for (const r of ranges) for (const part of r.split('||')) {
    if (!inRange(version, part)) continue;
    const m = /(<=?)\s*(\d[\w.+-]*)/.exec(part);
    if (!m) return null; // no fixed version exists yet
    if (!best || compareVersions(m[2], best.v) > 0 || (compareVersions(m[2], best.v) === 0 && m[1] === '<=')) best = { v: m[2], after: m[1] === '<=' };
  }
  return best && (best.after ? `a version newer than ${best.v}` : `${best.v} or newer`);
}

// ----------------------------------------------------------------- lockfiles
export function readLock(name, text) {
  const out = []; // { name, version, dev }
  const add = (n, version, dev = false) => { if (n && /^\d/.test(version || '')) out.push({ name: n, version: version.split('(')[0], dev }); };
  if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') {
    const json = JSON.parse(text);
    if (json.packages) for (const [p, v] of Object.entries(json.packages)) { if (p.includes('node_modules/') && !v.link) add(v.name || p.slice(p.lastIndexOf('node_modules/') + 13), v.version, !!(v.dev || v.devOptional)); } else { const go = (deps) => { for (const [n, v] of Object.entries(deps || {})) { add(n, v.version, !!v.dev); go(v.dependencies); } }; go(json.dependencies); }
  } else if (name === 'pnpm-lock.yaml') {
    const body = text.slice(Math.max(0, text.search(/^packages:/m)));
    for (const m of body.matchAll(/^ {2}['"]?\/?((?:@[^/\s'"]+\/)?[^@/\s'"]+)[@/](\d[^:'"\s()]*)(?:\([^:]*\))?['"]?:/gm)) add(m[1], m[2].split('_')[0]);
  } else if (name === 'yarn.lock') {
    for (const m of text.matchAll(/^"?((?:@[^/\s"]+\/)?[^@\s",]+)@[^\n]*:\n\s+version:?\s+"?([^"\n]+)"?/gm)) add(m[1], m[2]);
  } else if (name === 'bun.lock') {
    const json = JSON.parse(stripJsonComments(text));
    for (const v of Object.values(json.packages || {})) { const m = /^((?:@[^/]+\/)?[^@]+)@(\d.*)$/.exec(v[0] || ''); if (m) add(m[1], m[2]); }
  } else if (name === 'poetry.lock' || name === 'uv.lock') {
    for (const m of text.matchAll(/\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/g)) add(m[1], m[2]);
  }
  return out;
}

export function readPackages(project) {
  const sets = [];
  for (const f of project.files) {
    if (f.name !== 'package.json') continue;
    let json; try { json = JSON.parse(f.text); } catch { continue; }
    const dir = path.posix.dirname(f.rel);
    const direct = { ...json.devDependencies, ...json.optionalDependencies, ...json.dependencies };
    const devOnly = new Set(Object.keys(json.devDependencies || {}).filter((d) => !json.dependencies?.[d]));
    // Search upwards, because a monorepo keeps one lockfile at the top
    let lock = null;
    for (let d = dir; ; d = path.posix.dirname(d)) {
      for (const n of ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'npm-shrinkwrap.json']) lock ||= project.byRel.get(d === '.' ? n : `${d}/${n}`);
      if (lock || d === '.' || d === '/') break;
    }
    const binaryLock = project.all.some((r) => r.endsWith('bun.lockb'));
    sets.push({ file: f, json, direct, devOnly, lock, binaryLock });
  }
  return sets;
}

async function call(url, options = {}, tries = 2) {
  for (let i = 0; ; i++) {
    try {
      const res = await fetch(url, { ...options, signal: AbortSignal.timeout(20_000), redirect: 'error' });
      if (res.status >= 500 && i < tries) continue;
      return res;
    } catch (e) { if (i >= tries) throw e; }
  }
}

async function pool(items, size, fn) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(size, queue.length) }, async () => { while (queue.length) await fn(queue.shift()); }));
}

const SEV = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low', info: 'low' };
const down = { critical: 'high', high: 'medium', medium: 'low', low: 'low' };

export async function checkDependencies(project, report, notes) {
  const sets = readPackages(project);
  const versions = new Map(); // name -> Map(version -> { file, line, direct, dev })
  const own = new Set(sets.map((s) => s.json.name).filter(Boolean));
  const direct = new Map();

  for (const s of sets) {
    const lineOf = (name) => { const i = s.file.text.indexOf(`"${name}"`); return i < 0 ? 1 : lineAt(s.file.text, i); };
    const put = (name, version, info) => { if (!versions.has(name)) versions.set(name, new Map()); const m = versions.get(name); const old = m.get(version); if (!old || (!old.direct && info.direct) || (old.dev && !info.dev)) m.set(version, info); };
    let locked = [];
    if (s.lock) { try { locked = readLock(s.lock.name, s.lock.text); } catch { notes.push(`${s.lock.rel} could not be read.`); } }
    const lockedNames = new Set(locked.map((l) => l.name));
    for (const l of locked) put(l.name, l.version, { file: s.direct[l.name] ? s.file.rel : s.lock.rel, line: s.direct[l.name] ? lineOf(l.name) : 1, direct: !!s.direct[l.name], dev: l.dev || s.devOnly.has(l.name) });
    for (const [name, range] of Object.entries(s.direct)) {
      if (!/^[~^>=v\s]*\d|^(latest|next|\*|x)$/.test(range)) continue; // workspace:, file:, git links
      if (!own.has(name)) direct.set(name, { file: s.file.rel, line: lineOf(name) });
      if (!lockedNames.has(name) && /\d/.test(range)) { const v = parseVersion(range); if (v) put(name, v.n.join('.') + (v.pre ? `-${v.pre.join('.')}` : ''), { file: s.file.rel, line: lineOf(name), direct: true, dev: s.devOnly.has(name), guessed: true }); }
    }
    const count = Object.keys(s.direct).length;
    if (!s.lock && !s.binaryLock && count) report('no-lockfile', { file: s.file.rel, line: 1, noSnippet: true, confidence: 'confirmed' });
  }

  if (versions.size) {
    const advisories = {};
    const names = [...versions.keys()].filter((n) => !own.has(n));
    for (let i = 0; i < names.length; i += 400) {
      const body = Object.fromEntries(names.slice(i, i + 400).map((n) => [n, [...versions.get(n).keys()]]));
      const res = await call(`${REGISTRY}/-/npm/v1/security/advisories/bulk`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
      if (!res.ok) throw new Error(`npm answered ${res.status}`);
      Object.assign(advisories, await res.json());
    }
    for (const [name, list] of Object.entries(advisories)) {
      for (const [version, info] of versions.get(name) || []) {
        const hits = list.filter((a) => inRange(version, a.vulnerable_versions));
        if (!hits.length) continue;
        const order = ['critical', 'high', 'medium', 'low'];
        hits.sort((a, b) => order.indexOf(SEV[a.severity]) - order.indexOf(SEV[b.severity]));
        let severity = SEV[hits[0].severity] || 'medium';
        if (info.dev) severity = down[down[severity]]; else if (!info.direct) severity = down[severity];
        const fix = fixedIn(version, hits.map((h) => h.vulnerable_versions));
        report('vulnerable-package', {
          file: info.file, line: info.line, severity, confidence: info.guessed ? 'likely' : 'confirmed', noSnippet: !info.direct, key: `${name}@${version}`,
          detail: `${name} ${version}${info.dev ? ' (only used while building)' : info.direct ? '' : ' (brought in by another package)'}: ${hits[0].title.trim()}${hits.length > 1 ? `, and ${hits.length - 1} more` : ''}.`,
          fix: fix ? `Update ${name} to ${fix}.${info.direct ? '' : ' Run "npm audit fix", or update the package that brings it in.'}` : `There is no fixed version of ${name} yet. Look for a replacement.`,
          links: [...new Set(hits.slice(0, 5).map((h) => h.url))],
        });
      }
    }
  }

  // Made-up package names
  const privateRegistry = project.files.some((f) => f.name === '.npmrc' && /registry\s*=/.test(f.text.replace(/registry\s*=\s*https:\/\/registry\.npmjs\.org\/?/g, '')));
  if (!privateRegistry) {
    await pool([...direct], 12, async ([name, at]) => {
      if (!/^(@[\w.~-]+\/)?[\w.~-]+$/.test(name)) return;
      const res = await call(`${REGISTRY}/${name.replace('/', '%2f')}`, { method: 'HEAD', headers: { accept: 'application/vnd.npm.install-v1+json' } });
      if (res.status === 404) report('made-up-package', { ...at, severity: name.startsWith('@') ? 'medium' : 'high', confidence: name.startsWith('@') ? 'possible' : 'confirmed', detail: `"${name}" is not on npm.${name.startsWith('@') ? ' It may be a private package of your team.' : ''}` });
    });
  }
  return { packages: [...versions.values()].reduce((n, m) => n + m.size, 0) };
}

export async function checkPythonPackages(project, report) {
  const found = [];
  for (const f of project.files) {
    if (/^requirements[\w.-]*\.txt$/.test(f.name)) f.text.split('\n').forEach((l, i) => { const m = /^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*==\s*([\w.]+)/.exec(l); if (m) found.push({ name: m[1], version: m[2], file: f.rel, line: i + 1 }); });
    if (f.name === 'poetry.lock' || f.name === 'uv.lock') for (const p of readLock(f.name, f.text)) found.push({ ...p, file: f.rel, line: 1 });
  }
  if (!found.length) return 0;
  const seen = new Map();
  for (const p of found) seen.set(`${p.name}@${p.version}`, p);
  const list = [...seen.values()];
  for (let i = 0; i < list.length; i += 500) {
    const part = list.slice(i, i + 500);
    const res = await call('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries: part.map((p) => ({ package: { name: p.name, ecosystem: 'PyPI' }, version: p.version })) }) });
    if (!res.ok) throw new Error(`OSV answered ${res.status}`);
    const { results } = await res.json();
    results.forEach((r, k) => {
      if (!r?.vulns?.length) return;
      const p = part[k];
      report('vulnerable-package', { file: p.file, line: p.line, severity: 'medium', confidence: 'confirmed', key: `${p.name}@${p.version}`, detail: `${p.name} ${p.version} has ${r.vulns.length} known security hole${r.vulns.length > 1 ? 's' : ''}.`, fix: `Update ${p.name} to the newest version and check the links for how serious it is for you.`, links: r.vulns.slice(0, 5).map((v) => `https://osv.dev/vulnerability/${v.id}`) });
    });
  }
  return list.length;
}
