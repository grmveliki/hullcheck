import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.output', '.svelte-kit', '.vercel', '.netlify', '.turbo', '.cache',
  'dist', 'build', 'out', 'coverage', 'vendor', 'venv', '.venv', '__pycache__', '.pytest_cache', '.mypy_cache',
  'site-packages', 'bower_components', '.expo', '.idea', '.vscode-test', 'Pods', 'storybook-static',
]);

const TEXT_EXT = new Set([
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '.astro', '.html', '.htm', '.ejs', '.hbs',
  '.py', '.php', '.rb', '.go', '.java', '.cs', '.sql', '.json', '.jsonc', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf',
  '.env', '.sh', '.bash', '.ps1', '.md', '.mdx', '.mdc', '.txt', '.xml', '.rules', '.prisma', '.graphql', '.tf', '.properties',
  '.pem', '.key', '.csv', '.liquid', '.twig', '.lock',
]);

const TEXT_NAMES = /^(\.env(\..+)?|dockerfile.*|\.cursorrules|\.windsurfrules|\.clinerules|\.npmrc|\.htaccess|procfile|makefile|.*rules|_headers|_redirects|\.gitignore)$/i;

const LOCKFILES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'poetry.lock', 'Pipfile.lock', 'composer.lock', 'Cargo.lock', 'uv.lock']);

const MAX_SIZE = 1_500_000;

export const isLockfile = (rel) => LOCKFILES.has(path.posix.basename(rel));

export function globToRegExp(glob) {
  let g = glob.replace(/^\.\//, '');
  if (g.endsWith('/')) g += '**';
  let out = '';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') {
        if (g[i + 2] === '/') { out += '(?:.*/)?'; i += 2; } else { out += '.*'; i += 1; }
      } else out += '[^/]*';
    } else if (c === '?') out += '[^/]';
    else out += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${out}(?:/.*)?$`);
}

/** Minimal .gitignore reader, only used when git itself is not available. */
function readGitignore(root) {
  const file = path.join(root, '.gitignore');
  if (!fs.existsSync(file)) return { exists: false, ignores: () => false };
  const rules = fs.readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map((l) => {
    const negate = l.startsWith('!');
    let p = negate ? l.slice(1) : l;
    const anchored = p.replace(/\/$/, '').includes('/');
    p = p.replace(/^\//, '').replace(/\/$/, '');
    return { negate, re: globToRegExp(anchored ? p : `**/${p}`) };
  });
  return {
    exists: true,
    ignores(rel) {
      let hit = false;
      for (const { negate, re } of rules) if (re.test(rel)) hit = !negate;
      return hit;
    },
  };
}

function git(root, args) {
  try {
    // core.fsmonitor and hooks are switched off so that scanning a stranger's repo never runs its commands.
    return execFileSync('git', ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-C', root, ...args], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 512 * 1024 * 1024,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' },
    });
  } catch {
    return null;
  }
}

export function loadProject(root, { ignore = [] } = {}) {
  root = path.resolve(root);
  if (!fs.existsSync(root)) throw new Error(`Folder not found: ${root}`);
  const single = fs.statSync(root).isFile();
  const base = single ? path.dirname(root) : root;
  const ignoreRes = ignore.map(globToRegExp);
  const files = [];
  const skipped = [];
  const all = [];

  const visit = (abs) => {
    const rel = path.relative(base, abs).split(path.sep).join('/');
    if (ignoreRes.some((re) => re.test(rel))) return;
    const name = path.basename(abs);
    const stat = fs.lstatSync(abs);
    if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) {
      if (abs !== base && (SKIP_DIRS.has(name) || fs.existsSync(path.join(abs, 'pyvenv.cfg')))) return;
      let entries = [];
      try { entries = fs.readdirSync(abs).sort(); } catch { skipped.push({ file: rel, reason: 'could not be opened' }); }
      for (const e of entries) visit(path.join(abs, e));
      return;
    }
    if (!stat.isFile()) return;
    all.push(rel);
    const ext = path.extname(name).toLowerCase();
    if (!TEXT_EXT.has(ext) && !TEXT_NAMES.test(name)) return;
    if (name === 'bun.lockb') return;
    if (/\.min\.(js|css)$/.test(name)) { skipped.push({ file: rel, reason: 'minified' }); return; }
    if (stat.size > MAX_SIZE && !isLockfile(rel)) { skipped.push({ file: rel, reason: 'larger than 1.5 MB' }); return; }
    const text = fs.readFileSync(abs, 'utf8');
    if (text.includes('\u0000')) return;
    files.push({ rel, abs, name, ext, text });
  };
  visit(root);

  const insideGit = git(base, ['rev-parse', '--is-inside-work-tree'])?.trim() === 'true';
  const tracked = insideGit ? new Set((git(base, ['ls-files', '-z', '--', '.']) || '').split('\0').filter(Boolean)) : null;
  const gi = readGitignore(base);
  const byRel = new Map(files.map((f) => [f.rel, f]));

  return {
    root: base, files, byRel, all, skipped, insideGit, tracked, single,
    git: (args) => git(base, args),
    /** 'tracked' = in the repo, 'exposed' = the next "git add ." uploads it, 'ignored' = safe, 'unknown' = no git */
    gitState(rel) {
      if (tracked?.has(rel)) return 'tracked';
      if (insideGit) return git(base, ['check-ignore', '-q', '--', rel]) === null ? 'exposed' : 'ignored';
      if (gi.exists) return gi.ignores(rel) ? 'ignored' : 'exposed';
      return 'unknown';
    },
  };
}

export function lineAt(text, index) {
  let line = 1;
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) line++;
  return line;
}

export const isTestFile = (rel) => /(^|\/)(__tests__|__mocks__|tests?|e2e|cypress|playwright|fixtures?|spec|stories)\/|\.(test|spec|stories|cy)\.[a-z]+$/i.test(rel);
export const isExampleFile = (rel) => /(^|\/)(docs?|examples?|samples?)\//i.test(rel) || /\.(md|mdx)$/i.test(rel);
