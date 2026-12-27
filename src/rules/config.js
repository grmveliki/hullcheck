// Settings, markup, Firebase rules, GitHub workflows and hidden text.
import { isExampleFile, isLockfile, isTestFile, lineAt } from '../files.js';

const each = (text, re, fn) => { for (const m of text.matchAll(re)) fn(m, lineAt(text, m.index)); };

export function checkMarkup(f, project, report) {
  if (isTestFile(f.rel) || isExampleFile(f.rel)) return;
  const at = (line, extra) => ({ file: f.rel, line, client: true, ...extra });
  if (/\.(html?|vue|svelte|astro|ejs|hbs|php|jsx|tsx|liquid|twig)$/.test(f.rel)) {
    each(f.text, /<script\b[^>]*\bsrc\s*=\s*["'{`]+((?:https?:)?\/\/[^"'`}]+)["'`}]+[^>]*>/gi, (m, line) => {
      if (/polyfill\.io|bootcss\.com|bootcdn\.net|staticfile\.(org|net)/i.test(m[1])) report('malicious-script', at(line, { confidence: 'confirmed', detail: m[1] }));
      else if (/^http:/i.test(m[1]) && !/localhost|127\.0\.0\.1/.test(m[1])) report('insecure-http', at(line, { detail: `Script is loaded over http: ${m[1]}` }));
      else if (/(cdn\.jsdelivr|unpkg|cdnjs|code\.jquery|stackpath|rawgit|githubusercontent)/i.test(m[1]) && !/integrity/i.test(m[0])) report('untrusted-script', at(line, { detail: m[1] }));
    });
    each(f.text, /<form\b[^>]*\baction\s*=\s*["']http:\/\/(?!localhost|127\.)[^"']+/gi, (m, line) => report('insecure-http', at(line, { detail: 'The form is sent over http.' })));
  }
  if (f.ext === '.vue') each(f.text, /\bv-html\s*=\s*["']([^"']+)["']/g, (m, line) => { if (!/sanitize|purify|escape/i.test(m[1]) && !(new RegExp(`\\b${m[1].replace(/\W/g, '\\$&')}\\b[\\s\\S]{0,120}(sanitize|purify)`, 'i').test(f.text))) report('unsafe-html', at(line, { detail: `v-html shows "${m[1]}" without cleaning it.` })); });
  if (f.ext === '.svelte') each(f.text, /\{@html\s+([^}]+)\}/g, (m, line) => { if (!/sanitize|purify|escape|JSON\.stringify/i.test(m[1])) report('unsafe-html', at(line, { detail: `{@html} shows "${m[1].trim()}" without cleaning it.` })); });
  if (f.ext === '.astro') each(f.text, /\bset:html\s*=\s*\{([^}]+)\}/g, (m, line) => { if (!/sanitize|purify|escape|JSON\.stringify/i.test(m[1])) report('unsafe-html', at(line, { detail: 'set:html shows text without cleaning it.' })); });
  if (f.ext === '.ejs') each(f.text, /<%-(?!\s*include)([^%]+)%>/g, (m, line) => report('unsafe-html', at(line, { detail: `<%- shows "${m[1].trim()}" without escaping. Use <%= instead.` })));
}

export function checkFirebase(f, report) {
  const isRules = /\.rules$/.test(f.rel) || /rules_version|service (cloud\.firestore|firebase\.storage)/.test(f.text);
  if (isRules) {
    const text = f.text.replace(/\/\/[^\n]*/g, (s) => ' '.repeat(s.length));
    each(text, /\ballow\s+([\w, ]+?)\s*(?::\s*if\s+([^;]+))?;/g, (m, line) => {
      const write = /write|create|update|delete/.test(m[1]);
      const cond = m[2]?.trim();
      const before = text.slice(0, m.index);
      const path = [...before.matchAll(/match\s+(\/[^\s{]*(?:\{[^}]*\}[^\s{]*)*)/g)].pop()?.[1] || '';
      if (/\{database\}\/documents$/.test(path)) return;
      if (!cond || cond === 'true') { if (write || /\{\w+=\*\*\}/.test(path) || /(user|order|message|payment|customer|profile|private)/i.test(path)) report('firebase-open', { file: f.rel, line, severity: write ? 'critical' : 'high', confidence: 'confirmed', detail: `"${path}" allows ${m[1].trim()} for everyone.` }); } else if (/^request\.time\s*</.test(cond)) report('firebase-open', { file: f.rel, line, confidence: 'confirmed', detail: `Test mode: "${path}" is open to everyone until the date in the rule.` });
      else if (/^\(?\s*request\.auth\s*!=\s*null\s*\)?$|^request\.auth\.uid\s*!=\s*null$/.test(cond) && (write || /\{\w+=\*\*\}/.test(path))) report('firebase-any-user', { file: f.rel, line, severity: write ? 'high' : 'medium', detail: `"${path}" allows ${m[1].trim()} for every account.` });
    });
  }
  if (/database\.rules\.json$/.test(f.rel)) each(f.text, /"\.(read|write)"\s*:\s*(true|"true"|"auth\s*!=\s*null"|"now\s*<[^"]*")/g, (m, line) => report(/auth/.test(m[2]) ? 'firebase-any-user' : 'firebase-open', { file: f.rel, line, confidence: 'confirmed', detail: `Realtime Database: .${m[1]} is ${m[2]}.` }));
}

export function checkWorkflows(f, report) {
  if (!/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(f.rel) && !/(^|\/)action\.ya?ml$/.test(f.rel)) return;
  const lines = f.text.split('\n');
  let run = null;
  lines.forEach((l, i) => {
    const indent = l.search(/\S/);
    if (run !== null && indent >= 0 && indent <= run && !/^\s*#/.test(l)) run = null;
    if (/^\s*(-\s*)?run\s*:/.test(l)) run = l.indexOf('run');
    if (run !== null && !/\{\{\s*!?(contains|startsWith|endsWith)\(/.test(l) && /\$\{\{[^}]*github\.(event\.(issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run)[\w.[\]*]*\.(title|body|message|ref|name|email|head_branch|default_branch)|head_ref)/.test(l)) report('workflow-injection', { file: f.rel, line: i + 1, confidence: 'confirmed', detail: 'Text that strangers can write is placed directly into a command.' });
  });
  if (/pull_request_target/.test(f.text) && /ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)|ref\s*:\s*\$\{\{\s*github\.head_ref/.test(f.text)) report('workflow-injection', { file: f.rel, line: lines.findIndex((l) => /pull_request_target/.test(l)) + 1, detail: 'pull_request_target checks out code from strangers while your repo secrets are available.' });
}

const HIDDEN = /[\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]{2,}/u;
const ZERO_WIDTH = /[\u200B\u2060\u2062-\u2064]{3,}/;
export function checkHiddenText(f, report) {
  if (isLockfile(f.rel)) return;
  const aiFile = /(^|\/)(\.cursorrules|\.windsurfrules|\.clinerules|claude(\.local)?\.md|agents\.md|gemini\.md|skill\.md|copilot-instructions\.md)$|\.cursor\/rules\/|\.mdc$/i.test(f.rel);
  // Flags such as the one of England use tag characters after a black flag emoji.
  const text = f.text.replace(/\u{1F3F4}[\u{E0020}-\u{E007F}]+/gu, '');
  let m = HIDDEN.exec(text);
  if (m && /[\u202A-\u202E\u2066-\u2069]/.test(m[0]) && !aiFile && !/\.(js|jsx|ts|tsx|mjs|cjs|py|php|rb|go|java|cs|sql|sh|ya?ml)$/.test(f.rel)) m = null;
  if (m && /(^|\/)(locales?|i18n|lang|translations?)\//.test(f.rel)) m = null;
  if (!m && aiFile) m = ZERO_WIDTH.exec(text);
  if (m) report('hidden-text', { file: f.rel, line: lineAt(text, m.index), severity: aiFile || /[\u{E0000}-\u{E007F}]/u.test(m[0]) ? 'critical' : 'high', confidence: 'confirmed', noSnippet: true, detail: aiFile ? 'This file gives instructions to your AI tool and has text in it that you cannot see.' : 'The code has characters that change the order in which it is shown.' });
}

const PRIVATE_FILE = /(^|\/)(\.env(\.\w+)?|.*\.(sql|sqlite3?|db|bak|backup|pem|key|p12|pfx|kdbx|log)|(backup|dump|export|users|customers|database)[\w-]*\.(zip|tar|gz|csv|json|xlsx?)|id_rsa|\.git\/config|credentials\.json|service-?account[\w-]*\.json)$/i;

export function checkProject(project, modules, report) {
  for (const rel of project.all) {
    if (/(^|\/)(public|static|www|public_html)\//.test(rel) && !isTestFile(rel) && PRIVATE_FILE.test(rel) && !/\.example$/.test(rel)) report('sensitive-public-file', { file: rel, line: 1, severity: /\.(log)$/.test(rel) ? 'low' : 'high', noSnippet: true, confidence: 'likely' });
  }

  // Security headers: only for things that are really a website
  const has = (d) => project.deps.has(d);
  const web = has('next') || has('vite') || has('express') || has('nuxt') || has('astro') || has('@sveltejs/kit') || has('react-scripts') || has('@remix-run/node');
  if (web && !project.single) {
    const evidence = project.files.some((f) => !isLockfile(f.rel) && !isExampleFile(f.rel) && /(x-frame-options|content-security-policy|strict-transport-security|frame-ancestors)/i.test(f.text)) || has('helmet') || has('nuxt-security') || has('@nosecone/next') || has('next-safe') || has('next-secure-headers') || has('@fastify/helmet');
    if (!evidence) {
      const host = project.files.find((f) => /(^|\/)next\.config\.\w+$/.test(f.rel)) || project.files.find((f) => /(^|\/)(vercel\.json|netlify\.toml|vite\.config\.\w+|nuxt\.config\.\w+|astro\.config\.\w+)$/.test(f.rel)) || project.files.find((f) => f.name === 'package.json');
      report('missing-headers', { file: host?.rel || 'package.json', line: 1, confidence: 'likely', noSnippet: true, detail: 'No security headers were found in the project. If your hosting adds them, you can ignore this.' });
    }
  }

  for (const f of project.files) {
    if (/(^|\/)(vercel|now)\.json$|netlify\.toml$|(^|\/)_headers$/.test(f.rel) && /access-control-allow-origin/i.test(f.text) && /access-control-allow-credentials/i.test(f.text) && /["'\s:=]\*["'\s]/.test(f.text)) report('cors-open', { file: f.rel, line: lineAt(f.text, f.text.search(/access-control-allow-origin/i)), severity: 'medium', detail: 'Every website is allowed together with logins.' });
    if (/^dockerfile/i.test(f.name)) each(f.text, /^\s*(?:ENV|ARG)\s+(\w*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)\w*)[= ]["']?([^\s"'$]{8,})/gim, (m, line) => { if (!/(changeme|your|example|dummy|placeholder)/i.test(m[2])) report('secret-in-code', { file: f.rel, line, severity: 'high', detail: `${m[1]} is written into the container image.`, secret: m[2] }); });
  }

  // Tables the website uses directly, when the project has no database rules to check
  if (project.usesSupabase && project.schema) {
    const used = new Map();
    for (const mods of modules.values()) for (const mod of mods) {
      if (!mod.client || isTestFile(mod.file.rel)) continue;
      each(mod.file.text, /(?<!storage\s*)\.from\(\s*["'`]([\w-]+)["'`]\s*\)/g, (m, line) => { if (!/storage\s*$/.test(mod.file.text.slice(Math.max(0, m.index - 12), m.index)) && !used.has(m[1])) used.set(m[1], { file: mod.file.rel, line }); });
    }
    const unknown = [...used].filter(([t]) => !project.schema.tables.has(t) && !project.schema.views.has(t));
    if (unknown.length) report('rls-unknown', { ...unknown[0][1], severity: project.schema.files.length ? 'low' : 'medium', confidence: 'possible', detail: `The browser reads or writes ${unknown.length === 1 ? 'the table' : 'these tables'} directly: ${unknown.slice(0, 12).map(([t]) => t).join(', ')}${unknown.length > 12 ? ` and ${unknown.length - 12} more` : ''}. No rules for ${unknown.length === 1 ? 'it' : 'them'} were found in this project.` });
  }
}
