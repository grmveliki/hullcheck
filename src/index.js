import fs from 'node:fs';
import path from 'node:path';
import { RULES, SEVERITIES, ruleInfo } from './catalog.js';
import { loadProject, isLockfile, isTestFile } from './files.js';
import { hasDirective, indexModule, isMarkup, isScript, makeResolver, parseFile, stripJsonComments } from './ast.js';
import { FlowEngine, KIND_RULE } from './flow.js';
import { assignRoles, checkEntries, findEntries } from './rules/routes.js';
import { checkSecrets, checkHistory, redact } from './rules/secrets.js';
import { checkJavascript } from './rules/javascript.js';
import { checkSql } from './rules/sql.js';
import { checkFirebase, checkHiddenText, checkMarkup, checkProject, checkWorkflows } from './rules/config.js';
import { checkPhp, checkPython } from './rules/backend.js';
import { checkDependencies, checkPythonPackages } from './rules/deps.js';

export { RULES, SEVERITIES };

const CONFIDENCE = ['confirmed', 'likely', 'possible'];

export function readConfig(root) {
  const file = path.join(root, '.hullcheckrc.json');
  if (!fs.existsSync(file)) return {};
  try { return JSON.parse(stripJsonComments(fs.readFileSync(file, 'utf8'))); } catch (e) { throw new Error(`.hullcheckrc.json is not valid JSON: ${e.message}`); }
}

function allDeps(project) {
  const deps = new Set();
  for (const f of project.files) {
    if (f.name !== 'package.json') continue;
    try { const j = JSON.parse(f.text); for (const k of ['dependencies', 'devDependencies', 'peerDependencies']) for (const d of Object.keys(j[k] || {})) deps.add(d); } catch { /* reported by npm itself */ }
  }
  return deps;
}

/** Decides whether a file runs in the visitor's browser. */
function isClient(file, programs, project) {
  if (/\.(html?|vue|svelte)$/.test(file.rel)) return true;
  if (programs.some((p) => hasDirective(p, 'use client'))) return true;
  if (programs.some((p) => hasDirective(p, 'use server'))) return false;
  if (/(^|\/)(server|api|functions|backend|supabase|lib\/server|scripts|netlify|workers?)\//i.test(file.rel) || /\.server\.[jt]sx?$|\+server\.|\.config\.|(^|\/)(server|app|index)\.[cm]?js$/.test(file.rel) || file.ext === '.astro') return false;
  const ssr = ['next', '@remix-run/node', '@react-router/node', 'nuxt', 'astro', '@sveltejs/kit', '@tanstack/react-start'].some((d) => project.deps.has(d));
  if (ssr) return false;
  const spa = project.deps.has('vite') || project.deps.has('react-scripts') || project.deps.has('@vitejs/plugin-react') || project.deps.has('@vitejs/plugin-react-swc') || project.deps.has('@angular/core');
  return spa && /(^|\/)src\//.test(file.rel) && !/(from\s+["'](express|fastify|hono|koa|node:|fs|http)["'/])/.test(file.text);
}

export async function scan(target, options = {}) {
  const started = Date.now();
  const absolute = path.resolve(target);
  const root = fs.existsSync(absolute) && fs.statSync(absolute).isFile() ? path.dirname(absolute) : absolute;
  const config = options.useConfig === false ? {} : readConfig(root);
  const project = loadProject(target, { ignore: [...(config.ignore || []), ...(options.ignore || [])] });
  project.deps = allDeps(project);
  project.usesSupabase = project.deps.has('@supabase/supabase-js') || project.deps.has('@supabase/ssr') || project.all.some((r) => /(^|\/)supabase\/(migrations|config\.toml)/.test(r)) || project.files.some((f) => /\.html?$/.test(f.rel) && /supabase/i.test(f.text));

  const findings = new Map();
  const notes = [];
  const unread = [...project.skipped];
  let ignored = 0;
  const disabled = new Set([...(config.disable || []), ...(options.disable || [])]);

  const report = (rule, f) => {
    const info = ruleInfo(rule);
    if (disabled.has(rule)) { ignored++; return; }
    const severity = f.severity || info.severity;
    const lines = project.byRel.get(f.file)?.text.split('\n') || [];
    for (const l of [lines[f.line - 1], lines[f.line - 2]]) {
      const m = l && /hullcheck-ignore(?:-line|-next-line)?(?:\s+([\w-]+(?:\s*,\s*[\w-]+)*))?/.exec(l);
      if (m && (!m[1] || m[1].split(/\s*,\s*/).includes(rule) || !m[1].split(/\s*,\s*/).some((x) => RULES[x]))) { ignored++; return; }
    }
    const key = `${rule}|${f.file}|${f.line}|${f.key || (f.secret ? f.detail : '')}`;
    const old = findings.get(key);
    if (old && SEVERITIES.indexOf(old.severity) <= SEVERITIES.indexOf(severity)) return;
    let snippet = f.noSnippet ? null : (lines[f.line - 1] || '').trim().slice(0, 200);
    if (snippet && f.secret) snippet = snippet.split(f.secret).join(redact(f.secret));
    if (snippet && /secret|env-file/.test(rule) && !f.secret) snippet = null;
    findings.set(key, {
      rule, severity, confidence: f.confidence || 'likely', title: f.title || info.title, file: f.file, line: f.line, snippet,
      detail: f.detail || null, why: info.why, fix: f.fix || info.fix, fixCode: f.fixCode || null, trace: f.trace || null, links: f.links || null, cwe: info.cwe,
    });
  };

  // ---- read all JavaScript and TypeScript first, so that helpers in other files are known
  const modules = new Map();
  for (const f of project.files) {
    if (!isScript(f) && !isMarkup(f)) continue;
    let programs;
    try { programs = parseFile(f); } catch (e) { unread.push({ file: f.rel, reason: `could not be understood (${String(e.message).split('\n')[0]})` }); continue; }
    const client = isClient(f, programs, project);
    modules.set(f.rel, programs.map((p) => ({ ...indexModule(p), file: f, client })));
  }
  const resolve = makeResolver(project);
  project.resolve = resolve;
  const deps = { mongo: project.deps.has('mongoose') || project.deps.has('mongodb') };
  const flow = new FlowEngine({
    modules, resolve, deps,
    onFinding(hit) {
      if (isTestFile(hit.file)) return;
      let rule = hit.rule || KIND_RULE[hit.kind];
      const t = hit.taint;
      let severity = hit.severity; let confidence = hit.confidence || 'likely';
      let detail = null; let trace = null;
      if (t) {
        const where = `${t.file}:${t.line}`;
        if (t.origin === 'ai') {
          if (['nosql', 'mass', 'email', 'redirect', 'regex'].includes(hit.kind)) return;
          detail = `An AI answer ends up here: ${RULES[rule].title.toLowerCase()}.`;
          severity = ['sql', 'cmd', 'code'].includes(hit.kind) ? 'high' : 'medium';
          rule = 'ai-output-trusted'; confidence = 'possible';
        } else detail = `The value comes from ${t.src}${t.line !== hit.line || t.file !== hit.file ? ` (${where})` : ''}.`;
        trace = [{ file: t.file, line: t.line, text: `Input: ${t.src}` }];
        if (hit.via) trace.push({ file: hit.via.file, line: hit.via.line, text: 'Passed to a helper function' });
        trace.push({ file: hit.file, line: hit.line, text: RULES[KIND_RULE[hit.kind] || rule].title });
        if (hit.client && ['sql', 'path', 'cmd', 'ssrf'].includes(hit.kind)) return;
      } else { confidence = hit.confidence || 'possible'; severity = hit.severity; }
      report(rule, { file: hit.file, line: hit.line, severity, confidence, detail, trace });
    },
  });
  project.flow = flow;
  for (const mods of modules.values()) for (const mod of mods) assignRoles(mod, project);
  for (const [rel, mods] of modules) for (const mod of mods) {
    try { flow.runModule(mod); checkJavascript(mod, project, report); } catch (e) { if (options.debug) throw e; unread.push({ file: rel, reason: `only partly checked (${String(e.message).split('\n')[0]})` }); }
  }

  const entries = [];
  for (const mods of modules.values()) for (const mod of mods) if (!isTestFile(mod.file.rel)) entries.push(...findEntries(mod, project));
  const surface = checkEntries({ entries, modules, project, flow, report });

  project.schema = checkSql(project, report);
  checkSecrets(project, report);
  for (const f of project.files) {
    if (isLockfile(f.rel)) continue;
    checkMarkup(f, project, report);
    checkFirebase(f, report);
    checkWorkflows(f, report);
    checkHiddenText(f, report);
    if (f.ext === '.py') checkPython(f, report);
    if (f.ext === '.php') checkPhp(f, report);
  }
  checkProject(project, modules, report);
  if (options.history) { const h = checkHistory(project, report); if (!h.checked) notes.push('The git history could not be read, so old commits were not checked.'); }

  let packages = 0;
  if (options.offline) notes.push('Offline: packages were not compared with the list of known security holes.');
  else {
    try { packages += (await checkDependencies(project, report, notes)).packages; } catch (e) { notes.push(`Packages were NOT checked for known security holes, because npm could not be reached (${e.cause?.code || e.message}).`); }
    try { packages += await checkPythonPackages(project, report); } catch (e) { notes.push(`Python packages were NOT checked for known security holes, because osv.dev could not be reached (${e.cause?.code || e.message}).`); }
  }

  const list = [...findings.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || CONFIDENCE.indexOf(a.confidence) - CONFIDENCE.indexOf(b.confidence) || a.rule.localeCompare(b.rule) || a.file.localeCompare(b.file) || a.line - b.line);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, list.filter((f) => f.severity === s).length]));
  return { root: project.root, findings: list, counts, entries: surface.map, tables: [...(project.schema?.tables.values() || [])].map(({ name, schema, rls, file, line }) => ({ name, schema, rls, file, line })), stats: { files: project.files.length, packages, ms: Date.now() - started }, ignored, unread, notes, config };
}
