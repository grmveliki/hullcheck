// Reads Supabase / Postgres migrations in order and checks the final state of the database rules.
import { lineAt, isTestFile } from '../files.js';

const SENSITIVE_COL = /\b(email|e_mail|phone|phone_number|address|street|password\w*|token|secret|api_key|ip_address|stripe_\w+|balance|salary|birth\w*|dob|ssn|iban|full_name|last_name|message|notes?)\b/i;
const SENSITIVE_TABLE = /(user|profile|customer|order|payment|invoice|message|lead|contact|subscriber|waitlist|account|address|booking|appointment|patient|token|secret|key|session|billing|subscription|private|medical|employee)/i;
const POWER_COL = /^\s*"?(role|user_role|is_admin|admin|is_staff|is_superuser|plan|tier|credits?|balance|subscription(_status|_tier|_plan)?|is_premium|is_pro|is_paid|premium|has_access|permissions?|is_verified|credits_remaining|usage_limit)"?\s/im;

/** Splits SQL into statements without being fooled by quotes, comments and $$ bodies. */
export function splitSql(text) {
  const out = [];
  let start = 0;
  let clean = '';
  const push = (end) => { if (clean.trim()) out.push({ text: clean, index: start + (/\S/.exec(text.slice(start, end))?.index ?? 0) }); clean = ''; start = end + 1; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '-' && text[i + 1] === '-') { const e = text.indexOf('\n', i); const stop = e < 0 ? text.length : e; if (!clean.trim()) start = stop; clean += '\n'; i = stop; continue; }
    if (c === '/' && text[i + 1] === '*') { const e = text.indexOf('*/', i + 2); const stop = e < 0 ? text.length : e + 1; if (!clean.trim()) start = stop + 1; clean += ' '; i = stop; continue; }
    if (c === "'") { let j = i + 1; for (; j < text.length; j++) { if (text[j] === "'" && text[j + 1] === "'") j++; else if (text[j] === "'") break; } clean += text.slice(i, j + 1); i = j; continue; }
    if (c === '$') { const m = /^\$(\w*)\$/.exec(text.slice(i, i + 64)); if (m) { const e = text.indexOf(m[0], i + m[0].length); const stop = e < 0 ? text.length : e + m[0].length; clean += text.slice(i, stop); i = stop - 1; continue; } }
    if (c === ';') { push(i); continue; }
    clean += c;
  }
  push(text.length);
  return out;
}

const NAME = '(?:"?([\\w]+)"?\\.)?"?([\\w-]+)"?';
const norm = (s) => s.replace(/\s+/g, ' ').trim();

function balanced(text, from) {
  const open = text.indexOf('(', from);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === "'") { i = text.indexOf("'", i + 1); if (i < 0) return null; continue; }
    if (text[i] === '(') depth++;
    if (text[i] === ')' && --depth === 0) return text.slice(open + 1, i);
  }
  return null;
}

export function readSchema(project) {
  const files = project.files.filter((f) => f.ext === '.sql' && !isTestFile(f.rel) && !/(^|\/)seed/i.test(f.rel)).sort((a, b) => a.rel.localeCompare(b.rel));
  const tables = new Map(); const policies = new Map(); const functions = new Map(); const views = new Map(); const buckets = []; const triggers = []; const revokes = []; const columnGrants = [];
  let loopEnable = false;
  for (const f of files) {
    for (const st of splitSql(f.text)) {
      const s = norm(st.text);
      const at = { file: f.rel, line: lineAt(f.text, st.index) };
      let m;
      if ((m = new RegExp(`^create (?:unlogged )?table (?:if not exists )?${NAME}`, 'i').exec(s))) {
        const key = m[2]; const schema = (m[1] || 'public').toLowerCase();
        if (!tables.has(key)) tables.set(key, { name: key, schema, rls: false, cols: balanced(st.text, 0) || '', ...at });
      } else if ((m = new RegExp(`^drop table (?:if exists )?${NAME}`, 'i').exec(s))) tables.delete(m[2]);
      else if ((m = new RegExp(`^alter table (?:if exists )?(?:only )?${NAME} (.*)$`, 'i').exec(s))) {
        const t = tables.get(m[2]);
        if (/enable row level security|force row level security/i.test(m[3])) { if (t) t.rls = true; else tables.set(m[2], { name: m[2], schema: (m[1] || 'public').toLowerCase(), rls: true, cols: '', partial: true, ...at }); }
        if (/disable row level security/i.test(m[3])) { const e = t || { name: m[2], schema: (m[1] || 'public').toLowerCase(), cols: '', partial: true }; tables.set(m[2], { ...e, rls: false, disabled: true, ...at }); }
        if (t && /add (column )?/i.test(m[3])) t.cols += `\n${m[3].replace(/add (column )?(if not exists )?/gi, '\n')}`;
        const r = /rename to "?([\w]+)"?/i.exec(m[3]); if (t && r) { tables.delete(m[2]); tables.set(r[1], { ...t, name: r[1] }); }
      } else if ((m = new RegExp(`^create policy ("[^"]+"|\\S+) on ${NAME}(.*)$`, 'i').exec(s))) {
        const rest = m[4];
        const using = /\busing\s*\(/i.exec(rest); const check = /\bwith check\s*\(/i.exec(rest);
        policies.set(`${m[2] || 'public'}.${m[3]}|${m[1].replace(/"/g, '')}`, {
          name: m[1].replace(/"/g, ''), schema: (m[2] || 'public').toLowerCase(), table: m[3],
          command: (/\bfor (select|insert|update|delete|all)\b/i.exec(rest)?.[1] || 'all').toLowerCase(),
          roles: (/\bto ([\w", ]+?)(?= using| with|$)/i.exec(rest)?.[1] || 'public').toLowerCase().replace(/"/g, ''),
          restrictive: /as restrictive/i.test(rest),
          using: using ? balanced(rest, using.index) : null, check: check ? balanced(rest, check.index) : null, ...at,
        });
      } else if ((m = new RegExp(`^drop policy (?:if exists )?("[^"]+"|\\S+) on ${NAME}`, 'i').exec(s))) policies.delete(`${m[2] || 'public'}.${m[3]}|${m[1].replace(/"/g, '')}`);
      else if ((m = new RegExp(`^create (?:or replace )?function ${NAME}`, 'i').exec(s))) {
        const head = s.replace(/\$(\w*)\$[\s\S]*?\$\1\$/, ' ');
        functions.set(m[2], { name: m[2], schema: (m[1] || 'public').toLowerCase(), definer: /security definer/i.test(head), path: /set search_path/i.test(head), trigger: /returns (trigger|event_trigger)/i.test(head), body: s, ...at });
      } else if ((m = new RegExp(`^drop function (?:if exists )?${NAME}`, 'i').exec(s))) functions.delete(m[2]);
      else if ((m = new RegExp(`^create (?:or replace )?(materialized )?view (?:if not exists )?(?:"?(\\w+)"?\\.)?"?([\\w-]+)"?(.*)$`, 'i').exec(s))) views.set(m[3], { name: m[3], schema: (m[2] || 'public').toLowerCase(), materialized: !!m[1], invoker: /security_invoker\s*(=\s*)?(on|true|1)?/i.test(m[4].split(/\bas\b/i)[0]) && !/security_invoker\s*=\s*(off|false)/i.test(m[4]), body: m[4], ...at });
      else if ((m = new RegExp(`^alter view (?:if exists )?${NAME} set \\(\\s*security_invoker\\s*=\\s*(on|true)`, 'i').exec(s))) { const v = views.get(m[2]); if (v) v.invoker = true; } else if ((m = new RegExp(`^drop view (?:if exists )?${NAME}`, 'i').exec(s))) views.delete(m[2]);
      else if (/^insert into storage\.buckets/i.test(s)) {
        const cols = (balanced(s, 0) || '').split(',').map((x) => x.trim().replace(/"/g, ''));
        const values = /values\s*(.*)$/i.exec(s)?.[1] || '';
        for (const row of values.matchAll(/\(([^()]*)\)/g)) {
          const v = row[1].split(',').map((x) => x.trim());
          if (/^true$/i.test(v[cols.indexOf('public')] || '')) buckets.push({ id: (v[cols.indexOf('id')] || '').replace(/'/g, ''), ...at });
        }
      } else if ((m = new RegExp(`^create (?:or replace )?(?:constraint )?trigger \\S+ (?:before|after|instead of) [\\w ,]*update[\\w ,"]* on ${NAME}(.*)$`, 'i').exec(s))) triggers.push({ table: m[2], body: m[3] });
      else if (/^revoke .*execute|^revoke all on (all )?function/i.test(s)) revokes.push(s);
      else if ((m = new RegExp(`^(?:grant|revoke) .*update.* on (?:table )?${NAME}`, 'i').exec(s)) || (m = new RegExp(`^revoke all on (?:table )?${NAME}`, 'i').exec(s))) columnGrants.push(m[2]);
      else if (/^do\b/i.test(s) && /enable row level security/i.test(s)) loopEnable = true;
    }
  }
  if (loopEnable) for (const t of tables.values()) t.rls = true;
  return { files, tables, policies: [...policies.values()], functions, views, buckets, triggers, revokes, columnGrants };
}

const isOpen = (e) => e !== null && /^\(*\s*(true|1\s*=\s*1)\s*\)*$/i.test(e);
const anyUser = (e) => e !== null && /^\(*\s*(\(?\s*(select )?auth\.uid\(\)\s*\)?\s*is not null|\(?\s*(select )?auth\.role\(\)( as role)?\s*\)?\s*=\s*'authenticated'(::text)?)\s*\)*$/i.test(e.trim());

export function checkSql(project, report) {
  const schema = readSchema(project);
  const api = project.usesSupabase || schema.files.some((f) => /auth\.uid\(\)|to (anon|authenticated)\b|supabase/i.test(f.text));
  if (!api) return schema;

  for (const t of schema.tables.values()) {
    if (t.schema !== 'public' || t.rls || /^(_prisma_migrations|schema_migrations|spatial_ref_sys|__drizzle_migrations)$/.test(t.name)) continue;
    report('rls-off', { file: t.file, line: t.line, detail: t.disabled ? `Row level security is switched off for "${t.name}".` : `Table "${t.name}" is created, and no migration turns on row level security for it.`, fixCode: `alter table public.${t.name} enable row level security;` });
  }

  for (const p of schema.policies) {
    if (/^\s*(service_role|postgres|supabase_admin)\s*$/.test(p.roles) || p.restrictive) continue;
    const at = { file: p.file, line: p.line };
    const who = /anon|public/.test(p.roles) ? 'Anyone, even without an account,' : 'Any user with an account';
    const exprs = [p.using, p.check].filter((x) => x !== null);
    if (exprs.some((x) => /user_metadata|raw_user_meta_data/i.test(x))) { report('editable-role', { ...at, detail: `Rule "${p.name}" on "${p.table}" trusts user_metadata, which every user can change on their own account.` }); continue; }
    if (p.schema === 'storage') {
      const writes = p.command !== 'select';
      const body = exprs.join(' ');
      if (writes && !/auth\.uid\(\)|owner|foldername|is_admin|has_role|auth\.jwt/i.test(body)) report('open-bucket-policy', { ...at, severity: /anon|public/.test(p.roles) && !/auth\.role\(\)/.test(body) ? 'high' : 'medium', detail: `${/auth\.role\(\)\s*=\s*'authenticated'/.test(body) ? 'Any user with an account' : who} can ${p.command === 'all' ? 'upload, change and delete' : { insert: 'upload', update: 'change', delete: 'delete' }[p.command]} files (rule "${p.name}").` });
      continue;
    }
    if (p.schema !== 'public') continue;
    const table = schema.tables.get(p.table);
    const target = { insert: p.check, update: p.using ?? p.check, delete: p.using, all: p.using ?? p.check, select: p.using }[p.command];
    if (p.command === 'select' || p.command === 'all') {
      const cols = table?.cols || '';
      if (isOpen(p.using) && (SENSITIVE_TABLE.test(p.table) || SENSITIVE_COL.test(cols)) && p.command === 'select') report('rls-open-read', { ...at, severity: /anon|public/.test(p.roles) ? 'high' : 'medium', confidence: SENSITIVE_COL.test(cols) ? 'confirmed' : 'possible', detail: `${who} can read every row of "${p.table}" (rule "${p.name}")${SENSITIVE_COL.test(cols) ? `, including the column "${SENSITIVE_COL.exec(cols)[0]}"` : ''}.` });
    }
    if (p.command !== 'select') {
      const verb = { insert: 'add rows to', update: 'change every row of', delete: 'delete every row of', all: 'read, change and delete every row of' }[p.command];
      const publicForm = p.command === 'insert' && /(contact|lead|newsletter|subscri|waitlist|feedback|inquir|enquir|message|submission|event|analytic|view|log|quote|application|order|booking|appointment|review|comment|response|signup)/i.test(p.table);
      if (isOpen(target)) { if (!publicForm) report('rls-open-write', { ...at, severity: p.command === 'insert' ? 'medium' : /anon|public/.test(p.roles) ? 'critical' : 'high', confidence: 'confirmed', detail: `${who} can ${verb} "${p.table}" (rule "${p.name}").` }); } else if (anyUser(target) && p.command !== 'insert') report('rls-open-write', { ...at, confidence: 'confirmed', detail: `Any user with an account can ${verb} "${p.table}" (rule "${p.name}"). The rule checks that someone is logged in, not whose row it is.` });
      if (/^(update|all)$/.test(p.command) && table && /auth\.uid\(\)/i.test(exprs.join(' ')) && !/is_admin|has_role|role\s*=/i.test(exprs.join(' '))) {
        const power = table.cols.split(/,(?![^(]*\))|\n/).map((c) => POWER_COL.exec(c)).find(Boolean);
        const guarded = schema.columnGrants.includes(p.table) || schema.triggers.some((t) => t.table === p.table && !/(updated_at|moddatetime|timestamp|modified)/i.test(t.body));
        const chat = power && /^(user_)?role$/i.test(power[1]) && !/(user|profile|account|member|customer|people|staff)/i.test(p.table); // "role" in a chat table means who wrote it
        if (power && !guarded && !chat) report('rls-self-promotion', { ...at, detail: `Users may change their own row in "${p.table}", and that row holds the column "${power[1]}" (rule "${p.name}").`, fixCode: `revoke update on public.${p.table} from authenticated;\ngrant update (/* only the safe columns */) on public.${p.table} to authenticated;` });
      }
    }
  }

  for (const fn of schema.functions.values()) {
    if (!fn.definer || fn.trigger || fn.schema !== 'public') continue;
    const revoked = schema.revokes.some((r) => r.includes(fn.name) || /all functions in schema public/i.test(r));
    const checks = /auth\.(uid|jwt|role)\(\)/i.test(fn.body);
    const writes = /\b(insert into|update\s+\S+\s+set|delete from)\b/i.test(fn.body);
    if (!revoked && !checks) report('definer-function', { file: fn.file, line: fn.line, severity: writes ? 'high' : 'medium', confidence: 'possible', detail: `Function "${fn.name}" ${writes ? 'changes data' : 'reads data'} with full rights and does not check who is calling it.` });
    else if (!fn.path) report('definer-function', { file: fn.file, line: fn.line, severity: 'low', detail: `Function "${fn.name}" runs with full rights and has no fixed search_path.` });
  }
  for (const v of schema.views.values()) if (v.schema === 'public' && !v.invoker) report('view-skips-rls', { file: v.file, line: v.line, severity: SENSITIVE_TABLE.test(v.body) || /auth\.users/i.test(v.body) ? 'medium' : 'low', detail: `View "${v.name}" ignores the row level security of the tables it reads.` });
  for (const b of schema.buckets) report('public-bucket', { file: b.file, line: b.line, severity: /(doc|invoice|private|user|id|passport|contract|receipt|medical)/i.test(b.id) ? 'medium' : 'low', detail: `Bucket "${b.id}" is public.` });
  return schema;
}
