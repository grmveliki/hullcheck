// Follows visitor input through JavaScript/TypeScript, also through helper functions in other files.
//
// A "taint" describes a value that somebody outside controls:
//   real    true when it surely comes from outside (request, page address, AI answer)
//   params  indexes of the function parameters it came from (used to build function summaries)
//   safe    kinds of danger it was already protected against
//   str     true when it can only be text (never an object)
//   whole   true when it is a complete request body
import {
  children, dotted, getProp, isCall, isConstant, isFn, isMember, memberName, propName, rootIdent, stringValue, unwrap, hasDirective,
} from './ast.js';

const INJECTION = ['sql', 'cmd', 'code', 'path', 'ssrf', 'redirect', 'xss', 'nosql', 'filter', 'regex', 'template', 'email', 'mass', 'proto'];
const SQL_WORDS = /\b(select\s+[\s\S]*\bfrom|insert\s+into|update\s+[\w"`.[\]]+\s+set|delete\s+from|where\s+[\w"`.]+\s*(=|like|in|<|>)|order\s+by|drop\s+table|union\s+select)\b/i;
const REQ_NAMES = /^(req|request|_req|_request|nextReq|nextRequest|httpReq)$/;
const CTX_NAMES = /^(ctx|c|context|event|evt)$/;
const REQ_PROPS = new Set(['body', 'query', 'params', 'headers', 'cookies', 'url', 'originalUrl', 'files', 'file', 'rawBody', 'nextUrl', 'hostname', 'queryStringParameters', 'pathParameters']);
const AI_CALL = /(chat\.completions\.create|responses\.create|messages\.create|completions\.create|^generateText|^generateObject|^streamText|generateContent)$/;
const NEUTRAL_METHODS = new Set(['trim', 'toString', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'substr', 'replace', 'replaceAll', 'split', 'join', 'concat', 'padStart', 'padEnd', 'normalize', 'at', 'charAt', 'get', 'getAll', 'pop', 'shift', 'map', 'filter', 'flat', 'flatMap', 'reverse', 'sort', 'find', 'text', 'json', 'formData', 'arrayBuffer', 'blob', 'entries', 'values', 'keys', 'reduce', 'param', 'query', 'header', 'parseBody', 'match', 'repeat', 'toLocaleLowerCase', 'then', 'unwrap', 'raw', 'valueOf']);
const PASS_FUNCS = /^(String|decodeURIComponent|decodeURI|encodeURI|unescape|JSON\.parse|JSON\.stringify|use|React\.use|path\.(join|resolve|normalize|posix\.join)|join|resolve|Buffer\.from|Object\.(assign|fromEntries|entries|values|keys)|structuredClone|Array\.from|URL|URLSearchParams|util\.format|format|qs\.parse|querystring\.parse|Promise\.all|Promise\.resolve|atob|btoa|marked(\.parse)?|matter|parse)$/;
const HTML_CLEAN = /(dompurify|sanitize(?!r?Options)|escapeHtml|escapeHTML|htmlEscape|^he\.(encode|escape)|validator\.escape|^xss$|filterXSS|encodeHTML|stripHtml|striptags|_\.escape|lodash\.escape|^escape$)/i;
const DB_ROOT = /(^|\.)(db|database|pool|client|conn|connection|sql|sqlite|pg|postgres|mysql|knex|sequelize|prisma|turso|libsql|neon|dataSource|entityManager|manager|queryRunner|tx|trx|D1|DB)(\.|$|\()/i;
const HTTP_FUNCS = /^(fetch|axios(\.(get|post|put|patch|delete|head|request))?|got(\.(get|post|put|patch|delete|stream))?|ky(\.\w+)?|request(\.(get|post))?|needle(\.\w+)?|superagent\.(get|post)|https?\.(get|request)|undici\.(fetch|request)|\$fetch|ofetch|page\.goto|nodeFetch|node_fetch)$/;
const FS_FUNCS = /^(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|readdir|readdirSync|stat|statSync|open|openSync|copyFile|copyFileSync|rename|renameSync|mkdir|mkdirSync|access|existsSync|readJson|readJSON|outputFile|remove)$/;

export const KIND_RULE = {
  sql: 'sql-injection', cmd: 'command-injection', code: 'code-injection', path: 'path-traversal', ssrf: 'ssrf', redirect: 'open-redirect',
  xss: 'xss', nosql: 'nosql-injection', filter: 'filter-injection', regex: 'regex-injection', template: 'template-injection',
  email: 'email-html-injection', mass: 'mass-assignment', proto: 'prototype-pollution', price: 'price-from-browser', relay: 'open-email-relay',
};

function merge(...list) {
  const ts = list.filter(Boolean);
  if (!ts.length) return null;
  if (ts.length === 1) return ts[0];
  const real = ts.find((t) => t.real) || ts[0];
  return {
    ...real,
    real: ts.some((t) => t.real),
    params: new Set(ts.flatMap((t) => [...t.params])),
    safe: new Set([...ts[0].safe].filter((k) => ts.every((t) => t.safe.has(k)))),
    str: ts.every((t) => t.str),
    whole: ts.some((t) => t.whole),
    sql: ts.some((t) => t.sql),
    html: ts.some((t) => t.html),
  };
}
const withSafe = (t, ...kinds) => (t ? { ...t, safe: new Set([...t.safe, ...kinds]) } : null);

class Scope {
  constructor(parent) { this.parent = parent; this.vars = new Map(); }
  find(name) { for (let s = this; s; s = s.parent) if (s.vars.has(name)) return s; return null; }
  get(name) { return this.find(name)?.vars.get(name); }
  declare(name, value) { this.vars.set(name, value); }
}

export class FlowEngine {
  constructor({ modules, resolve, onFinding, deps }) {
    this.modules = modules; // rel -> [module index]
    this.resolve = resolve;
    this.onFinding = onFinding;
    this.deps = deps;
    this.summaries = new Map();
    this.steps = 0;
  }

  /** Looks up a function by name, following imports into other files. */
  lookup(mod, name, prop = null, depth = 0) {
    if (depth > 6 || !mod) return null;
    if (prop) {
      const o = mod.objects.get(name);
      const v = o?.get(prop);
      if (v) return isFn(v) ? { fn: v, mod } : this.lookup(mod, v.local, null, depth + 1);
      const value = mod.values.get(name) && unwrap(mod.values.get(name));
      if (value?.type === 'NewExpression' && value.callee.type === 'Identifier') return this.lookup(mod, value.callee.name, prop, depth + 1);
    } else if (mod.functions.has(name)) return { fn: mod.functions.get(name), mod };
    const imp = mod.imports.get(name);
    if (!imp) return null;
    const rel = this.resolve(mod.file.rel, imp.source);
    if (!rel) return null;
    if (imp.name === '*' && !prop && !imp.cjs) return null;
    if (imp.name === '*' && prop) return this.lookupExport(rel, prop, null, depth + 1);
    return this.lookupExport(rel, imp.name === '*' ? 'default' : imp.name, prop, depth + 1);
  }

  lookupExport(rel, name, prop, depth) {
    if (depth > 6) return null;
    for (const mod of this.modules.get(rel) || []) {
      const e = mod.exports.get(name);
      if (e) {
        if (isFn(e)) return prop ? null : { fn: e, mod };
        if (e.source) { const r = this.resolve(rel, e.source); if (r) return this.lookupExport(r, e.name, prop, depth + 1); } else if (e.local) return this.lookup(mod, e.local, prop, depth + 1);
      }
      for (const s of mod.starExports) { const r = this.resolve(rel, s); const hit = r && this.lookupExport(r, name, prop, depth + 1); if (hit) return hit; }
    }
    return null;
  }

  /** The source text a variable was created with, also when it was created in another file. */
  origin(mod, name, depth = 0) {
    const v = mod.values.get(name);
    if (v) return mod.file.text.slice(v.start, v.end);
    const imp = mod.imports.get(name);
    const rel = imp && depth < 4 && this.resolve(mod.file.rel, imp.source);
    for (const m of (rel && this.modules.get(rel)) || []) {
      const e = m.exports.get(imp.name);
      if (e?.local) return this.origin(m, e.local, depth + 1);
    }
    return '';
  }

  /** Works out which parameters of a function reach something dangerous. */
  summary(fn, mod) {
    let s = this.summaries.get(fn);
    if (s) return s;
    s = { sinks: [], returns: null, running: true };
    this.summaries.set(fn, s);
    const scope = new Scope(this.moduleScope(mod));
    const run = new Runner(this, mod, s);
    run.enterFunction(fn, scope, true);
    s.running = false;
    return s;
  }

  moduleScope(mod) {
    if (!mod.scope) { mod.scope = new Scope(null); }
    return mod.scope;
  }

  runModule(mod) {
    const s = { sinks: [], returns: null };
    const run = new Runner(this, mod, s);
    run.block(mod.program.body, this.moduleScope(mod));
    for (const fns of [...mod.objects.values()]) for (const f of fns.values()) if (isFn(f)) this.summary(f, mod);
    for (const f of mod.functions.values()) this.summary(f, mod);
    for (const f of mod.exports.values()) if (isFn(f)) this.summary(f, mod);
  }
}

class Runner {
  constructor(engine, mod, summary) {
    this.engine = engine;
    this.mod = mod;
    this.file = mod.file;
    this.client = mod.client;
    this.sum = summary;
    this.depth = 0;
  }

  source(label, node, extra = {}) {
    return { real: true, params: new Set(), safe: new Set(), str: false, whole: false, src: label, line: node.loc?.start.line ?? 1, file: this.file.rel, origin: 'visitor', ...extra };
  }

  report(kind, node, t, extra = {}) {
    if (!t || t.safe.has(kind)) return;
    const line = node.loc?.start.line ?? 1;
    if (t.params.size && this.sum) this.sum.sinks.push({ kind, params: [...t.params], file: this.file.rel, line, extra, html: t.html });
    if (t.real) this.engine.onFinding({ kind, file: this.file.rel, line, taint: t, client: this.client, ...extra });
  }

  // ------------------------------------------------------------ functions
  enterFunction(fn, scope, asSummary, given = []) {
    if (this.depth > 60) return null;
    this.depth++;
    const inner = new Scope(scope);
    const role = this.role(fn);
    fn.params.forEach((p, i) => {
      let t = given[i] ?? null;
      const target = p.type === 'TSParameterProperty' ? p.parameter : p;
      const bare = target.type === 'AssignmentPattern' ? target.left : target;
      const name = bare.type === 'Identifier' ? bare.name : null;
      if (role === 'action') t = this.source('data sent to this server action', p, { whole: true, safe: new Set(['redirect']) });
      else if (role === 'page' && i === 0) t = { ...this.source('page address', p, { str: true }), pageProps: true };
      else if (role === 'route' && i === 1) t = { ...this.source('address of the request', p, { str: true }), pageProps: true };
      else if (role === 'route' && i === 0 && bare.type === 'ObjectPattern') t = { ...this.source('request', p), reqObject: true };
      else if (!t && asSummary && !(name && (REQ_NAMES.test(name)))) t = { real: false, params: new Set([i]), safe: new Set(), str: false, whole: false, src: name || 'input', line: p.loc.start.line, file: this.file.rel, origin: 'visitor' };
      this.bind(target.type === 'RestElement' ? target.argument : target, t, inner, true);
    });
    const saved = this.returned;
    this.returned = null;
    if (fn.body.type === 'BlockStatement') this.block(fn.body.body, inner);
    else this.returned = merge(this.returned, this.expr(fn.body, inner));
    const out = this.returned;
    this.returned = saved;
    if (asSummary && this.sum) this.sum.returns = merge(this.sum.returns, out);
    this.depth--;
    return out;
  }

  role(fn) {
    if (hasDirective(fn, 'use server')) return 'action';
    return this.mod.roles?.get(fn) || null;
  }

  // ----------------------------------------------------------- statements
  block(body, scope, conditional = false) {
    for (const st of body) this.statement(st, scope, conditional);
  }

  statement(st, scope, cond = false) {
    if (!st) return;
    switch (st.type) {
      case 'VariableDeclaration':
        for (const d of st.declarations) this.bind(d.id, d.init ? this.expr(d.init, scope) : null, scope, true, d.init);
        break;
      case 'ExpressionStatement': this.expr(st.expression, scope, cond); break;
      case 'ReturnStatement': this.returned = merge(this.returned, this.expr(st.argument, scope)); break;
      case 'ThrowStatement': this.expr(st.argument, scope); break;
      case 'IfStatement': {
        this.expr(st.test, scope);
        const guard = this.guards(st.test, scope);
        const inner = new Scope(scope);
        for (const [key, kinds] of guard.positive) this.markSafe(key, kinds, inner);
        this.statement(st.consequent, inner, true);
        if (st.alternate) this.statement(st.alternate, new Scope(scope), true);
        if (this.leaves(st.consequent)) for (const [key, kinds] of guard.negative) this.markSafe(key, kinds, scope);
        break;
      }
      case 'BlockStatement': this.block(st.body, cond ? scope : new Scope(scope), cond); break;
      case 'ForStatement': { const s = new Scope(scope); if (st.init) (st.init.type === 'VariableDeclaration' ? this.statement(st.init, s) : this.expr(st.init, s)); this.expr(st.test, s); this.expr(st.update, s); this.statement(st.body, s, true); break; }
      case 'ForOfStatement': case 'ForInStatement': {
        const s = new Scope(scope);
        const t = this.expr(st.right, scope);
        if (st.left.type === 'VariableDeclaration') this.bind(st.left.declarations[0].id, t && { ...t, whole: false }, s, true);
        this.statement(st.body, s, true);
        break;
      }
      case 'WhileStatement': case 'DoWhileStatement': this.expr(st.test, scope); this.statement(st.body, new Scope(scope), true); break;
      case 'TryStatement':
        this.block(st.block.body, scope, true);
        if (st.handler) this.block(st.handler.body.body, new Scope(scope), true);
        if (st.finalizer) this.block(st.finalizer.body, scope, true);
        break;
      case 'SwitchStatement': this.expr(st.discriminant, scope); for (const c of st.cases) this.block(c.consequent, new Scope(scope), true); break;
      case 'LabeledStatement': this.statement(st.body, scope, cond); break;
      case 'ExportNamedDeclaration': if (st.declaration) this.statement(st.declaration, scope); break;
      case 'ExportDefaultDeclaration': if (!isFn(st.declaration)) this.expr(st.declaration, scope); break;
      case 'FunctionDeclaration':
        // Module level functions get their own summary. Nested ones run here so they see the outer variables.
        if (scope.parent || !this.mod.functions.has(st.id?.name)) this.enterFunction(st, scope, false);
        break;
      case 'ClassDeclaration': for (const m of st.body.body) if (!isFn(m) && m.value) this.expr(m.value, scope); break;
      default: break;
    }
  }

  leaves(st) {
    if (!st) return false;
    if (/^(ReturnStatement|ThrowStatement|ContinueStatement|BreakStatement)$/.test(st.type)) return true;
    if (st.type === 'BlockStatement') return st.body.some((s) => this.leaves(s));
    if (st.type === 'ExpressionStatement') return /^(notFound|redirect|process\.exit|error)$/.test(isCall(unwrap(st.expression)) ? dotted(unwrap(st.expression).callee) : '');
    return false;
  }

  /** Finds checks such as `if (!ALLOWED.includes(x)) return` that make a value harmless. */
  guards(test, scope) {
    const positive = [];
    const negative = [];
    const hostChecks = new Set();
    const visit = (n, neg) => {
      n = unwrap(n);
      if (!n) return;
      if (n.type === 'UnaryExpression' && n.operator === '!') return visit(n.argument, !neg);
      if (n.type === 'LogicalExpression') { visit(n.left, neg); visit(n.right, neg); return; }
      const push = (key, kinds) => { if (key) (neg ? negative : positive).push([key, kinds]); };
      if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
        const flip = n.operator.startsWith('!') ? !neg : neg;
        const [a, b] = [unwrap(n.left), unwrap(n.right)];
        const typeofArg = a?.type === 'UnaryExpression' && a.operator === 'typeof' ? a.argument : null;
        if (typeofArg && stringValue(b) === 'string') { (flip ? negative : positive).push([this.key(typeofArg), ['nosql', 'mass']]); return; }
        for (const [x, y] of [[a, b], [b, a]]) {
          if (isConstant(y) && y.type !== 'NullLiteral' && !(y.type === 'StringLiteral' && y.value === '') && y.type !== 'BooleanLiteral') (flip ? negative : positive).push([this.key(x), INJECTION]);
          if (isMember(x) && /^(origin|host|hostname)$/.test(memberName(x) || '')) (flip ? negative : positive).push([this.key(x.object), ['ssrf', 'redirect']]);
        }
        return;
      }
      if (!isCall(n)) return;
      const callee = unwrap(n.callee);
      const m = memberName(callee);
      const arg = unwrap(n.arguments[0]);
      if ((m === 'includes' || m === 'has') && !stringValue(arg)) {
        const target = isMember(arg) && /^(origin|host|hostname|protocol)$/.test(memberName(arg) || '') ? arg.object : arg;
        push(this.key(arg), INJECTION); push(this.key(target), ['ssrf', 'redirect']);
        // const url = new URL(input); if (!HOSTS.has(url.hostname)) return;  also clears `input`
        const from = target?.type === 'Identifier' ? scope.get(target.name)?.madeFrom : null;
        if (from) push(from, ['ssrf', 'redirect']);
      } else if (m === 'test' && callee.object) push(this.key(arg), INJECTION);
      else if (m === 'startsWith') {
        const v = stringValue(arg);
        const key = this.key(callee.object);
        if (v === '//' || v === '/\\') { hostChecks.add(key); (neg ? positive : negative).push([key, []]); } else if (v === null || !/^(\/|https?:\/\/|https?|\.)$/.test(v)) push(key, ['path', 'ssrf', 'redirect']);
        else if (v === '/') push(key, ['slash']);
      } else if (/(valid|allow|safe|permit|whitelist|trusted|isSame|verify|check|isUuid|isUUID|isInt|ObjectId)/i.test(dotted(callee))) for (const x of n.arguments) push(this.key(x), INJECTION);
    };
    visit(test, false);
    for (const list of [positive, negative]) for (const e of list) if (e[1].includes('slash')) e[1] = hostChecks.has(e[0]) ? ['redirect', 'ssrf'] : [];
    return { positive, negative };
  }

  key(n) {
    n = unwrap(n);
    if (n?.type === 'Identifier') return n.name;
    if (isMember(n)) return dotted(n);
    if (isCall(n) && isMember(unwrap(n.callee)) && NEUTRAL_METHODS.has(memberName(unwrap(n.callee)))) return this.key(unwrap(n.callee).object);
    if (isCall(n) && n.arguments[0] && /^(String|path\.\w+|resolve|normalize)$/.test(dotted(n.callee))) return this.key(n.arguments[0]);
    return null;
  }

  markSafe(key, kinds, scope) {
    if (!key || !kinds.length) return;
    const t = scope.get(key);
    if (t?.safeOnly) scope.declare(key, { safeOnly: [...t.safeOnly, ...kinds] });
    else if (t) scope.declare(key, withSafe(t, ...kinds));
    else if (key.includes('.')) scope.declare(key, { safeOnly: kinds });
  }

  // ------------------------------------------------------------- bindings
  bind(target, t, scope, declare, init) {
    if (!target) return;
    switch (target.type) {
      case 'Identifier': {
        const value = t ? { ...t } : null;
        const i = unwrap(init);
        if (value && isCall(i) && i.type === 'NewExpression' && dotted(i.callee) === 'URL') value.madeFrom = this.key(i.arguments[0]);
        if (declare) scope.declare(target.name, value);
        else (scope.find(target.name) || scope).declare(target.name, value);
        break;
      }
      case 'ObjectPattern':
        for (const p of target.properties) {
          if (p.type === 'RestElement') this.bind(p.argument, t, scope, declare);
          else this.bind(p.value, this.property(t, propName(p.key), p), scope, declare);
        }
        break;
      case 'ArrayPattern': for (const e of target.elements) if (e) this.bind(e.type === 'RestElement' ? e.argument : e, t && { ...t, whole: false }, scope, declare); break;
      case 'AssignmentPattern': this.bind(target.left, merge(t, this.expr(target.right, scope)), scope, declare); break;
      case 'TSParameterProperty': this.bind(target.parameter, t, scope, declare); break;
      default: if (isMember(target)) this.assignMember(target, t, scope); break;
    }
  }

  assignMember(target, t, scope) {
    const root = rootIdent(target);
    const name = dotted(target);
    if (!name.includes('[]') && !name.includes('?')) scope.declare(name, t);
    if (t && root && !/^(window|document|location|module|exports|process|res|response)$/.test(root.name)) {
      const s = scope.find(root.name);
      if (s) s.declare(root.name, merge(s.vars.get(root.name), { ...t, whole: false }));
    }
  }

  property(t, name, node) {
    if (!t) return null;
    if (t.pageProps) return /^(params|searchParams)$/.test(name) ? { ...t, pageProps: false, src: name === 'params' ? 'page address (params)' : 'page address (searchParams)' } : null;
    if (t.reqObject) return REQ_PROPS.has(name) ? this.source(`request ${name}`, node, { whole: name === 'body' }) : null;
    // The visitor cannot change the host of the address they are already on, only what follows the "?"
    if (t.ownUrl) return /^(searchParams|search|query)$/.test(name) ? { ...t, ownUrl: false, query: true, safe: new Set(), src: 'the page address' } : null;
    if (t.parsed) { if (name === 'success' || name === 'error') return null; return { ...t, parsed: false }; }
    if (/^(length|size|byteLength)$/.test(name || '')) return null;
    return { ...t, whole: false, src: t.src && name && !t.src.includes(name) && t.whole ? `${t.src} (${name})` : t.src };
  }

  // ---------------------------------------------------------- expressions
  expr(n, scope, cond = false) {
    n = unwrap(n);
    if (!n) return null;
    switch (n.type) {
      case 'Identifier': return scope.get(n.name) ?? null;
      case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'RegExpLiteral': case 'BigIntLiteral': case 'ThisExpression': return null;
      case 'MemberExpression': case 'OptionalMemberExpression': return this.member(n, scope);
      case 'TemplateLiteral': return this.template(n.quasis.map((q) => q.value.raw), n.expressions, scope);
      case 'TaggedTemplateExpression': return this.tagged(n, scope);
      case 'BinaryExpression': return this.binary(n, scope);
      case 'LogicalExpression': return merge(this.expr(n.left, scope), this.expr(n.right, scope));
      case 'ConditionalExpression': {
        this.expr(n.test, scope);
        const g = this.guards(n.test, scope);
        const yes = new Scope(scope); const no = new Scope(scope);
        for (const [k, kinds] of g.positive) this.markSafe(k, kinds, yes);
        for (const [k, kinds] of g.negative) this.markSafe(k, kinds, no);
        return merge(this.expr(n.consequent, yes), this.expr(n.alternate, no));
      }
      case 'AssignmentExpression': return this.assignment(n, scope, cond);
      case 'SequenceExpression': return n.expressions.map((e) => this.expr(e, scope)).pop();
      case 'UnaryExpression': { const t = this.expr(n.argument, scope); return n.operator === '+' || n.operator === '-' ? withSafe(t, ...INJECTION) : null; }
      case 'UpdateExpression': return null;
      case 'YieldExpression': return this.expr(n.argument, scope);
      case 'SpreadElement': return this.expr(n.argument, scope);
      case 'ObjectExpression': return this.object(n, scope);
      case 'ArrayExpression': { const t = merge(...n.elements.map((e) => this.expr(e, scope))); return t && { ...t, whole: false }; }
      case 'CallExpression': case 'OptionalCallExpression': case 'NewExpression': return this.call(n, scope);
      case 'ArrowFunctionExpression': case 'FunctionExpression': this.enterFunction(n, scope, false); return null;
      case 'ClassExpression': return null;
      case 'JSXElement': case 'JSXFragment': this.jsx(n, scope); return null;
      default: for (const c of children(n)) this.expr(c, scope); return null;
    }
  }

  object(n, scope) {
    const parts = [];
    let whole = false;
    for (const p of n.properties) {
      if (p.type === 'SpreadElement') { const t = this.expr(p.argument, scope); parts.push(t); if (t && !t.safe.has('mass') && !(t.str && !t.pageProps)) whole = true; } else if (p.type === 'ObjectMethod') this.enterFunction(p, scope, false);
      else {
        if (p.computed) this.expr(p.key, scope);
        const t = this.expr(p.value, scope);
        parts.push(t);
        const key = propName(p.key) || '';
        if (key === '$where') this.report('code', p, t);
        if (t && !this.client && (/^unit_amount(_decimal)?$/.test(key) || (this.paying && /^(amount|total|value)$/.test(key)))) this.report('price', p, t);
      }
    }
    const t = merge(...parts);
    return t && { ...t, whole, built: true, str: false, strFields: parts.filter(Boolean).every((x) => x.str) };
  }

  member(n, scope) {
    const full = dotted(n);
    const saved = scope.get(full);
    if (saved && !saved.safeOnly) return saved;
    const t = this.memberValue(n, scope, full);
    return saved?.safeOnly ? withSafe(t, ...saved.safeOnly) : t;
  }

  memberValue(n, scope, full) {
    const name = memberName(n);
    const obj = unwrap(n.object);
    if (n.computed) this.expr(n.property, scope);

    // Values from the request
    if (obj.type === 'Identifier' && REQ_PROPS.has(name)) {
      const local = scope.get(obj.name);
      const isReq = REQ_NAMES.test(obj.name);
      const isCtx = CTX_NAMES.test(obj.name) && !this.client && /^(body|query|params|queryStringParameters|pathParameters|headers)$/.test(name) && !(local && local.real);
      if ((isReq && !this.client) && /^(url|nextUrl|originalUrl)$/.test(name)) return this.source(`${obj.name}.${name}`, n, { str: true, ownUrl: true, safe: new Set(['ssrf', 'redirect']) });
      if ((isReq && !this.client) || isCtx) return this.source(`${obj.name}.${name}`, n, { whole: name === 'body', safe: new Set(name === 'body' ? ['redirect'] : []), query: name === 'query' || name === 'params', str: /^(headers|cookies|url|params|originalUrl|hostname|nextUrl)$/.test(name) });
    }
    if (/^(ctx|context|c)\.(request|req)$/.test(dotted(obj)) && REQ_PROPS.has(name) && !this.client) return this.source(full, n, { whole: name === 'body' });
    // Values from the page address in the browser
    if (/^(window\.|document\.|self\.|globalThis\.)?location\.(search|hash|href)$/.test(full) || full === 'document.URL' || full === 'document.referrer' || full === 'window.name') return this.source('the page address', n, { str: true, query: true });
    if (/^(route|\$route|this\.\$route)\.(query|params)$/.test(full)) return this.source('the page address', n, { str: true });

    const t = this.expr(obj, scope);
    return this.property(t, name, n);
  }

  /** `https://api.site.com/${x}` cannot change the host, `/${x}` stays on the own site. */
  prefixSafety(first, restTexts, firstExprTaint) {
    if (/^(https?:)?\/\/[^/?#]+[/?#]/.test(first) || /^\/(?![/\\]|$)/.test(first) || /^(mailto|tel):/.test(first)) return ['ssrf', 'redirect'];
    if (first === '' && !firstExprTaint && /^[/?#]/.test(restTexts[1] ?? '')) return ['ssrf', 'redirect'];
    return [];
  }

  template(texts, exprs, scope) {
    const ts = exprs.map((e) => this.expr(e, scope));
    const t = merge(...ts);
    if (!t) return null;
    const joined = texts.join(' ? ');
    const out = { ...t, whole: false, str: true, built: true };
    if (SQL_WORDS.test(joined)) out.sql = true;
    if (/<\/?[a-z][\w-]*[\s>/]/i.test(joined)) out.html = true;
    return withSafe(out, ...this.prefixSafety(texts[0], texts, ts[0]));
  }

  binary(n, scope) {
    if (n.operator !== '+') {
      const t = merge(this.expr(n.left, scope), this.expr(n.right, scope));
      return /^([-*/%|&^]|\*\*|<<|>>>?)$/.test(n.operator) ? withSafe(t, ...INJECTION) : null; // numbers cannot inject, but a price is still a price
    }
    const parts = [];
    const flatten = (x) => { x = unwrap(x); if (x.type === 'BinaryExpression' && x.operator === '+') { flatten(x.left); flatten(x.right); } else parts.push(x); };
    flatten(n);
    const texts = ['']; const exprs = [];
    for (const p of parts) {
      const s = stringValue(p);
      if (s !== null) texts[texts.length - 1] += s;
      else if (p.type === 'TemplateLiteral') p.quasis.forEach((q, i) => { texts[texts.length - 1] += q.value.raw; if (p.expressions[i]) { exprs.push(p.expressions[i]); texts.push(''); } });
      else { exprs.push(p); texts.push(''); }
    }
    return this.template(texts, exprs, scope);
  }

  tagged(n, scope) {
    const tag = dotted(n.tag);
    const ts = n.quasi.expressions.map((e) => this.expr(e, scope));
    // sql`...${x}` sends x separately and is safe. execa`...` as well. html`...` from lit escapes.
    if (/(^|\.)(sql|Prisma\.sql|\$queryRaw|\$executeRaw|gql|html|css|\$|execa|groq|q)$/.test(tag) || /^sql/.test(tag)) return null;
    const t = merge(...ts);
    return t && { ...t, whole: false, str: true };
  }

  assignment(n, scope, cond) {
    const right = this.expr(n.right, scope);
    const left = unwrap(n.left);
    const t = n.operator === '=' ? right : merge(right, isMember(left) || left.type === 'Identifier' ? this.expr(left, scope) : null);
    if (isMember(left)) {
      const p = memberName(left);
      const full = dotted(left);
      if (p === 'innerHTML' || p === 'outerHTML' || p === 'srcdoc') this.html(n.right, right, n, scope);
      if (/^(window\.|document\.|top\.|parent\.|self\.)?location(\.href)?$/.test(full)) this.report('redirect', n, right);
      this.assignMember(left, t, scope);
    } else if (left.type === 'Identifier') {
      if (left.name === 'location') this.report('redirect', n, right);
      this.bind(left, cond && !t ? scope.get(left.name) : t, scope, false, n.right);
    } else this.bind(left, t, scope, false);
    return t;
  }

  /** HTML sinks report visitor text as xss and anything else that is not constant as unsafe-html. */
  html(node, t, at, scope) {
    if (t) { this.report('xss', at, t); if (t.real) return; }
    if (t?.safe.has('xss')) return;
    const v = unwrap(node);
    if (!v || isConstant(v)) return;
    if (this.cleanedHtml(v, scope)) return;
    this.engine.onFinding({ rule: 'unsafe-html', file: this.file.rel, line: at.loc.start.line, client: this.client });
  }

  cleanedHtml(v, scope, depth = 0) {
    v = unwrap(v);
    if (!v || depth > 5 || isConstant(v)) return true;
    if (isCall(v)) {
      const name = dotted(v.callee);
      const own = isFn(unwrap(v.callee)) ? unwrap(v.callee) : null; // (() => '...')()
      if (own) {
        if (own.body.type !== 'BlockStatement') return this.cleanedHtml(own.body, scope, depth + 1);
        const outs = own.body.body.filter((s) => s.type === 'ReturnStatement');
        return outs.length > 0 && outs.every((s) => this.cleanedHtml(s.argument, scope, depth + 1));
      }
      if (/\.toString$/.test(name) && this.mod.functions.has(name.slice(0, -9))) return true;
      if (HTML_CLEAN.test(name) || /^(JSON\.stringify|renderToString|renderToStaticMarkup|codeToHtml|highlight\w*|hljs\.\w+|Prism\.highlight|serialize|katex\.renderToString|t|i18n\.t|getHighlight\w*)$|\.codeToHtml$|\.highlight$|\.renderToString$/.test(name)) return true;
      if (/\.(replace|trim|join)$/.test(name)) return this.cleanedHtml(v.callee.object, scope, depth + 1);
      if (/\.map$/.test(name)) { const fn = unwrap(v.arguments[0]); return isFn(fn) && fn.body.type !== 'BlockStatement' && this.cleanedHtml(fn.body, scope, depth + 1); }
      const target = v.callee.type === 'Identifier' ? this.engine.lookup(this.mod, v.callee.name) : null;
      if (target?.fn.body.type === 'BlockStatement') {
        const returns = target.fn.body.body.filter((s) => s.type === 'ReturnStatement');
        return returns.length > 0 && returns.every((s) => this.cleanedHtml(s.argument, scope, depth + 1));
      }
      return !!target && this.cleanedHtml(target.fn.body, scope, depth + 1);
    }
    if (v.type === 'TemplateLiteral') return v.expressions.every((e) => this.cleanedHtml(e, scope, depth + 1));
    if (v.type === 'BinaryExpression') return /^[-*/%]$/.test(v.operator) || (this.cleanedHtml(v.left, scope, depth + 1) && this.cleanedHtml(v.right, scope, depth + 1));
    if (v.type === 'ConditionalExpression') return this.cleanedHtml(v.consequent, scope, depth + 1) && this.cleanedHtml(v.alternate, scope, depth + 1);
    if (v.type === 'LogicalExpression') return this.cleanedHtml(v.left, scope, depth + 1) && this.cleanedHtml(v.right, scope, depth + 1);
    if (v.type === 'Identifier') {
      const init = this.inits?.get(v.name) ?? this.findInit(v.name);
      return !!init && this.cleanedHtml(init, scope, depth + 1);
    }
    if (isMember(v)) return /^(length|index|id|css|size|width|height|clientWidth|clientHeight|offsetWidth|offsetHeight)$/.test(memberName(v) || '');
    return false;
  }

  /** First value of a variable that is only assigned once in this file. */
  findInit(name) {
    if (!this.mod.inits) {
      const inits = new Map();
      const visit = (n) => {
        if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') inits.set(n.id.name, inits.has(n.id.name) ? null : n.init);
        if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier') inits.set(n.left.name, null);
        for (const c of children(n)) visit(c);
      };
      visit(this.mod.program);
      this.mod.inits = inits;
    }
    return this.mod.inits.get(name);
  }

  jsx(n, scope) {
    if (n.type === 'JSXElement') {
      const tag = n.openingElement.name.name;
      for (const a of n.openingElement.attributes) {
        if (a.type === 'JSXSpreadAttribute') { this.expr(a.argument, scope); continue; }
        const v = a.value?.type === 'JSXExpressionContainer' ? a.value.expression : a.value;
        if (!v) continue;
        if (v.type === 'JSXElement') { this.jsx(v, scope); continue; }
        const t = this.expr(v, scope);
        if (a.name.name === 'dangerouslySetInnerHTML') { const h = getProp(v, '__html'); if (h) this.html(h, this.expr(h, scope), a, scope); }
        if (a.name.name === 'srcDoc') this.html(v, t, a, scope);
        // javascript:... links run code when clicked. Only the page address is certain to be attacker text.
        if (a.name.name === 'href' && tag === 'a' && t?.real && t.src.startsWith('the page address')) this.report('redirect', a, t);
      }
    }
    for (const c of n.children) {
      if (c.type === 'JSXExpressionContainer') this.expr(c.expression, scope);
      else if (c.type === 'JSXElement' || c.type === 'JSXFragment') this.jsx(c, scope);
    }
  }

  // ---------------------------------------------------------------- calls
  importOf(name) { return this.mod.imports.get(name); }

  call(n, scope) {
    const callee = unwrap(n.callee);
    const name = dotted(callee);
    const method = memberName(callee);
    const root = rootIdent(callee);
    const imp = root ? this.importOf(root.name) : null;
    const args = n.arguments;

    // Inline callbacks: rows.map((row) => ...), app.post('/x', (req, res) => ...)
    const recv = isMember(callee) ? this.expr(callee.object, scope) : null;
    const paying = this.paying;
    if (/(checkout\.sessions|paymentIntents|prices|invoiceItems|charges|orders|payments|paymentLinks)\.create$/.test(name) && !/(prisma|\bdb\b|supabase|knex)/i.test(name)) this.paying = true;
    const ats = args.map((a) => {
      const u = unwrap(a);
      if (isFn(u)) {
        const given = [];
        if (recv && /^(map|forEach|filter|find|some|every|flatMap|reduce|then)$/.test(method || '')) given[method === 'reduce' ? 1 : 0] = method === 'then' ? recv : { ...recv, whole: false };
        if (/^(mutation|query|subscription|action|handler)$/.test(method || '') && /(procedure|\.input\(\)|actionClient)/i.test(name)) {
          const input = { ...this.source('data sent to this endpoint', u), rpc: true, safe: new Set(/\.input\(\)|\.schema\(\)|\.inputSchema\(\)/.test(name) ? ['mass', 'nosql'] : []) };
          const p = u.params[0]?.type === 'ObjectPattern' ? u.params[0].properties.find((x) => x.type === 'ObjectProperty' && /^(input|parsedInput|rawInput)$/.test(propName(x.key))) : null;
          this.enterFunctionWithInput(u, p, input, scope);
          return null;
        }
        if (name.endsWith('addEventListener') && stringValue(args[0]) === 'message') given[0] = this.source('a message from another window', u);
        const r = this.enterFunction(u, scope, false, given);
        return /^(map|then|flatMap|useMemo|cache|unstable_cache)$/.test(method || name) ? r : null;
      }
      return this.expr(a, scope);
    });
    this.paying = paying;

    const src = this.sourceCall(n, name, method, root, imp, recv, ats, scope);
    if (src !== undefined) return src;

    this.sinks(n, name, method, root, imp, args, ats, scope);

    // Cleaning functions
    if (/^(Number|parseInt|parseFloat|BigInt|Number\.\w+|Math\.\w+)$/.test(name)) return withSafe(merge(...ats), ...INJECTION);
    if (/^(Boolean|isNaN|Date\.parse|Array\.isArray)$/.test(name)) return null;
    if (/^encodeURIComponent$/.test(name)) return withSafe(ats[0], 'xss', 'path', 'ssrf', 'redirect', 'filter', 'email', 'template');
    if (HTML_CLEAN.test(name)) return withSafe(merge(...ats), 'xss', 'email');
    if (/(^|\.)basename$/.test(name) || /^(slugify|kebabCase|nanoid|sanitizeFilename|sanitize_filename)$/.test(name)) return withSafe(ats[0], 'path');
    if (/(^|\.)(escapeId|escapeLiteral|escapeIdentifier|escape)$/.test(name) && /(mysql|pg|sql|client|pool|conn|db)/i.test(name)) return withSafe(ats[0], 'sql');
    if (/(^|\.)escapeRegExp?$/i.test(name)) return withSafe(ats[0], 'regex');
    if (/(crypto|hash|bcrypt|argon2|createHash|digest|hashSync|compare)/i.test(name)) return null;
    if (/^(safeParse|safeParseAsync|parse|parseAsync|validate|validateSync|validateAsync)$/.test(method || '') && !/^(JSON|Date|path|url|qs|querystring|marked|matter|yaml|YAML|csv)\b/.test(name)) {
      const t = withSafe(merge(...ats), 'mass', 'nosql');
      return t && { ...t, whole: false, parsed: /^safe/.test(method) };
    }
    if (/^mongoose\.Types\.ObjectId$|^(new )?ObjectId$/.test(name)) return withSafe(ats[0], ...INJECTION);

    // Own helper functions, also in other files
    const target = this.resolveCallee(callee);
    if (target) return this.applySummary(target, n, ats, scope);

    if (/^(map|flatMap)$/.test(method || '') && isFn(unwrap(args[0]))) return ats[0];
    if (method && recv && NEUTRAL_METHODS.has(method)) {
      let t = { ...merge(recv, method === 'concat' || method === 'replace' ? ats[1] ?? ats[0] : null), whole: false };
      // text.replace(/[^a-z0-9]/gi, '') removes everything dangerous
      const re = unwrap(args[0]);
      if (/^replace(All)?$/.test(method) && re?.type === 'RegExpLiteral' && re.pattern.startsWith('[^') && re.flags.includes('g')) t = withSafe(t, ...INJECTION.filter((k) => k !== 'path' || !re.pattern.includes('.') || !re.pattern.includes('/')));
      if (/^replace(All)?$/.test(method) && re?.type === 'RegExpLiteral' && /[,(]/.test(re.pattern)) t = withSafe(t, 'filter');
      if (/^replace(All)?$/.test(method) && re?.type === 'RegExpLiteral' && /</.test(re.pattern)) t = withSafe(t, 'xss', 'email');
      return t;
    }
    if (PASS_FUNCS.test(name)) {
      const t = merge(...ats);
      if (!t) return null;
      if (name === 'String') return { ...withSafe(t, 'nosql', 'mass'), str: true, whole: false };
      if (name === 'JSON.parse') return { ...t, str: false, whole: true };
      if (name === 'URLSearchParams') return { ...t, str: true, whole: false };
      // new URL('/fixed', base) keeps the host of the base
      if (name === 'URL' && args[1]) return ats[0];
      return t;
    }
    return null;
  }

  enterFunctionWithInput(fn, inputProp, input, scope) {
    const inner = new Scope(scope);
    if (inputProp) this.bind(inputProp.value, input, inner, true);
    else if (fn.params[0]?.type === 'Identifier') inner.declare(`${fn.params[0].name}.input`, input);
    const saved = this.returned;
    if (fn.body.type === 'BlockStatement') this.block(fn.body.body, inner); else this.expr(fn.body, inner);
    this.returned = saved;
  }

  resolveCallee(callee) {
    if (callee.type === 'Identifier') return this.engine.lookup(this.mod, callee.name);
    if (isMember(callee)) {
      const obj = unwrap(callee.object);
      const m = memberName(callee);
      if (obj.type === 'NewExpression' && obj.callee.type === 'Identifier' && m) return this.engine.lookup(this.mod, obj.callee.name, m);
      if (obj.type === 'Identifier' && m) {
        const hit = this.engine.lookup(this.mod, obj.name, m);
        if (hit) return hit;
        const init = unwrap(this.findInit(obj.name));
        return init?.type === 'NewExpression' && init.callee.type === 'Identifier' ? this.engine.lookup(this.mod, init.callee.name, m) : null;
      }
      if (obj.type === 'ThisExpression' && m) for (const o of this.mod.objects.values()) if (isFn(o.get(m))) return { fn: o.get(m), mod: this.mod };
    }
    return null;
  }

  applySummary({ fn, mod }, n, ats, scope) {
    if (this.sum && this.depth > 50) return null;
    const s = this.engine.summary(fn, mod);
    for (const sink of s.sinks) {
      const t = merge(...sink.params.map((i) => ats[i]));
      if (!t || t.safe.has(sink.kind)) continue;
      if (sink.kind === 'nosql' && t.str) continue;
      if (t.real) this.engine.onFinding({ kind: sink.kind, file: sink.file, line: sink.line, taint: { ...t, html: t.html || sink.html }, client: mod.client, ...sink.extra, via: { file: this.file.rel, line: n.loc.start.line } });
      if (t.params.size && this.sum && this.sum.sinks.length < 200) this.sum.sinks.push({ ...sink, params: [...t.params] });
    }
    if (!s.returns) return null;
    const passed = merge(...[...s.returns.params].map((i) => ats[i]));
    const kept = passed && withSafe({ ...passed, sql: passed.sql || s.returns.sql, html: passed.html || s.returns.html, whole: passed.whole && s.returns.whole }, ...s.returns.safe);
    return merge(kept, s.returns.real ? { ...s.returns, params: new Set() } : null);
  }

  /** Calls that hand out visitor data. Returns undefined when the call is something else. */
  sourceCall(n, name, method, root, imp, recv, ats) {
    if (!this.client || this.mod.roles?.size) {
      const obj = isMember(unwrap(n.callee)) ? dotted(unwrap(n.callee).object) : '';
      if (/^(json|text|formData|arrayBuffer|blob|body)$/.test(method || '') && (REQ_NAMES.test(obj) || /^(ctx|c|context|event)\.(req|request)$/.test(obj))) return this.source(`request ${method === 'json' ? 'body' : method}`, n, { whole: method === 'json' || method === 'body', str: method === 'text', safe: new Set(['redirect']) });
      if (/^(c|ctx|context)\.req$/.test(obj) && /^(param|query|header|queries|parseBody|valid)$/.test(method)) return this.source(`request ${method}`, n, { str: method !== 'parseBody' && method !== 'valid', query: true, safe: new Set(method === 'valid' ? ['mass', 'nosql'] : []) });
      if (/^(readBody|readRawBody|getQuery|getRouterParam|getRouterParams|getHeader|readMultipartFormData|parseCookies)$/.test(name)) return this.source(name === 'readBody' ? 'request body' : 'request', n, { whole: name === 'readBody', str: name !== 'readBody' && name !== 'getQuery' });
      if (/^(readValidatedBody|getValidatedQuery)$/.test(name)) return this.source('request body', n, { safe: new Set(['mass', 'nosql']) });
      if (/^(headers|cookies)$/.test(name) && imp?.source === 'next/headers') return null;
      if (REQ_NAMES.test(root?.name || '') && /^(param|query|header|get|input)$/.test(method || '') && isMember(unwrap(n.callee)) && unwrap(n.callee).object.type === 'Identifier') return this.source('request', n, { str: true, query: true });
    }
    if (/^(useSearchParams|useParams)$/.test(name)) return this.source('the page address', n, { str: true });
    if (method === 'get' && /earch_?[pP]arams$/.test(dotted(unwrap(n.callee).object)) && !recv) return this.client ? this.source('the page address', n, { str: true, query: true }) : null;
    if (method === 'get' && recv) return { ...recv, whole: false, str: recv.str || /form/i.test(dotted(unwrap(n.callee).object)) };
    if (AI_CALL.test(name)) return this.source('an AI answer', n, { origin: 'ai', str: true });
    if (name === 'prompt' || name === 'window.prompt') return null;
    return undefined;
  }

  sinks(n, name, method, root, imp, args, ats, scope) {
    const src = imp?.source?.replace(/^node:/, '');
    const a0 = unwrap(args[0]);

    // ---- database text
    if (/^\$(query|execute)RawUnsafe$/.test(method || '')) this.report('sql', n, ats[0]);
    else if (/(^|\.)(sql|knex|db|Prisma|sequelize|trx)\.(raw|unsafe|literal)$/.test(name) || /^(whereRaw|orderByRaw|havingRaw|selectRaw|joinRaw|fromRaw|groupByRaw)$/.test(method || '')) this.report('sql', n, ats[0]);
    else if (/^(query|execute|exec|run|all|get|each|prepare|unsafe|raw|batch|queryRaw)$/.test(method || '') && args.length) {
      const holder = dotted(unwrap(n.callee).object);
      const text = a0?.type === 'ObjectExpression' ? getProp(a0, 'text') || getProp(a0, 'sql') : args[0];
      const t = a0?.type === 'ObjectExpression' ? (text ? this.expr(text, scope) : null) : ats[0];
      const clause = unwrap(text);
      const looksBuilt = clause && !(clause.type === 'ObjectExpression');
      if (t && looksBuilt && !REQ_NAMES.test(holder) && (t.sql || (DB_ROOT.test(holder) && /^(query|execute|exec|unsafe|raw|prepare)$/.test(method) && t.str))) this.report('sql', n, t);
    }

    // ---- system commands and code
    const cp = src === 'child_process';
    const fnName = imp && imp.name !== '*' && imp.name !== 'default' ? imp.name : method;
    const promisified = root && !imp ? unwrap(this.mod.values.get(root.name)) : null;
    const isExec = (cp && /^(exec|execSync)$/.test(fnName || '')) || (isCall(promisified) && /promisify$/.test(dotted(promisified.callee)) && /(^|\.)exec$/.test(dotted(promisified.arguments[0]))) || /^(shell|shelljs)\.exec$/.test(name) || /^(execaCommand|execaCommandSync|execa\.command)$/.test(name);
    if (isExec) this.report('cmd', n, ats[0]);
    if (cp && /^(spawn|spawnSync|execFile|execFileSync|fork)$/.test(fnName || '')) {
      const opts = args.map(unwrap).find((a) => a?.type === 'ObjectExpression');
      const shell = opts && getProp(opts, 'shell');
      this.report('cmd', n, shell && !(shell.type === 'BooleanLiteral' && !shell.value) ? merge(...ats) : ats[0]);
    }
    if (/^(eval|Function|mathjs\.eval|math\.eval|window\.eval|globalThis\.eval|vm\.(runInNewContext|runInThisContext|runInContext|Script|compileFunction))$/.test(name)) {
      const t = merge(...ats);
      if (t?.real) this.report('code', n, t);
      else if (args.length && !args.every((a) => isConstant(a)) && !isTestish(this.file.rel)) { this.report('code', n, t); this.engine.onFinding({ rule: 'code-injection', file: this.file.rel, line: n.loc.start.line, client: this.client, confidence: 'possible', severity: 'medium' }); }
    }
    if ((name === 'setTimeout' || name === 'setInterval') && ats[0]?.str) this.report('code', n, ats[0]);

    // ---- files
    const isFs = src === 'fs' || src === 'fs/promises' || src === 'fs-extra' || /^fs(\.promises)?\.\w+$/.test(name) || /^(fsPromises|fsp)\.\w+$/.test(name);
    if (isFs && FS_FUNCS.test(fnName || method || '')) this.report('path', n, /^(copyFile|rename)/.test(method || '') ? merge(ats[0], ats[1]) : ats[0]);
    if (/^(res|response|reply)\.(sendFile|download)$/.test(name) && !(args[1] && getProp(args[1], 'root'))) this.report('path', n, ats[0]);
    if (/^(Bun\.file|Deno\.(readTextFile|readFile|writeTextFile|remove|open))$/.test(name)) this.report('path', n, ats[0]);

    // ---- web requests from the server
    // Email services that are called without their package
    if (name === 'fetch' && /api\.(resend|sendgrid|postmarkapp|mailgun|brevo|mailersend)\./.test(this.mod.file.text.slice(args[0]?.start ?? 0, args[0]?.end ?? 0))) {
      const sent = unwrap(getProp(args[1], 'body'));
      const mail = isCall(sent) ? unwrap(sent.arguments[0]) : null;
      const to = mail && getProp(mail, 'to');
      const words = ['html', 'text', 'subject'].map((k) => mail && getProp(mail, k)).filter(Boolean).map((v) => this.expr(v, scope));
      if (to && merge(...words)) this.report('relay', n, this.expr(to, scope));
    }
    if (!this.client && (HTTP_FUNCS.test(name) || (src && /^(node-fetch|axios|got|undici|cross-fetch|ky|needle)$/.test(src) && !/create|isAxios/.test(name)))) {
      const target = a0?.type === 'ObjectExpression' ? getProp(a0, 'url') || getProp(a0, 'hostname') || getProp(a0, 'host') : null;
      const t = a0?.type === 'ObjectExpression' ? (target ? this.expr(target, scope) : null) : ats[0];
      if (!t?.isRequest) this.report('ssrf', n, t);
    }

    // ---- redirects
    if (/^(redirect|permanentRedirect|NextResponse\.redirect|Response\.redirect|c\.redirect|ctx\.redirect|res\.redirect|reply\.redirect|response\.redirect|navigateTo|Astro\.redirect)$/.test(name) || (name === 'sendRedirect')) {
      const idx = name === 'sendRedirect' ? 1 : unwrap(args[0])?.type === 'NumericLiteral' ? 1 : 0;
      this.report('redirect', n, ats[idx]);
    }
    if (/^(window\.|document\.)?location\.(assign|replace)$/.test(name) || (name === 'window.open' && ats[0]?.real)) this.report('redirect', n, ats[0]);

    // ---- html
    if (method === 'insertAdjacentHTML') this.html(args[1], ats[1], n, scope);
    if (/^document\.(write|writeln)$/.test(name)) this.html(args[0], ats[0], n, scope);
    if (/^(html|append|prepend|after|before|replaceWith)$/.test(method || '') && /^(\$|jQuery)\(\)/.test(name) && args.length && (method === 'html' || ats[0]?.html)) this.html(args[0], ats[0], n, scope);
    if (/^bypassSecurityTrust(Html|Script|Url|ResourceUrl)$/.test(method || '')) this.html(args[0], ats[0], n, scope);
    if (method === 'createContextualFragment') this.html(args[0], ats[0], n, scope);
    if (/^(res|response|reply)(\.(status|type|header|set)\(\))*\.(send|end|write)$/.test(name) && ats[0] && (ats[0].html || (ats[0].query && !ats[0].built))) this.report('xss', n, ats[0]);
    if (/^(NextResponse|Response|c\.html)$/.test(name) && ats[0]) {
      const type = JSON.stringify(args[1] || {}).includes('text/html') || name === 'c.html';
      if (type) this.report('xss', n, ats[0]);
    }

    // ---- document databases
    const mongo = this.engine.deps.mongo;
    if (mongo && /^(find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists|where|replaceOne)$/.test(method || '')) {
      if (ats[0] && !ats[0].str && !ats[0].strFields && a0) this.report('nosql', n, this.nosqlTaint(a0, ats[0], scope));
    }

    // ---- saving a whole request
    this.massAssign(n, name, method, args, ats, scope);

    // ---- supabase filters
    if (/^(or|filter|not)$/.test(method || '') && /\.(from|select|rpc)\(\)/.test(name)) this.report('filter', n, method === 'or' ? ats[0] : method === 'filter' && !ats[0] ? null : ats[0]);

    // ---- templates, patterns, merging
    if (/^(ejs\.render|ejs\.compile|handlebars\.compile|Handlebars\.compile|pug\.(render|compile)|nunjucks\.renderString|_\.template|lodash\.template|Mustache\.render|Eta\.renderString|doT\.template)$/.test(name) && !/Mustache/.test(name)) this.report('template', n, ats[0]);
    if (name === 'RegExp') this.report('regex', n, ats[0]);
    if (/^(_|lodash)\.(merge|mergeWith|defaultsDeep|set|setWith)$/.test(name) || (src && /^(lodash(\/|\.)?(merge|defaultsDeep|set)?|deepmerge|merge-deep|deep-extend)$/.test(src) && /^(merge|defaultsDeep|deepmerge|set|default)$/.test(fnName || 'default')) || /^(\$|jQuery)\.extend$/.test(name)) {
      const t = merge(...ats.slice(1));
      if (t && !t.str) this.report('proto', n, t);
    }

    // ---- email and payment calls
    if (/(sendMail|emails\.send|sgMail\.send|mail\.send|sendEmail|transporter\.send\w*|messages\.create|postmark\.\w+)$/.test(name) && a0?.type === 'ObjectExpression') {
      const html = getProp(a0, 'html');
      const to = getProp(a0, 'to') || getProp(a0, 'To');
      const body = ['html', 'text', 'subject', 'body'].map((k) => getProp(a0, k)).filter(Boolean).map((v) => this.expr(v, scope));
      const toT = to && this.expr(to, scope);
      const bodyT = merge(...body);
      if (toT && bodyT && !/messages\.create$/.test(name)) this.report('relay', n, toT, { entry: true });
      if (html) this.report('email', n, this.expr(html, scope));
    }
  }

  /** `{ email: String(x) }` is fine, `{ email: req.body.email }` is not. */
  nosqlTaint(a0, whole, scope) {
    if (a0.type !== 'ObjectExpression') return whole;
    for (const p of a0.properties) {
      if (p.type === 'SpreadElement') { const t = this.expr(p.argument, scope); if (t && !t.str) return t; continue; }
      if (p.type !== 'ObjectProperty') continue;
      const t = this.expr(p.value, scope);
      if (t && !t.str && !t.safe.has('nosql') && !t.built) return t;
    }
    return null;
  }

  massAssign(n, name, method, args, ats, scope) {
    const whole = (node) => {
      const u = unwrap(node);
      if (!u) return null;
      if (u.type === 'ArrayExpression') return merge(...u.elements.map(whole));
      const t = this.expr(u, scope);
      if (!t || t.str) return null;
      if (u.type === 'ObjectExpression') return t.whole ? t : null;
      if (t.built && !t.whole) return null;
      return t;
    };
    let t = null;
    const isDb = /(prisma|(^|\.)db(\.|$)|(^|\.)tx\.|database)/i.test(name);
    if (isDb && /^(create|update|upsert|createMany|updateMany|createManyAndReturn)$/.test(method || '')) {
      t = merge(whole(getProp(args[0], 'data')), whole(getProp(args[0], 'create')), whole(getProp(args[0], 'update')));
    } else if (/\.from\(\)\.(insert|update|upsert)$/.test(name)) t = whole(args[0]);
    else if (/\.(insert|update)\(\)(\.\w+\(\))*\.(values|set)$/.test(name)) t = whole(args[0]);
    else if (this.engine.deps.mongo) {
      const model = /^[A-Z]\w*(\.|$)/.test(name) && !/^(Object|Array|Promise|JSON|Math|Date|Response|NextResponse|Error|URL|Map|Set|FormData|Headers|Request|Buffer|String|Number)\b/.test(name);
      if (model && /^(create|insertMany)$/.test(method || '')) t = whole(args[0]);
      if (model && /^(findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|replaceOne|findOneAndReplace)$/.test(method || '')) t = whole(args[1]) || whole(getProp(args[1], '$set'));
      if (n.type === 'NewExpression' && model && !method && this.importOf(name)) t = whole(args[0]);
      if (/^insert(One|Many)$/.test(method || '')) t = whole(args[0]);
    }
    if (t) this.report('mass', n, t);
  }
}

const isTestish = (rel) => /(test|spec|script|config|webpack|vite)/i.test(rel);
