import path from 'node:path';
import { parse } from '@babel/parser';
import { lineAt } from './files.js';

const JS_EXT = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts']);
const MARKUP_EXT = new Set(['.vue', '.svelte', '.astro', '.html', '.htm']);

export const isScript = (f) => JS_EXT.has(f.ext);
export const isMarkup = (f) => MARKUP_EXT.has(f.ext);

function parseCode(code, ext, startLine = 1) {
  const ts = /ts/.test(ext);
  const base = {
    sourceType: 'unambiguous', errorRecovery: true, startLine, allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true, allowUndeclaredExports: true, allowImportExportEverywhere: true, allowSuperOutsideMethod: true,
  };
  const common = ['decorators-legacy', 'explicitResourceManagement', 'importAttributes'];
  const attempts = ts
    ? [['typescript', ...(ext === '.ts' || ext === '.mts' || ext === '.cts' ? [] : ['jsx']), ...common], ['typescript', 'jsx', ...common]]
    : [['jsx', 'flow', ...common], ['jsx', ...common], ['typescript', ...common]];
  let error;
  for (const plugins of attempts) {
    try { return parse(code, { ...base, plugins }).program; } catch (e) { error = e; }
  }
  throw error;
}

/** Returns [{ program, offsetText }] for a file. Vue, Svelte, Astro and HTML can hold several scripts. */
export function parseFile(file) {
  if (isScript(file)) return [parseCode(file.text, file.ext)];
  const programs = [];
  if (file.ext === '.astro') {
    const m = /^\s*---\r?\n([\s\S]*?)\r?\n---/.exec(file.text);
    if (m) programs.push(parseCode(m[1], '.ts', lineAt(file.text, m.index + m[0].indexOf(m[1]))));
  }
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  for (let m; (m = re.exec(file.text));) {
    const [, attrs, body] = m;
    if (!body.trim() || /type\s*=\s*["'](application\/(ld\+)?json|importmap|text\/(template|x-|html|babel)|speculationrules)/i.test(attrs)) continue;
    const ts = /lang\s*=\s*["']tsx?["']/i.test(attrs) || file.ext === '.astro';
    const bodyIndex = m.index + m[0].indexOf('>') + 1;
    programs.push(parseCode(body, ts ? '.ts' : '.js', lineAt(file.text, bodyIndex)));
  }
  return programs;
}

const SKIP_KEYS = new Set(['loc', 'start', 'end', 'range', 'leadingComments', 'trailingComments', 'innerComments', 'extra', 'errors', 'typeAnnotation', 'typeParameters', 'returnType', 'tokens']);

export function children(node) {
  const out = [];
  for (const key in node) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === 'string') out.push(c); } else if (v && typeof v.type === 'string') out.push(v);
  }
  return out;
}

/** Depth-first walk. Return false from `fn` to skip the children of a node. */
export function walk(node, fn, parents = []) {
  if (!node) return;
  if (fn(node, parents) === false) return;
  parents.push(node);
  for (const c of children(node)) walk(c, fn, parents);
  parents.pop();
}

export const isFn = (n) => !!n && /^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod|ClassPrivateMethod)$/.test(n.type);

export function unwrap(n) {
  while (n && /^(TSAsExpression|TSNonNullExpression|TSSatisfiesExpression|TSTypeAssertion|ParenthesizedExpression|TypeCastExpression|AwaitExpression|ChainExpression|TSInstantiationExpression)$/.test(n.type)) {
    n = n.type === 'AwaitExpression' ? n.argument : n.expression;
  }
  return n;
}

export function propName(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'StringLiteral') return node.value;
  if (node.type === 'NumericLiteral') return String(node.value);
  if (node.type === 'PrivateName') return node.id.name;
  return null;
}

export const isMember = (n) => n?.type === 'MemberExpression' || n?.type === 'OptionalMemberExpression';
export const isCall = (n) => n?.type === 'CallExpression' || n?.type === 'OptionalCallExpression' || n?.type === 'NewExpression';

export function memberName(n) {
  if (!isMember(n)) return null;
  if (n.computed && n.property.type !== 'StringLiteral') return null;
  return propName(n.property);
}

/** "prisma.user.findMany" for prisma.user.findMany(...). Calls inside the chain show as "()". */
export function dotted(n) {
  n = unwrap(n);
  if (!n) return '';
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'Super') return 'super';
  if (n.type === 'Import') return 'import';
  if (n.type === 'MetaProperty') return `${n.meta.name}.${n.property.name}`;
  if (isMember(n)) return `${dotted(n.object)}.${memberName(n) ?? '[]'}`;
  if (isCall(n)) return `${dotted(n.callee)}()`;
  if (n.type === 'TaggedTemplateExpression') return `${dotted(n.tag)}\`\``;
  return '?';
}

export function rootIdent(n) {
  n = unwrap(n);
  while (n) {
    if (n.type === 'Identifier') return n;
    if (isMember(n)) n = unwrap(n.object);
    else if (isCall(n)) n = unwrap(n.callee);
    else return null;
  }
  return null;
}

export function stringValue(n) {
  n = unwrap(n);
  if (!n) return null;
  if (n.type === 'StringLiteral') return n.value;
  if (n.type === 'TemplateLiteral' && n.expressions.length === 0) return n.quasis[0].value.cooked;
  return null;
}

export function isConstant(n) {
  n = unwrap(n);
  if (!n) return true;
  switch (n.type) {
    case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': case 'NullLiteral': case 'BigIntLiteral': case 'RegExpLiteral': return true;
    case 'TemplateLiteral': return n.expressions.every(isConstant);
    case 'BinaryExpression': case 'LogicalExpression': return isConstant(n.left) && isConstant(n.right);
    case 'ConditionalExpression': return isConstant(n.consequent) && isConstant(n.alternate);
    case 'UnaryExpression': return isConstant(n.argument);
    case 'ArrayExpression': return n.elements.every((e) => !e || isConstant(e));
    default: return false;
  }
}

export function getProp(obj, name) {
  obj = unwrap(obj);
  if (obj?.type !== 'ObjectExpression') return null;
  for (const p of obj.properties) {
    if ((p.type === 'ObjectProperty' || p.type === 'ObjectMethod') && !(p.computed && p.key.type !== 'StringLiteral') && propName(p.key) === name) return p.type === 'ObjectMethod' ? p : p.value;
  }
  return null;
}

export function hasDirective(node, value) {
  const body = node.type === 'Program' ? node : node.body;
  return !!body?.directives?.some((d) => d.value.value === value);
}

/** Collects imports, exports and named functions of one parsed program. */
export function indexModule(program) {
  const imports = new Map(); // local name -> { source, name }  (name '*' = whole module)
  const exports = new Map(); // exported name -> function node | { local } | { source, name }
  const functions = new Map(); // local name -> function node
  const values = new Map(); // module level name -> initial value node
  const objects = new Map(); // local name -> Map(property -> function node)
  const starExports = [];

  const objectFns = (obj) => {
    const m = new Map();
    for (const p of obj.properties) {
      if (p.type === 'ObjectMethod') m.set(propName(p.key), p);
      else if (p.type === 'ObjectProperty') {
        const v = unwrap(p.value);
        if (isFn(v)) m.set(propName(p.key), v);
        else if (v?.type === 'Identifier') m.set(propName(p.key), { local: v.name });
      }
    }
    return m;
  };
  const fnOf = (v) => {
    v = unwrap(v);
    if (isFn(v)) return v;
    // cache(async () => ...), withAuth(async () => ...), React.memo(...)
    if (isCall(v)) { const inner = v.arguments.map(unwrap).find(isFn); if (inner) return inner; }
    return null;
  };
  const declare = (decl) => {
    const names = [];
    if (decl.type === 'FunctionDeclaration' && decl.id) {
      functions.set(decl.id.name, decl); names.push(decl.id.name);
      // function Store(db) { this.find = (id) => ... }
      const m = new Map();
      for (const s of decl.body.body) {
        const e = s.type === 'ExpressionStatement' && s.expression;
        if (e && e.type === 'AssignmentExpression' && isMember(e.left) && e.left.object.type === 'ThisExpression' && isFn(unwrap(e.right))) m.set(memberName(e.left), unwrap(e.right));
      }
      if (m.size && !objects.has(decl.id.name)) objects.set(decl.id.name, m);
    }
    if (decl.type === 'ClassDeclaration' && decl.id) {
      const m = new Map();
      for (const c of decl.body.body) if (isFn(c)) m.set(propName(c.key), c);
      objects.set(decl.id.name, m); names.push(decl.id.name);
    }
    if (decl.type === 'VariableDeclaration') {
      for (const d of decl.declarations) {
        const init = unwrap(d.init);
        if (d.id.type === 'Identifier') {
          names.push(d.id.name);
          if (d.init) values.set(d.id.name, d.init);
          const fn = fnOf(d.init);
          if (fn) functions.set(d.id.name, fn);
          if (init?.type === 'ObjectExpression') objects.set(d.id.name, objectFns(init));
          if (init?.type === 'ClassExpression') { const m = new Map(); for (const c of init.body.body) if (isFn(c)) m.set(propName(c.key), c); objects.set(d.id.name, m); }
        }
        const req = init?.type === 'CallExpression' && init.callee.name === 'require' ? stringValue(init.arguments[0]) : null;
        const reqMember = isMember(init) && isCall(unwrap(init.object)) && unwrap(init.object).callee.name === 'require' ? stringValue(unwrap(init.object).arguments[0]) : null;
        if (req) {
          if (d.id.type === 'Identifier') imports.set(d.id.name, { source: req, name: '*', cjs: true });
          if (d.id.type === 'ObjectPattern') for (const p of d.id.properties) if (p.type === 'ObjectProperty' && p.value.type === 'Identifier') imports.set(p.value.name, { source: req, name: propName(p.key) });
        }
        if (reqMember && d.id.type === 'Identifier') imports.set(d.id.name, { source: reqMember, name: memberName(init) });
        if (d.id.type === 'ObjectPattern') for (const p of d.id.properties) if (p.type === 'ObjectProperty' && p.value.type === 'Identifier') names.push(p.value.name);
      }
    }
    return names;
  };

  for (const st of program.body) {
    switch (st.type) {
      case 'ImportDeclaration':
        if (st.importKind === 'type') break;
        for (const s of st.specifiers) {
          const name = s.type === 'ImportDefaultSpecifier' ? 'default' : s.type === 'ImportNamespaceSpecifier' ? '*' : propName(s.imported);
          imports.set(s.local.name, { source: st.source.value, name });
        }
        break;
      case 'ExportNamedDeclaration':
        if (st.declaration) for (const n of declare(st.declaration)) exports.set(n, { local: n });
        for (const s of st.specifiers) {
          const name = propName(s.exported);
          exports.set(name, st.source ? { source: st.source.value, name: propName(s.local) } : { local: s.local?.name });
        }
        break;
      case 'ExportDefaultDeclaration': {
        const d = unwrap(st.declaration);
        if (d.type === 'FunctionDeclaration' || isFn(d)) { if (d.id) functions.set(d.id.name, d); exports.set('default', d); } else if (d.type === 'Identifier') exports.set('default', { local: d.name });
        else if (d.type === 'ObjectExpression') { objects.set('default', objectFns(d)); exports.set('default', { local: 'default' }); } else { const fn = fnOf(d); if (fn) exports.set('default', fn); }
        break;
      }
      case 'ExportAllDeclaration': starExports.push(st.source.value); break;
      case 'ExpressionStatement': {
        const e = st.expression;
        if (e.type !== 'AssignmentExpression' || !isMember(e.left)) break;
        const left = dotted(e.left);
        const right = unwrap(e.right);
        const m = /^(?:module\.)?exports(?:\.(\w+))?$/.exec(left);
        if (!m || left === 'module') break;
        if (m[1]) exports.set(m[1], isFn(right) ? right : right.type === 'Identifier' ? { local: right.name } : { value: right });
        else if (right.type === 'ObjectExpression') for (const [k, v] of objectFns(right)) exports.set(k, v);
        else if (isFn(right)) exports.set('default', right);
        else if (right.type === 'Identifier') exports.set('default', { local: right.name });
        break;
      }
      default: declare(st);
    }
  }
  return { program, imports, exports, functions, values, objects, starExports };
}

/** Finds the file behind an import, including "@/..." style shortcuts from tsconfig. */
export function makeResolver(project) {
  const aliases = [];
  for (const f of project.files) {
    if (!/(^|\/)(tsconfig(\.\w+)?|jsconfig)\.json$/.test(f.rel)) continue;
    try {
      const json = JSON.parse(stripJsonComments(f.text));
      const dir = path.posix.dirname(f.rel);
      const base = path.posix.join(dir, json.compilerOptions?.baseUrl || '.');
      for (const [key, targets] of Object.entries(json.compilerOptions?.paths || {})) {
        for (const t of targets) aliases.push({ dir, prefix: key.replace(/\*$/, ''), target: path.posix.join(base, t.replace(/\*$/, '')), exact: !key.endsWith('*') });
      }
    } catch { /* a broken tsconfig only means fewer resolved imports */ }
  }
  const exts = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '/index.ts', '/index.tsx', '/index.js', '/index.jsx', '/index.mjs'];
  const tryPath = (p) => {
    p = path.posix.normalize(p).replace(/^\.\//, '');
    for (const e of exts) if (project.byRel.has(p + e) && (e || /\.\w+$/.test(p))) return p + e;
    const swapped = p.replace(/\.(m|c)?js(x?)$/, '.$1ts$2');
    if (swapped !== p) for (const s of [swapped, `${swapped}x`]) if (project.byRel.has(s)) return s;
    return null;
  };
  const cache = new Map();
  return (fromRel, source) => {
    const key = `${path.posix.dirname(fromRel)}|${source}`;
    if (cache.has(key)) return cache.get(key);
    let hit = null;
    if (source.startsWith('.')) hit = tryPath(path.posix.join(path.posix.dirname(fromRel), source));
    else {
      for (const a of aliases) {
        if (a.dir !== '.' && !fromRel.startsWith(`${a.dir}/`)) continue;
        if (a.exact ? source === a.prefix : a.prefix && source.startsWith(a.prefix)) hit = tryPath(path.posix.join(a.target, source.slice(a.prefix.length)));
        if (hit) break;
      }
      if (!hit && /^(@|~|\$lib|#)\//.test(source)) {
        const rest = source.replace(/^[^/]+\//, '');
        for (const d of source.startsWith('$lib') ? ['src/lib'] : ['src', '.', 'app', 'client/src']) { hit = tryPath(path.posix.join(d, rest)); if (hit) break; }
      }
    }
    cache.set(key, hit);
    return hit;
  };
}

export function stripJsonComments(text) {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) { out += c; if (c === '\\') out += text[++i] ?? ''; else if (c === '"') inString = false; continue; }
    if (c === '"') { inString = true; out += c; continue; }
    if (c === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; out += '\n'; continue; }
    if (c === '/' && text[i + 1] === '*') { i = text.indexOf('*/', i + 2); if (i < 0) break; i++; continue; }
    out += c;
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}
