// Finds every address and server action that strangers can call, and checks what protects it.
import { dotted, hasDirective, isCall, isFn, isMember, memberName, propName, rootIdent, stringValue, unwrap, walk } from '../ast.js';

const HTTP = /^(GET|POST|PUT|PATCH|DELETE)$/;
const AUTH_NAME = /^(auth|protect|authenticate|authorize|authorise|authed|authMiddleware|passport|jwtVerify|getClaims|currentUser|getUser|getSession|getToken|getAuth|useSession|safeGetSession|lucia|clerkClient|withApiAuthRequired|withPageAuthRequired|isLoggedIn|loggedIn|bearerAuth|basicAuth|basic|jwt|timingSafeEqual|createHmac|constructEvent|constructEventAsync|verifySignature|verifyHeader|unauthorized|forbidden|checkRole|hasRole|hasPermission|can|ability|getServerSession|unstable_getServerSession|verifyIdToken|validateRequest)$/i;
const AUTH_WORDS = /(require|ensure|check|verify|validate|assert|with|is|has|get|current|authenticate|authorize|load|fetch|resolve|must|protect|only|guard)\w*(auth|session|user|admin|token|permission|role|owner|login|loggedin|signedin|signature|jwt|member|access|apikey|api_key|secret|identity|principal|viewer)/i;
const NOT_AUTH = /(ById|ByEmail|ByName|BySlug|Count|List|Agent|Name|Input|Data|Type|Prefs|Preferences|Profile|users?s|Users|Accounts|Members|Tokens|Roles|CsrfToken|Url|Uri|Icon|Avatar|Settings|Sessions|Media|Message|Checkout\w*|checkout\w*)$|createUser|updateUser|deleteUser|setUser|setToken|tokenize|countTokens|maxTokens|checkoutSession|getSessionStorage|stripe|setSession/;
const OPEN_BY_NATURE = /(log-?in|sign-?in|sign-?up|register|\/auth(\/|$)|callback|log-?out|sign-?out|forgot|reset|verify|confirm|contact|newsletter|subscri|unsubscribe|waitlist|health|ping|status|sitemap|robots|rss|feed|csrf|track|analytic|event|view|csp|feedback|lead|inquiry|enquiry|quote|demo|download|session|oauth|sso|magic|otp|2fa|invite|redirect|short|visit|log$|logs?\/client|vitals|metrics|cart|checkout|guest)/i;
const LOGIN_PATH = /(log-?in|sign-?in|sign-?up|register|forgot|reset-?password|password|otp|2fa|magic|verify-?(code|email|otp))/i;
const WEBHOOK = /(webhook|\/hooks?(\/|$)|stripe-?(event|hook)|paddle|lemonsqueezy|polar)/i;
const PRIVATE_MODEL = /(user|account|profile|order|invoice|payment|customer|client|message|chat|conversation|lead|subscription|address|booking|appointment|patient|document|file|note|token|session|secret|key|admin|employee|transaction|submission|contact|email|log|member|team|billing|ticket)s?\b/i;
const DB_CHAIN = /(prisma|(^|\.)db(\.|\(|$)|database|supabase|drizzle|knex|collection|mongo|firestore|adminDb|(^|\.)pool\.|(^|\.)sql\b|\.from\(\)|(^|\.)tx\.|dynamo|convex|ctx\.db|serviceClient|adminClient|createAdmin|createService)/i;
const WRITE = /^(insert|insertOne|insertMany|update|updateOne|updateMany|delete|deleteOne|deleteMany|del|upsert|create|createMany|createManyAndReturn|remove|destroy|save|findByIdAndUpdate|findByIdAndDelete|findOneAndUpdate|findOneAndDelete|findOneAndReplace|replaceOne|bulkWrite|bulkCreate|set|add|setDoc|addDoc|updateDoc|deleteDoc|patch|replace|increment|decrement)$/;
const READ = /^(select|findMany|findFirst|findFirstOrThrow|findUnique|findUniqueOrThrow|find|findOne|findById|findAll|findByPk|query|get|getDocs|getDoc|aggregate|groupBy|count)$/;
const PAID = /(chat\.completions\.create|responses\.create|messages\.create|completions\.create|images\.(generate|edit)|audio\.(speech|transcriptions)\.create|^generateText|^streamText|^generateObject|^streamObject|^generateImage|experimental_generateImage|generateContent(Stream)?|replicate\.run|fal\.(run|subscribe)|emails\.send|sendMail|sgMail\.send|messages\.create)$/;
const PAID_URL = /api\.(openai|anthropic|replicate|groq|together|mistral|perplexity|elevenlabs|deepseek|stability|resend|sendgrid|twilio)\.|generativelanguage\.googleapis|openrouter\.ai\/api|ai\.gateway\.lovable\.dev|fal\.run/i;
const LIMIT = /(rate_?-?limit|ratelimit|limiter|throttle|slowDown|turnstile|captcha|botid|checkBotId|arcjet|quota|credits?(Left|Remaining|Balance)?$|usageLimit|checkUsage|consumeCredit)/i;
const ADMIN_CLIENT = /(service_?role|SERVICE_KEY|supabaseAdmin|adminClient|createAdminClient|createServiceClient|serviceClient|SUPABASE_SECRET)/i;
const VERIFY_SIG = /(constructEvent|constructEventAsync|verifySignature|verifyWebhook|validateWebhook|createHmac|timingSafeEqual|webhooks\.(verify|unmarshal|constructEvent)|Webhook\(\)?\.verify|\.verify$|wh\.verify|unwrap$|validateEvent|(sessions|paymentIntents|subscriptions)\.retrieve$|receiver\.|isValidSignature|validateRequest|verifyRequest|verifyHeader|subtle\.(verify|sign)|signature)/i;
const OWNER = /^(user_?id|owner_?id|owner|author_?id|author|org_?id|organization_?id|team_?id|tenant_?id|workspace_?id|account_?id|created_?by|member_?id|customer_?id|session|user|currentUser|clerkId|clerk_?id|auth_?id|profile_?id|company_?id|seller_?id|uid|sub|me|viewer)$/i;

function nextRoutePath(rel) {
  let m = /(?:^|\/)app\/(.*?)\/?route\.[cm]?[jt]sx?$/.exec(rel);
  if (m) return `/${m[1].split('/').filter((s) => s && !/^\(.*\)$/.test(s) && !s.startsWith('@')).join('/')}`;
  m = /(?:^|\/)pages\/(api\/.*?)(?:\/index)?\.[cm]?[jt]sx?$/.exec(rel);
  if (m) return `/${m[1]}`;
  m = /(?:^|\/)src\/routes\/(.*?)\/?\+server\.[jt]s$/.exec(rel);
  if (m) return `/${m[1]}`;
  m = /(?:^|\/)server\/(api|routes)\/(.*?)(?:\.(get|post|put|patch|delete))?\.[jt]s$/.exec(rel);
  if (m) return `/${m[1] === 'api' ? 'api/' : ''}${m[2].replace(/\/?index$/, '')}`;
  m = /(?:^|\/)supabase\/functions\/([^/]+)\/index\.[jt]s$/.exec(rel);
  if (m) return `/functions/v1/${m[1]}`;
  m = /(?:^|\/)netlify\/(?:edge-)?functions\/(.*?)\.[cm]?[jt]s$/.exec(rel);
  if (m) return `/.netlify/functions/${m[1]}`;
  m = /^(api\/.*?)(?:\/index)?\.[cm]?[jt]s$/.exec(rel);
  if (m) return `/${m[1]}`;
  return null;
}

/** Marks functions that receive visitor data directly, so the flow engine knows its starting points. */
export function assignRoles(mod, project) {
  const rel = mod.file.rel;
  const roles = new Map();
  mod.roles = roles;
  const exported = (name) => {
    let e = mod.exports.get(name);
    if (e?.local) e = mod.functions.get(e.local);
    return isFn(e) ? e : null;
  };
  if (hasDirective(mod.program, 'use server')) for (const name of mod.exports.keys()) { const f = exported(name); if (f) roles.set(f, 'action'); }
  if (/(^|\/)app\/.*route\.[cm]?[jt]sx?$/.test(rel) || /\+server\.[jt]s$/.test(rel) || /src\/pages\/.*\.[jt]s$/.test(rel)) for (const name of mod.exports.keys()) if (HTTP.test(name) || name === 'ALL') { const f = exported(name); if (f) roles.set(f, 'route'); }
  if (/(^|\/)app\/.*(page|layout)\.[jt]sx?$/.test(rel) && !mod.client && project.deps.has('next')) { const f = exported('default'); if (f) roles.set(f, 'page'); }
}

export function findEntries(mod, project) {
  const rel = mod.file.rel;
  const entries = [];
  const route = nextRoutePath(rel);
  const add = (e) => entries.push({ file: rel, line: e.fn?.loc?.start.line ?? 1, guards: [], ...e, mod });

  for (const [fn, role] of mod.roles) {
    if (role === 'action') add({ kind: 'server action', method: 'POST', path: [...mod.functions].find(([, f]) => f === fn)?.[0] ?? 'action', fn });
    if (role === 'route') for (const [name, e] of mod.exports) { const f = e.local ? mod.functions.get(e.local) : e; if (f === fn) add({ kind: 'route', method: name, path: route || `/${rel}`, fn, guards: wrappers(mod, e.local) }); }
  }
  walk(mod.program, (n) => {
    if (isFn(n) && !mod.roles.has(n) && hasDirective(n, 'use server')) add({ kind: 'server action', method: 'POST', path: n.id?.name ?? 'inline action', fn: n });
    if (!isCall(n)) return;
    const name = dotted(n.callee);
    // Express, Fastify, Hono, Koa
    const m = /^([\w$.]+)\.(get|post|put|patch|delete|del|all)$/.exec(name);
    const p = m && stringValue(n.arguments[0]);
    if (m && typeof p === 'string' && /^[/*:]|^$/.test(p) && n.arguments.length > 1 && isRouter(mod, m[1])) {
      const handlers = n.arguments.slice(1);
      const last = unwrap(handlers[handlers.length - 1]);
      let fn = isFn(last) ? last : null; let owner = mod;
      const wrapped = !fn && isCall(last) ? last.arguments.map(unwrap).find(isFn) : null;
      if (wrapped) fn = wrapped;
      if (!fn && last?.type === 'Identifier') { const hit = project.flow.lookup(mod, last.name); if (hit) { fn = hit.fn; owner = hit.mod; } }
      if (!fn && isMember(last) && unwrap(last.object).type === 'Identifier') { const hit = project.flow.lookup(mod, unwrap(last.object).name, memberName(last)); if (hit) { fn = hit.fn; owner = hit.mod; } }
      // app.get('/x', makeHandler())
      if (!fn && isCall(last)) {
        const callee = unwrap(last.callee);
        const hit = callee.type === 'Identifier' ? project.flow.lookup(mod, callee.name) : isMember(callee) && unwrap(callee.object).type === 'Identifier' ? project.flow.lookup(mod, unwrap(callee.object).name, memberName(callee)) : null;
        const inner = hit && (isFn(hit.fn.body) ? hit.fn.body : hit.fn.body.body?.find?.((s) => s.type === 'ReturnStatement' && isFn(unwrap(s.argument)))?.argument);
        if (inner) { fn = unwrap(inner); owner = hit.mod; }
      }
      if (fn) entries.push({ kind: 'route', method: m[2].toUpperCase().replace('DEL', 'DELETE').replace('DELETEETE', 'DELETE'), path: p || '/', fn, mod: owner, file: rel, line: n.loc.start.line, guards: handlers.slice(0, -1).map((h) => dotted(isCall(unwrap(h)) ? unwrap(h).callee : h)).concat(wrapped ? [dotted(last.callee)] : []), router: m[1], regMod: mod });
    }
    // tRPC and next-safe-action
    if (/\.(mutation|query)$/.test(name) && /procedure/i.test(name)) {
      const fn = n.arguments.map(unwrap).find(isFn);
      if (fn) add({ kind: 'tRPC', method: name.endsWith('mutation') ? 'POST' : 'GET', path: rel.split('/').pop(), fn, line: n.loc.start.line, guards: [name.split('.')[0]], open: /public/i.test(name) });
    }
    if (/^(defineEventHandler|eventHandler|defineCachedEventHandler)$/.test(name) && route) {
      const fn = n.arguments.map(unwrap).find(isFn);
      const verb = /\.(get|post|put|patch|delete)\.[jt]s$/.exec(rel)?.[1];
      if (fn) add({ kind: 'route', method: verb ? verb.toUpperCase() : 'ALL', path: route, fn });
    }
    if (/^(Deno\.serve|serve)$/.test(name) && /supabase\/functions\//.test(rel)) {
      let fn = n.arguments.map(unwrap).find(isFn);
      if (!fn) for (const a of n.arguments) if (unwrap(a).type === 'Identifier') fn = mod.functions.get(unwrap(a).name);
      if (fn) add({ kind: 'edge function', method: 'ALL', path: route || rel, fn });
    }
  });
  if (/(^|\/)pages\/api\//.test(rel) || /^api\//.test(rel) || /netlify\/(edge-)?functions\//.test(rel)) {
    let e = mod.exports.get('default') || mod.exports.get('handler');
    if (e?.local) e = mod.functions.get(e.local);
    if (isFn(e) && !entries.some((x) => x.fn === e)) add({ kind: 'route', method: 'ALL', path: route || rel, fn: e });
  }
  if (/(^|\/)app\/routes\//.test(rel) || /\+page\.server\.[jt]s$/.test(rel)) {
    for (const name of ['action', 'loader', 'load']) { let e = mod.exports.get(name); if (e?.local) e = mod.functions.get(e.local); if (isFn(e)) add({ kind: 'route', method: name === 'action' ? 'POST' : 'GET', path: rel, fn: e }); }
    const acts = mod.objects.get('actions');
    if (acts) for (const [k, f] of acts) if (isFn(f)) add({ kind: 'route', method: 'POST', path: `${rel} (${k})`, fn: f });
  }
  return entries;
}

function wrappers(mod, local) {
  const init = local && unwrap(mod.values.get(local));
  return isCall(init) ? [dotted(init.callee)] : [];
}

function isRouter(mod, name) {
  if (/(^|\.)(app|router|server|api|fastify|route|routes|\w*Router|\w*App|\w*Routes|instance)$/.test(name)) {
    const imp = mod.imports.get(name.split('.')[0]);
    return !(imp && /axios|supertest|ky|got/.test(imp.source));
  }
  const init = unwrap(mod.values.get(name));
  return !!init && isCall(init) && /(express|Router|Hono|Fastify|fastify|Koa|Elysia)/.test(dotted(init.callee));
}

/** Everything a function does, including the helper functions it calls. */
function reach(fn, mod, flow, depth = 0, seen = new Set()) {
  const facts = { names: [], strings: [], writes: [], reads: [], paid: [], members: new Set(), idents: new Set(), nodes: [] };
  if (seen.has(fn) || depth > 5) return facts;
  seen.add(fn);
  const absorb = (f) => { for (const k of ['names', 'strings', 'writes', 'reads', 'paid', 'nodes']) facts[k].push(...f[k]); for (const m of f.members) facts.members.add(m); for (const i of f.idents) facts.idents.add(i); };
  walk(fn, (n, parents) => {
    if (n.type === 'Identifier') facts.idents.add(n.name);
    if (n.type === 'StringLiteral') facts.strings.push(n.value);
    if (n.type === 'TemplateElement') facts.strings.push(n.value.raw);
    if (isMember(n)) { const m = memberName(n); if (m) facts.members.add(`${dotted(unwrap(n.object)).split('.').pop()}.${m}`); }
    if (n.type === 'TaggedTemplateExpression' && /(^|\.)(sql|\$queryRaw|\$executeRaw)$/.test(dotted(n.tag))) {
      const text = n.quasi.quasis.map((q) => q.value.raw).join(' ');
      (/^\s*(insert|update|delete|drop|alter|truncate)/i.test(text) ? facts.writes : facts.reads).push({ node: n, name: 'sql', method: 'sql', mod, text });
    }
    if (!isCall(n)) return;
    const name = dotted(n.callee);
    const method = memberName(unwrap(n.callee)) || name;
    const statement = parents[parents.length - 1]?.type === 'ExpressionStatement' || (parents[parents.length - 1]?.type === 'AwaitExpression' && parents[parents.length - 2]?.type === 'ExpressionStatement');
    facts.names.push({ name, node: n, mod, statement });
    const root = rootIdent(n.callee)?.name || '';
    if (root && ADMIN_CLIENT.test(flow.origin(mod, root))) facts.idents.add('supabaseAdmin');
    const imported = mod.imports.get(root);
    const rootInit = dotted(mod.values.get(root) || null);
    const isModel = flow.deps.mongo && /^[A-Z]/.test(root) && imported && /model|schema|\/[A-Z]\w*$/i.test(imported.source);
    const isDb = (DB_CHAIN.test(name) || isModel || (/createClient|getFirestore|drizzle|PrismaClient/.test(rootInit)) || (/^(setDoc|addDoc|updateDoc|deleteDoc|getDocs|getDoc)$/.test(name) && /firebase/.test(imported?.source || ''))) && !/(cookies|headers|auth|storage|res|URLSearchParams|params|classList|crypto|cache|revalidate)\b(\(\))?\.\w+$/i.test(name);
    if (isDb && WRITE.test(method)) facts.writes.push({ node: n, name, method, mod });
    else if (isDb && READ.test(method)) facts.reads.push({ node: n, name, method, mod });
    if (isDb && /^(query|execute|exec|run)$/.test(method)) {
      const text = JSON.stringify(n.arguments[0] || '');
      if (/(insert into|update |delete from)/i.test(text)) facts.writes.push({ node: n, name, method, mod, text });
    }
    if (PAID.test(name) || (/^(fetch|axios(\.\w+)?)$/.test(name) && PAID_URL.test(JSON.stringify(n.arguments[0] || '')))) facts.paid.push({ node: n, name, mod });
    const callee = unwrap(n.callee);
    let hit = null;
    if (callee.type === 'Identifier') hit = flow.lookup(mod, callee.name);
    else if (isMember(callee) && unwrap(callee.object).type === 'Identifier') hit = flow.lookup(mod, unwrap(callee.object).name, memberName(callee));
    if (hit) absorb(reach(hit.fn, hit.mod, flow, depth + 1, seen));
  });
  return facts;
}

const isAuthName = (name) => {
  const parts = name.split('.').map((p) => p.replace(/\(\)$/, ''));
  const last = parts[parts.length - 1] || parts[parts.length - 2] || '';
  if (AUTH_NAME.test(last)) return !(last === 'can' && parts.length === 1) && !/^(getToken|getSession)$/.test(last) ? true : /^(getToken|getSession)$/.test(last);
  if (last === 'verify' && /(jwt|jose|token|session)/i.test(name)) return true;
  if (NOT_AUTH.test(last)) return false;
  if (AUTH_WORDS.test(last)) return true;
  return /(^|\.)auth\.(api\.)?(getUser|getSession|protect|getClaims|authenticate|validate\w*)$/.test(name);
};

function authOf(facts, entry) {
  for (const g of entry.guards) if (!/(maybe|optional|public|unauth|guest)/i.test(g) && (isAuthName(g) || /(protected|private|authed|authenticated|authorized|admin|session|user|^auth)/i.test(g))) return `${g} in front of it`;
  for (const { name, statement } of facts.names) {
    if (!isAuthName(name)) continue;
    // `await auth();` on its own line only helps when the function stops by itself (requireUser, protect, ...)
    if (statement && /(^|\.)(auth|getServerSession|getSession|getUser|currentUser|getAuth|getToken)$/.test(name)) continue;
    return name;
  }
  for (const m of facts.members) {
    if (/^(req|request|ctx|c|locals|session|context|event)\.(user|session|auth|userId|currentUser|account)$/.test(m)) return m;
    if (/^env\.\w*(CRON|ADMIN|API|INTERNAL|WEBHOOK|AUTH|SHARED|REVALIDAT\w*|SYNC|JOB)\w*(SECRET|TOKEN|KEY|PASSWORD)$/i.test(m) && comparesSecret(entry, m.slice(4))) return m;
  }
  return null;
}

function comparesSecret(entry, envName) {
  let hit = false;
  const aliases = new Set([envName]);
  for (const program of [entry.mod.program]) walk(program, (n) => { if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init && JSON.stringify(n.init).includes(`"${envName}"`)) aliases.add(n.id.name); });
  walk(entry.fn, (n) => {
    if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) { const t = JSON.stringify([n.left, n.right]); for (const a of aliases) if (t.includes(`"${a}"`)) hit = true; }
  });
  return hit;
}

/** Reads middleware.ts / proxy.ts and works out which addresses it really protects. */
export function readMiddleware(modules, project, flow) {
  for (const [rel, mods] of modules) {
    if (!/^(src\/)?(middleware|proxy)\.[jt]s$/.test(rel) && !/\/(middleware|proxy)\.[jt]s$/.test(rel)) continue;
    if (!project.deps.has('next')) continue;
    for (const mod of mods) {
      let fn = mod.exports.get('default') || mod.exports.get('middleware') || mod.exports.get('proxy');
      if (fn?.local) fn = mod.functions.get(fn.local);
      const text = mod.file.text;
      const facts = isFn(fn) ? reach(fn, mod, flow) : null;
      const usesAuth = facts ? facts.names.some((x) => isAuthName(x.name)) || [...facts.members].some((m) => /^(req|request|auth)\.(auth|user|userId)$/.test(m)) || /(cookies\.(get|has)\()/.test(text) : /withAuth|auth as middleware|next-auth\/middleware|authMiddleware/.test(text);
      if (!usesAuth) return { file: rel, covers: () => false, exists: true, auth: false };
      const patterns = [];
      walk(mod.program, (n) => {
        if (n.type === 'ObjectProperty' && propName(n.key) === 'matcher') walk(n.value, (s) => { const v = stringValue(s); if (v) { patterns.push(v); return false; } });
      });
      const matcher = patterns.map(toRegExp).filter(Boolean);
      const prot = []; const pub = [];
      walk(mod.program, (n) => {
        if (n.type === 'VariableDeclarator' && isCall(unwrap(n.init)) && dotted(unwrap(n.init).callee) === 'createRouteMatcher') {
          const list = []; walk(n.init, (s) => { const v = stringValue(s); if (v) { list.push(toRegExp(v)); return false; } });
          (/public|open|ignored|guest/i.test(n.id.name || '') ? pub : prot).push(...list.filter(Boolean));
        }
        if (n.type === 'VariableDeclarator' && /protect|private|secure/i.test(n.id.name || '') && unwrap(n.init)?.type === 'ArrayExpression') for (const e of unwrap(n.init).elements) { const v = stringValue(e); if (v) prot.push(toRegExp(`${v}(.*)`)); }
        if (isCall(n) && /pathname\.startsWith$/.test(dotted(n.callee))) { const v = stringValue(n.arguments[0]); if (v) (/!\s*[\w.]*pathname\.startsWith\(\s*["'`]$/.test(text.slice(Math.max(0, n.arguments[0].start - 60), n.arguments[0].start + 1)) ? pub : prot).push(toRegExp(`${v}(.*)`)); }
      });
      const clerkOnly = /clerkMiddleware\(\s*\)/.test(text);
      return {
        file: rel, exists: true, auth: true,
        covers(p) {
          if (clerkOnly) return false;
          p = p.replace(/\[\.{3}\w+\]|\[\[\.{3}\w+\]\]/g, 'x/y').replace(/\[\w+\]/g, 'x');
          if (matcher.length && !matcher.some((re) => re.test(p))) return false;
          if (pub.some((re) => re?.test(p))) return false;
          if (prot.length) return prot.some((re) => re?.test(p));
          return true;
        },
      };
    }
  }
  return { exists: false, auth: false, covers: () => false };
}

function toRegExp(pattern) {
  try {
    const body = pattern.replace(/\/:\w+\*/g, '(?:/.*)?').replace(/\/:\w+\+/g, '/.+').replace(/:\w+/g, '[^/]+');
    return new RegExp(`^${body}/?$`);
  } catch { return null; }
}

/** Express: `app.use(requireAuth)` or `app.use('/admin', requireAuth, adminRouter)`. */
function mountedAuth(modules, project) {
  const files = new Set();
  const inFile = new Map();
  let everywhere = false;
  for (const mods of modules.values()) for (const mod of mods) {
    walk(mod.program, (n) => {
      if (!isCall(n) || !/\.use$/.test(dotted(n.callee)) || !isRouter(mod, dotted(unwrap(n.callee).object))) return;
      const names = n.arguments.map((a) => dotted(isCall(unwrap(a)) && !/^require$/.test(dotted(unwrap(a).callee)) ? unwrap(a).callee : a));
      if (!names.some((x) => isAuthName(x))) return;
      const p = stringValue(n.arguments[0]);
      const routers = n.arguments.map(unwrap).filter((a) => a.type === 'Identifier' && !isAuthName(a.name));
      const router = dotted(unwrap(n.callee).object);
      for (const r of routers) { const imp = mod.imports.get(r.name); const rel = imp && project.resolve(mod.file.rel, imp.source); if (rel) files.add(rel); }
      if (!routers.length) {
        inFile.set(mod.file.rel, [...(inFile.get(mod.file.rel) || []), { line: n.loc.start.line, prefix: p || '', router }]);
        if (!p && /^(app|server)$/.test(router)) everywhere = everywhere || { file: mod.file.rel, line: n.loc.start.line };
      }
    });
  }
  return { files, inFile, everywhere };
}

export function checkEntries({ entries, modules, project, flow, report }) {
  const middleware = readMiddleware(modules, project, flow);
  const mounted = mountedAuth(modules, project);
  const map = [];
  const globalLimit = [...modules.values()].flat().some((m) => m.file.text.match(/\.use\([^)]*(rateLimit|limiter|slowDown)/i)) || (middleware.exists && LIMIT.test(project.byRel.get(middleware.file)?.text || ''));

  for (const e of entries) {
    const facts = reach(e.fn, e.mod, flow);
    const limited = globalLimit || facts.names.some((x) => LIMIT.test(x.name)) || [...facts.idents].some((i) => LIMIT.test(i)) || e.guards.some((g) => LIMIT.test(g));
    let auth = authOf(facts, e);
    if (!auth && mounted.files.has(e.file)) auth = 'a login check where the router is attached';
    if (!auth) for (const u of mounted.inFile.get(e.file) || []) if (u.line < e.line && e.path.startsWith(u.prefix.replace(/\/\*?$/, '')) && u.router === e.router) auth = 'a login check earlier in this file';
    if (!auth && mounted.everywhere && mounted.everywhere.file !== e.file) auth = 'a login check for the whole app';
    const viaMiddleware = !auth && e.kind !== 'server action' && middleware.auth && middleware.covers(e.path);
    const label = `${e.method} ${e.path}`;
    const text = e.mod.file.text.slice(e.fn.start, e.fn.end);
    const signed = facts.names.some((x) => VERIFY_SIG.test(x.name)) || facts.strings.some((s) => /signature|svix-id/i.test(s) && !/invalid/i.test(s));
    const paymentEvent = facts.strings.some((s) => /^(checkout\.session\.|invoice\.|payment_intent\.|customer\.subscription\.|charge\.|subscription_(created|updated)|order_created|transaction\.completed)/.test(s));
    const isWebhook = (WEBHOOK.test(e.path) || paymentEvent) && e.kind !== 'server action' && !/^(GET)$/.test(e.method);
    const isCron = /(^|\/)(cron|jobs?|scheduled)(\/|$|-)/i.test(e.path);
    const admin = ADMIN_CLIENT.test([...facts.idents].join(' ')) || facts.names.some((x) => ADMIN_CLIENT.test(x.name));
    const cookieLogin = LOGIN_PATH.test(e.path);
    const writes = facts.writes.filter((w) => !/^(add|set|get|replace)$/.test(w.method) || /(firestore|collection|doc|adminDb)/i.test(w.name));
    const validated = facts.names.some((x) => /\.(safeParse|parse|parseAsync|safeParseAsync|validate|validateAsync)$/.test(x.name) && !/^(JSON|Date|path|url|qs)\./.test(x.name)) || e.guards.some((g) => /valid|schema/i.test(g));

    map.push({ kind: e.kind, method: e.method, path: e.path, file: e.file, line: e.line, auth: auth || (viaMiddleware ? 'middleware only' : signed && isWebhook ? 'signature' : null), limited, validated, writes: writes.length, reads: facts.reads.length, paid: facts.paid.length > 0, admin });

    const at = { file: e.file, line: e.line };
    if (isWebhook) {
      if (!signed && !auth && (paymentEvent || writes.length)) report('unsigned-webhook', { ...at, severity: paymentEvent ? 'critical' : 'high', detail: `${label} uses the message without checking a signature.` });
      continue;
    }
    if (isCron && !auth && !signed) {
      if (writes.length || facts.paid.length) report('open-cron', { ...at, detail: `${label} has no secret check.` });
      continue;
    }

    const byNature = OPEN_BY_NATURE.test(e.kind === 'server action' ? e.path.replace(/([a-z])([A-Z])/g, '$1-$2') : e.path);
    if (!auth && !signed) {
      const changing = writes.filter((w) => !/^(insert|create|add|addDoc|insertOne|save)$/.test(w.method) || !byNature);
      const privateRead = facts.reads.find((r) => PRIVATE_MODEL.test(tableOf(r)));
      const readFinding = !writes.length && privateRead && !byNature && !scopedByToken(facts) && !/^(count)$/.test(privateRead.method);
      const active = changing.length && !(byNature && LOGIN_PATH.test(e.path));
      if (active || readFinding) {
        const byToken = scopedByToken(facts); // a secret link, such as an invitation
        const what = active ? `changes data (${describe(changing[0])})` : `returns data from "${tableOf(privateRead)}"`;
        if (viaMiddleware) report('middleware-only-auth', { ...at, detail: `${label} ${what}.` });
        else if (usesUserClient(e, facts) && !admin) { /* Supabase with the visitor's own login: the database rules decide */ } else report(admin ? 'missing-auth-admin-client' : 'missing-auth', { ...at, confidence: active && !byToken ? 'likely' : 'possible', severity: byToken ? 'medium' : admin ? 'critical' : active ? 'high' : 'medium', detail: `${label} ${what}, and no login check was found in it or in the functions it calls.${e.kind === 'server action' ? ' Server actions are public addresses, even when only one of your own pages uses them.' : ''}` });
      }
    }

    if (facts.paid.length && !limited) {
      const email = /send|resend|mail/i.test(facts.paid[0].name);
      if (!auth && !viaMiddleware) report('open-paid-endpoint', { ...at, severity: email ? 'medium' : 'high', detail: `${label} calls ${facts.paid[0].name === 'fetch' ? 'a paid API' : facts.paid[0].name}.` });
      else if (!email) report('no-rate-limit', { ...at, detail: `${label} calls a paid AI service, and one user can call it as often as they like.`, severity: 'low' });
    }
    if (cookieLogin && !limited && /^(POST|ALL)$/.test(e.method) && facts.names.some((x) => /(compare|compareSync|verifyPassword|argon2\.verify|createHash|findUnique|findOne|findFirst)$/.test(x.name)) && !facts.names.some((x) => /auth\.(signInWithPassword|signUp)/.test(x.name))) {
      report('no-rate-limit', { ...at, detail: `${label} checks logins without a limit on attempts.` });
    }
    if (e.method === 'GET' && writes.length && !isCron && !byNature && e.kind === 'route' && writes.some((w) => /^(delete|remove|destroy|deleteOne|deleteMany|update|updateOne)$/.test(w.method)) && !/increment|view|count|lastSeen|last_seen|accessed/i.test(text)) report('get-changes-data', { ...at, detail: `${label} runs ${describe(writes[0])}.` });

    if (auth && !/^(env\.|a login check for)/.test(auth)) ownership(e, facts, admin, report);
  }
  return { map, middleware };
}

const describe = (w) => (w.name === 'sql' ? w.text.trim().split(/\s+/).slice(0, 3).join(' ') : `${w.name.replace(/\(\)/g, '').split('.').slice(-3).join('.')}`);

function tableOf(op) {
  if (op.text) return /(?:from|into|update)\s+["'`]?([\w.]+)/i.exec(op.text)?.[1] || '';
  let table = '';
  walk(op.node, (n) => { if (isCall(n) && /^(from|collection|table)$/.test(memberName(unwrap(n.callee)) || dotted(n.callee))) { const a = unwrap(n.arguments[0]); table = table || stringValue(a) || (a?.type === 'Identifier' ? a.name : ''); } });
  return table || op.name.replace(/\(\)/g, '').split('.').slice(-2)[0] || '';
}

const scopedByToken = (facts) => [...facts.idents].some((i) => /^(token|slug|shareId|publicId|shareToken|inviteCode|code)$/i.test(i));

/** Supabase clients made from the visitor's cookies or Authorization header follow the database rules. */
function usesUserClient(e, facts) {
  if (!facts.names.some((x) => /supabase/i.test(x.name) || /\.from\(\)\./.test(x.name))) return false;
  if (facts.names.some((x) => /prisma|drizzle|mongoose|knex/i.test(x.name))) return false;
  return /@supabase\/ssr|auth-helpers|createServerClient|createRouteHandlerClient|createServerActionClient|createServerComponentClient|supabase\/server|Authorization/.test(e.mod.file.text) || [...facts.idents].some((i) => /^(createServerClient|createRouteHandlerClient|createServerActionClient|createServerComponentClient)$/.test(i));
}

/** Logged in, but is it *their* record? */
function ownership(e, facts, admin, report) {
  if (/(admin|role|staff|permission|superuser|moderator|owner|authorize|hasAccess|canAccess|canEdit|ability)/i.test([...facts.idents].filter((i) => !ADMIN_CLIENT.test(i) && !/^(sb|supabase|db)\w*admin\w*$/i.test(i)).join(' ')) || facts.strings.some((s) => /^(admin|owner|superadmin|staff|moderator)$/i.test(s))) return;
  if (e.guards.some((g) => /admin|role|permission/i.test(g))) return;
  const ops = [...facts.writes, ...facts.reads].filter((o) => /^(match|update|delete|updateMany|deleteMany|findUnique|findFirst|findUniqueOrThrow|findById|findByIdAndUpdate|findByIdAndDelete|findOne|findOneAndUpdate|deleteOne|updateOne|select|destroy|findByPk)$/.test(o.method));
  for (const op of ops) {
    if (/\.from\(\)/.test(op.name) && !admin && !/^(db|tx)\./.test(op.name)) continue; // normal Supabase client: row level security decides
    const stmt = enclosingStatement(e.fn, op.node) || enclosingStatement(op.mod.program, op.node) || op.node;
    let byId = false; let owned = false;
    walk(stmt, (n) => {
      const names = [];
      if (n.type === 'ObjectProperty') names.push(propName(n.key));
      if (n.type === 'Identifier') names.push(n.name);
      if (n.type === 'StringLiteral') names.push(n.value);
      if (names.some((x) => x && OWNER.test(x))) owned = true;
      if (n.type === 'ObjectProperty' && /^(id|_id|slug|uuid)$/.test(propName(n.key) || '')) byId = true;
      if (isCall(n) && /^(eq|findById|findByIdAndUpdate|findByIdAndDelete|findByPk)$/.test(memberName(unwrap(n.callee)) || dotted(n.callee))) byId = true;
    });
    if (!byId || owned) continue;
    if (!usesVisitorId(e, stmt)) continue;
    if (comparesOwner(e.fn) || (op.mod !== e.mod && comparesOwner(op.mod.program))) continue;
    if (!PRIVATE_MODEL.test(tableOf(op)) && facts.writes.every((w) => w !== op)) continue;
    report('idor', { file: op.mod.file.rel, line: op.node.loc.start.line, severity: facts.writes.includes(op) ? 'high' : 'medium', confidence: 'possible', detail: `${e.method} ${e.path} checks that someone is logged in, but ${describe(op)} does not check that the record is theirs.` });
    return;
  }
}

function enclosingStatement(root, target) {
  let best = null;
  walk(root, (n) => {
    if (n.start > target.start || n.end < target.end) return false;
    if (/Statement$|VariableDeclaration$/.test(n.type) && n.type !== 'BlockStatement' && !/^(If|Try|For|While|Switch)/.test(n.type)) best = n;
  });
  return best;
}

function usesVisitorId(e, stmt) {
  const ids = new Set();
  walk(e.fn, (n) => {
    if (n.type === 'VariableDeclarator' && /(params|body|query|searchParams|formData|json\(|input|req\.|nextUrl)/.test(e.mod.file.text.slice(n.init?.start ?? 0, n.init?.end ?? 0))) walk(n.id, (x) => { if (x.type === 'Identifier') ids.add(x.name); });
  });
  for (const p of e.fn.params) walk(p, (x) => { if (x.type === 'Identifier') ids.add(x.name); });
  let hit = false;
  walk(stmt, (n) => { if (n.type === 'Identifier' && ids.has(n.name)) hit = true; if (isMember(n) && /(^|\.)(params|body|query|input)(\.|$)/.test(dotted(n))) hit = true; });
  return hit;
}

function comparesOwner(root) {
  let hit = false;
  walk(root, (n) => {
    if (n.type !== 'BinaryExpression' || !/^[!=]==?$/.test(n.operator)) return;
    for (const [a, b] of [[n.left, n.right], [n.right, n.left]]) {
      const la = dotted(a).split('.').pop(); const other = unwrap(b);
      if (OWNER.test(la) && other && !/Literal$/.test(other.type) && !(other.type === 'Identifier' && other.name === 'undefined')) hit = true;
    }
  });
  return hit;
}
