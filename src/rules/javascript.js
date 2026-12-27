// Mistakes that are visible in one place and need no tracing.
import { children, dotted, getProp, isCall, isFn, isMember, memberName, propName, stringValue, unwrap, walk } from '../ast.js';
import { isTestFile } from '../files.js';

const SESSION_COOKIE = /(session|token|auth|jwt|sid|access|refresh|login|user_?id)/i;
const AI_HOST = /https:\/\/(api\.(openai|anthropic|replicate|groq|mistral|deepseek|together|perplexity|elevenlabs|x|resend|sendgrid|stripe|twilio)\.(com|ai|xyz)|openrouter\.ai\/api|generativelanguage\.googleapis\.com)/;

export function checkJavascript(mod, project, report) {
  const rel = mod.file.rel;
  const test = isTestFile(rel);
  const script = /(^|\/)(scripts?|tools?|bin|migrations?|seeds?)(\/|\.)/i.test(rel) || /\.config\.[cm]?[jt]s$/.test(rel);
  const R = (rule, n, extra = {}) => report(rule, { file: rel, line: n.loc?.start.line ?? 1, client: mod.client, ...extra });
  if (test) return;
  const src = mod.file.text;
  const text = (n) => src.slice(n.start, n.end);
  const serverRoute = mod.roles.size > 0 || /(^|\/)(api|server)\//.test(rel);

  if (mod.client) for (const [, imp] of mod.imports) if (/^(openai|@anthropic-ai\/sdk|groq-sdk)$/.test(imp.source) && !/dangerouslyAllowBrowser/.test(src) && /new (OpenAI|Anthropic|Groq)\(/.test(src)) { report('ai-key-in-browser', { file: rel, line: 1, client: true, detail: `${imp.source} is used in browser code.` }); break; }

  walk(mod.program, (n, parents) => {
    const parent = parents[parents.length - 1];
    if (n.type === 'ObjectProperty') {
      const key = propName(n.key);
      const v = unwrap(n.value);
      const yes = v?.type === 'BooleanLiteral' && v.value;
      const no = v?.type === 'BooleanLiteral' && !v.value;
      if (key === 'dangerouslyAllowBrowser' && yes) R('ai-key-in-browser', n, { detail: 'dangerouslyAllowBrowser is on, so the key is sent to every visitor.', confidence: 'confirmed' });
      if (key === 'rejectUnauthorized' && no) R('tls-off', n, { detail: 'rejectUnauthorized is false.', severity: script ? 'medium' : 'high' });
      if (key === 'productionBrowserSourceMaps' && yes) R('source-maps', n);
      if (key === 'sourcemap' && yes && /vite\.config/.test(rel)) R('source-maps', n);
      if (key === 'dangerouslyAllowSVG' && yes && !/contentSecurityPolicy/.test(src)) R('image-proxy-open', n, { severity: 'low', detail: 'SVG images are passed through without a content security policy, and SVG files can hold scripts.' });
      if (key === 'hostname' && /^\*\*?$/.test(stringValue(v) || '') && /next\.config/.test(rel)) R('image-proxy-open', n, { detail: 'The image setting allows every host name.' });
      if (key === 'allowedOrigins' && v?.type === 'ArrayExpression' && v.elements.some((e) => /^\*(\.\*)?$/.test(stringValue(e) || ''))) R('csrf-off', n, { detail: 'Server actions accept calls from every website.' });
      if (key === 'checkOrigin' && no) R('csrf-off', n, { detail: 'The origin check is switched off.' });
      if (key === 'envPrefix' && (stringValue(v) === '' || (v?.type === 'ArrayExpression' && v.elements.some((e) => stringValue(e) === '')))) R('secret-in-browser', n, { detail: 'An empty envPrefix copies every environment variable into the website.' });
      if (key === 'ignoreExpiration' && yes) R('jwt-not-verified', n, { severity: 'medium', detail: 'Expired logins are still accepted.' });
      if (/^(algorithms?|alg)$/.test(key || '') && /["'`]none["'`]/i.test(text(n))) R('jwt-not-verified', n, { detail: 'The "none" algorithm accepts tokens without a signature.' });
      if (/^process\.env(\.\w+)?$/.test(key || '') && /vite\.config|webpack/.test(rel) && dotted(v) === 'process.env') R('secret-in-browser', n, { detail: 'The whole process.env is copied into the website.' });
      if (key === 'env' && /next\.config/.test(rel) && v?.type === 'ObjectExpression') for (const p of v.properties) if (/(SECRET|SERVICE_?ROLE|PASSWORD|PRIVATE|API_?KEY|TOKEN|DATABASE_URL)/.test(propName(p.key) || '') && !/(PUBLIC|PUBLISHABLE|ANON)/.test(propName(p.key))) R('secret-in-browser', p, { detail: `Everything under "env" in next.config is copied into the website, including ${propName(p.key)}.` });
    }
    if (n.type === 'AssignmentExpression' && /NODE_TLS_REJECT_UNAUTHORIZED/.test(text(n.left))) R('tls-off', n, { detail: 'NODE_TLS_REJECT_UNAUTHORIZED is switched off for the whole app.' });

    // process.env.JWT_SECRET || 'secret'
    if (n.type === 'LogicalExpression' && /^(\|\||\?\?)$/.test(n.operator) && stringValue(n.right)?.length > 0) {
      const env = /(?:process\.env|import\.meta\.env|env)[.[]["']?(\w*(?:JWT|SESSION|AUTH|COOKIE|NEXTAUTH|TOKEN|ENCRYPT\w*|SIGNING)\w*(?:SECRET|KEY)|\w*SECRET(?:_KEY)?)\b/i.exec(text(n.left));
      if (env && !/(CLIENT_ID|PUBLIC)/i.test(env[1])) R('weak-signing-secret', n, { detail: `${env[1]} falls back to a value written in the code.`, confidence: 'confirmed', secret: stringValue(n.right) });
    }

    // if (password === 'letmein')
    if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
      for (const [a, b] of [[n.left, n.right], [n.right, n.left]]) {
        const s = stringValue(b);
        const nm = dotted(a).split('.').pop();
        if (s && s.length >= 4 && /^(\w*password|passcode|pin|accessCode|adminKey|secretCode|adminPassword|pass|pwd)$/i.test(nm) && !/^(password|text|string|undefined|object|function|number|hidden)$/i.test(s)) R(mod.client ? 'password-in-browser' : 'secret-in-code', n, { detail: `The value of "${nm}" is compared with a fixed password.`, secret: s, confidence: mod.client ? 'confirmed' : 'likely' });
      }
      const [l, r] = [dotted(n.left), dotted(n.right)];
      const pw = /(^|\.)(password|passwordHash|password_hash|hashedPassword)$/;
      if (!mod.client && pw.test(l) && pw.test(r) && l !== r && /(user|account|row|record|member|admin|found|existing)\w*\.(password|password_hash|passwordHash)$/i.test(`${l} ${r}`.split(' ').find((x) => /(user|account|row|record|member|admin|found|existing)/i.test(x)) || '')) R('weak-password-storage', n, { detail: 'The typed password is compared directly with the saved one, so passwords are stored as plain text.' });
    }

    // Admin checks that live in the browser
    if (isCall(n) && /^(window\.)?(localStorage|sessionStorage)\.getItem$/.test(dotted(n.callee))) {
      const k = stringValue(n.arguments[0]) || '';
      if (/(is_?admin|role|is_?pro|is_?premium|has_?paid|is_?subscribed|plan|is_?auth\w*|logged_?in|unlocked)/i.test(k) && !/(theme|scroll|floor)/i.test(k)) R('client-side-gate', n, { severity: /admin|role|auth|logged/i.test(k) ? 'high' : 'medium', confidence: 'likely', detail: `The app trusts "${k}" from browser storage, which every visitor can edit.` });
    }
    if (isCall(n) && /^(window\.)?(localStorage|sessionStorage)\.setItem$/.test(dotted(n.callee))) {
      const k = stringValue(n.arguments[0]) || '';
      if (/(token|jwt|access_?token|auth|password|api_?key|secret)/i.test(k) && !/(theme|csrf_?hint|redirect|return|push|fcm|device|expir|author)/i.test(k)) R('token-in-localstorage', n, { severity: /password|secret/i.test(k) ? 'medium' : 'low', detail: `"${k}" is saved in browser storage.` });
    }

    if (isMember(n) && /^(user_metadata|unsafeMetadata|raw_user_meta_data)$/.test(memberName(unwrap(n.object)) || '') && /^(role|roles|is_?admin|admin|plan|tier|credits|permissions?|subscription|is_?pro|is_?premium)$/i.test(memberName(n) || '') && parent?.type !== 'AssignmentExpression') R('editable-role', n, { detail: `${memberName(unwrap(n.object))}.${memberName(n)} can be changed by the user.`, severity: mod.client ? 'medium' : 'high' });

    if (!isCall(n)) return;
    const name = dotted(n.callee);
    const method = memberName(unwrap(n.callee));
    const arg = unwrap(n.arguments[0]);
    const all = text(n);

    if (mod.client && /^(fetch|axios(\.\w+)?|\$fetch|ky(\.\w+)?)$/.test(name) && arg && AI_HOST.test(text(arg)) && /(authorization|x-api-key|key=|apikey|bearer)/i.test(all)) R('ai-key-in-browser', n, { detail: `Browser code sends a key to ${AI_HOST.exec(text(arg))[1].split('/')[0]}.` });

    // Supabase login on the server
    if (!mod.client && /(^|\.)auth\.getSession$/.test(name) && /supabase/i.test(src) && !/auth\.(getUser|getClaims)\(/.test(src) && !script) R('unverified-session', n);
    if (/service_?role|SERVICE_KEY|SUPABASE_SECRET/i.test(all) && /createClient$/.test(name) && mod.client) R('secret-in-browser', n, { detail: 'The Supabase admin key is used in browser code.', confidence: 'likely' });

    // Login tokens
    if (/^(jwt\.decode|jwtDecode|jwt_decode|decodeJwt|jose\.decodeJwt)$/.test(name) && !mod.client && !/(jwt\.verify|jwtVerify|getUser\(|verifyIdToken)/.test(src)) R('jwt-not-verified', n, { confidence: 'likely', severity: 'high', detail: `${name} reads the token without checking the signature.` });
    if (/^(jwt|jsonwebtoken)\.(sign|verify)$/.test(name) && stringValue(n.arguments[1])) R('secret-in-code', n, { detail: 'The login signing secret is written in the code.', secret: stringValue(n.arguments[1]), confidence: 'confirmed' });

    // Passwords
    const pwArg = (list) => list.some((a) => /pass(word|wd)?\b/i.test(text(a)));
    if (method === 'update' && /createHash\(\)/.test(name) && pwArg(n.arguments)) R('weak-password-storage', n, { detail: 'Passwords are hashed with a fast function that was not made for passwords.' });
    if (/^(md5|sha1|sha256|CryptoJS\.(MD5|SHA1|SHA256))$/.test(name) && pwArg(n.arguments)) R('weak-password-storage', n, { detail: `Passwords are hashed with ${name}, which can be cracked quickly.` });
    if (/bcrypt\w*\.(hash|hashSync|genSalt|genSaltSync)$/.test(name)) { const c = unwrap(n.arguments[/genSalt/.test(name) ? 0 : 1]); if (c?.type === 'NumericLiteral' && c.value < 10) R('weak-password-storage', n, { severity: 'medium', detail: `bcrypt cost is ${c.value}. Use 10 or more.` }); }

    // Guessable codes
    if (name === 'Math.random' && !script) {
      const holder = [...parents].reverse().find((p) => /^(VariableDeclarator|AssignmentExpression|ObjectProperty|FunctionDeclaration|ReturnStatement)$/.test(p.type));
      const fnName = [...parents].reverse().map((p) => (p.type === 'FunctionDeclaration' ? p.id?.name : p.type === 'VariableDeclarator' && isFn(unwrap(p.init)) ? p.id.name : null)).find(Boolean) || '';
      const label = holder?.type === 'VariableDeclarator' ? holder.id.name : holder?.type === 'AssignmentExpression' ? dotted(holder.left) : holder?.type === 'ObjectProperty' ? propName(holder.key) : '';
      const word = /(token|secret|otp|passcode|password|api_?key|reset|verification|verify|invite_?code|session_?id|salt|nonce|coupon|voucher|license)/i;
      const pin = /(^|[a-z_])(code|pin)$/i; const notPin = /(color|colour|country|zip|post|error|status|qr|bar|lang|source|time)_?code$/i;
      if (!word.test(label || '') && !word.test(fnName) && [label, fnName].some((x) => x && pin.test(x) && !notPin.test(x))) R('predictable-token', n, { severity: /(reset|verif|otp|login|auth|password|2fa)/i.test(`${rel} ${src}`) ? 'high' : 'medium', detail: `"${pin.test(label || '') ? label : fnName}" is made with Math.random().` });
      else if (word.test(label || '') || (word.test(fnName) && /^(gen|create|make|get|build|random)/i.test(fnName))) R('predictable-token', n, { severity: mod.client ? 'medium' : 'high', detail: `"${word.test(label || '') ? label : fnName}" is made with Math.random().` });
    }

    // Cookies
    if (/(cookies\(\)|cookies|cookieStore|res|response|c|reply|cookie|Cookies)(\.cookies)?\.(set|cookie|setCookie)$/.test(name) || /^(setCookie|setCookies)$/.test(name)) {
      const args = n.arguments.map(unwrap);
      const key = args.map(stringValue).find((s) => s) || (args[0]?.type === 'ObjectExpression' ? stringValue(getProp(args[0], 'name')) : null);
      const value = args.find((a) => a && a.type !== 'ObjectExpression' && stringValue(a) === null);
      const opts = args.filter((a) => a?.type === 'ObjectExpression').pop();
      const known = opts && !opts.properties.some((p) => p.type === 'SpreadElement');
      const lastIsVar = args[args.length - 1]?.type === 'Identifier' && args.length >= 3;
      if (key && SESSION_COOKIE.test(key) && !/(csrf|xsrf|theme|consent|locale|sidebar)/i.test(key) && !lastIsVar && !(stringValue(args[1]) === '') && (value || opts)) {
        const missing = [];
        const on = (p) => { const v = opts && unwrap(getProp(opts, p)); return v && !(v.type === 'BooleanLiteral' && !v.value); };
        if (!on('httpOnly') && !on('httponly')) missing.push('httpOnly');
        if (!on('secure')) missing.push('secure');
        const clears = opts && (/maxAge:\s*0\b/.test(text(opts)) || /new Date\(0\)/.test(text(opts)));
        if (missing.length && (known || !opts) && !clears) R('insecure-cookie', n, { severity: missing.includes('httpOnly') ? 'medium' : 'low', detail: `Cookie "${key}" is missing ${missing.join(' and ')}.` });
      }
    }

    // CORS
    if (name === 'cors') {
      const origin = arg && unwrap(getProp(arg, 'origin'));
      const cred = arg && unwrap(getProp(arg, 'credentials'));
      const credOn = cred?.type === 'BooleanLiteral' && cred.value;
      const reflect = origin?.type === 'BooleanLiteral' && origin.value;
      const always = isFn(origin) && /callback\(\s*null\s*,\s*true\s*\)|cb\(\s*null\s*,\s*true\s*\)/.test(text(origin)) && !/(includes|indexOf|test|has|===)/.test(text(origin));
      if ((reflect || always) && credOn) R('cors-open', n, { detail: 'Every origin is accepted together with cookies.', confidence: 'confirmed' });
      else if ((!arg || reflect || always || stringValue(origin) === '*') && !credOn && /passport|express-session|cookie-session|cookieParser/.test(src)) R('cors-open', n, { severity: 'low', confidence: 'possible', detail: 'The API answers requests from every website.' });
    }
    if (/^(res|response|headers|c|reply)\.(set|setHeader|header|append)$/.test(name) && /^access-control-allow-origin$/i.test(stringValue(arg) || '') && /(headers\.(origin|get\(["']origin)|\borigin\b)/i.test(text(n.arguments[1] || n)) && !/(includes|allowed|ALLOWED|whitelist)/.test(src) && /allow-credentials/i.test(src)) R('cors-open', n, { detail: 'The caller\'s own origin is sent back as allowed, together with cookies.' });

    // process.env sent to visitors
    if (/^(res|NextResponse|Response|c|reply)(\.\w+\(\))*\.(json|send)$/.test(name) && n.arguments.some((a) => containsWholeEnv(a))) R('env-dump', n, { confidence: 'confirmed' });

    // Error details
    if (!mod.client && serverRoute && /^(res|NextResponse|Response|c|reply)(\.\w+\(\))*\.(json|send)$/.test(name) && /\b(err|error|e|ex)\.stack\b/.test(all)) R('error-leak', n, { severity: 'medium', detail: 'The full error trace is sent to the visitor.' });

    // Uploads
    if (/\.storage\.from\(\)\.upload$|(^|\.)(writeFile|writeFileSync|put|putObject)$/.test(name) && serverRoute && !mod.client && /formData\(\)/.test(src) && !/(\.size\b|\.type\b|mimetype|contentType\s*[!=]|fileFilter|maxSize|MAX_)/.test(src)) R('unsafe-upload', n);
    if (name === 'multer' && !/fileFilter|limits/.test(all)) R('unsafe-upload', n, { detail: 'multer accepts every file type and size.' });

    if (/^(serialize|nodeSerialize|node_serialize)\.unserialize$/.test(name) && /node-serialize/.test(src)) R('unsafe-deserialization', n);
    if (/(^|\.)(parseXml|parseXmlString|parseXmlAsync)$/.test(name) && /noent\s*:\s*true/.test(all)) R('xxe', n);
  });

  if (/\b(debug|test|env)\b[^/]*\/route\.[jt]s$/.test(rel) && /process\.env\b(?!\.)/.test(src) && !/NODE_ENV/.test(src)) report('env-dump', { file: rel, line: src.slice(0, src.search(/process\.env\b(?!\.)/)).split('\n').length, confidence: 'likely' });
}

function containsWholeEnv(node) {
  let hit = false;
  const visit = (n, parent) => {
    if (!n || hit) return;
    if (isMember(n) && dotted(n) === 'process.env' && !(isMember(parent) && parent.object === n)) { hit = true; return; }
    for (const c of children(n)) visit(c, n);
  };
  visit(unwrap(node), null);
  return hit;
}
