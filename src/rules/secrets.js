import { isExampleFile, isLockfile, isTestFile, lineAt } from '../files.js';

// [name, pattern, severity]. Patterns follow the formats the providers publish.
const KEYS = [
  ['Stripe live secret key', /\b[sr]k_live_[A-Za-z0-9]{16,}/g, 'critical'],
  ['Stripe test secret key', /\b[sr]k_test_[A-Za-z0-9]{16,}/g, 'medium'],
  ['Stripe webhook secret', /\bwhsec_[A-Za-z0-9+/=]{20,}/g, 'high'],
  ['OpenAI key', /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}/g, 'critical'],
  ['Anthropic key', /\bsk-ant-(?:api|admin|oat)\d\d-[A-Za-z0-9_-]{20,}/g, 'critical'],
  ['OpenRouter key', /\bsk-or-v1-[a-f0-9]{40,}/g, 'critical'],
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z2-7]{16}\b/g, 'critical'],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})/g, 'critical'],
  ['GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}/g, 'critical'],
  ['Supabase secret key', /\bsb_secret_[A-Za-z0-9_-]{20,}/g, 'critical'],
  ['Supabase access token', /\bsbp_[a-f0-9]{40}\b/g, 'critical'],
  ['Google API key', /\bAIza[A-Za-z0-9_-]{35}\b/g, 'medium'],
  ['Google OAuth secret', /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, 'critical'],
  ['Slack token', /\bxox[abeoprs]-[A-Za-z0-9-]{20,}/g, 'critical'],
  ['Slack webhook', /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g, 'medium'],
  ['Discord webhook', /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,}/g, 'medium'],
  ['Discord bot token', /\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,}\b/g, 'critical'],
  ['Telegram bot token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, 'critical'],
  ['SendGrid key', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, 'critical'],
  ['Resend key', /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b/g, 'critical'],
  ['Mailgun key', /\bkey-[a-f0-9]{32}\b/g, 'critical'],
  ['Twilio key', /\bSK[a-f0-9]{32}\b/g, 'high'],
  ['Shopify token', /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, 'critical'],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/g, 'critical'],
  ['Hugging Face token', /\bhf_[A-Za-z0-9]{34,}\b/g, 'critical'],
  ['Replicate token', /\br8_[A-Za-z0-9]{37,}\b/g, 'critical'],
  ['Groq key', /\bgsk_[A-Za-z0-9]{50,}\b/g, 'critical'],
  ['xAI key', /\bxai-[A-Za-z0-9]{70,}\b/g, 'critical'],
  ['Perplexity key', /\bpplx-[A-Za-z0-9]{40,}\b/g, 'critical'],
  ['Clerk secret key', /\bsk_(?:live|test)_[A-Za-z0-9]{40,}\b/g, 'critical'],
  ['Linear key', /\blin_api_[A-Za-z0-9]{40}\b/g, 'critical'],
  ['Notion token', /\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b/g, 'critical'],
  ['DigitalOcean token', /\bdop_v1_[a-f0-9]{64}\b/g, 'critical'],
  ['Neon / database key', /\bnapi_[a-z0-9]{60,}\b/g, 'critical'],
  ['Private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*(?:\\n|\r?\n)?[A-Za-z0-9+/=\\\s]{40,}/g, 'critical'],
  ['Database address with password', /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:@/'"`<>{}$]{1,80}:([^\s@/'"`<>{}$]{4,})@[A-Za-z0-9.-]+/g, 'critical'],
];

const PLACEHOLDER = /(your|xxx|example|placeholder|changeme|change[_-]me|replace|dummy|sample|insert|<|\.\.\.|\*\*\*|todo|redacted|fake|123456789|abcdef123|test[_-]?key|my[_-]?(secret|key|token|password)|lorem|notreal|secret_?here|0000000)/i;
const LOCAL_DB = /:\/\/[^@]*@(localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal|db|postgres|mysql|mongo|redis|database)(:|\/|$|\b(?!\.))/i;
const GENERIC = /(?<![\w$])["']?((?:[\w-]*_)?(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|private_?key|client_?secret|jwt_?secret|encryption_?key|service_?role(?:_?key)?|bearer)|\w*(?:Password|Secret|ApiKey|AccessToken|AuthToken|PrivateKey|SecretKey))["']?\s*[:=]\s*["'`]([^"'`\s$]{8,200})["'`]/g;
const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|GATSBY_|VUE_APP_)/;
const PRIVATE_WORD = /(SECRET|SERVICE_?ROLE|PRIVATE_?KEY|PASSWORD|ADMIN_?(KEY|TOKEN)|OPENAI|ANTHROPIC|CLAUDE_|GEMINI_|GROQ|DEEPSEEK|MISTRAL|REPLICATE|ELEVENLABS|RESEND|SENDGRID|TWILIO|DATABASE_URL|DB_URL|MONGO|JWT|WEBHOOK|ACCESS_TOKEN|AUTH_TOKEN|BOT_TOKEN|GITHUB_TOKEN)/;
const PRIVATE_OK = /(CLIENT_ID|PUBLISHABLE|ANON|SITE_KEY|PUBLIC_KEY|_URL$|_MODEL$|_ENABLED$|_REGION$|PROJECT_ID|_HOST$|_NAME$|_ID$|_PATH$|_DOMAIN$)/;

export function redact(value) {
  const v = value.replace(/\s+/g, ' ');
  if (v.length <= 8) return '********';
  return `${v.slice(0, Math.min(8, Math.floor(v.length / 4)))}…[hidden]`;
}

export function entropy(s) {
  const counts = {};
  for (const c of s) counts[c] = (counts[c] || 0) + 1;
  return -Object.values(counts).reduce((sum, n) => sum + (n / s.length) * Math.log2(n / s.length), 0);
}

/** Decodes a JWT without checking it, only to see whether it is a Supabase admin key. */
export function jwtRole(token) {
  try {
    const body = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    return body.iss === 'supabase-demo' ? 'demo' : body.role ?? null; // the demo key is the same on every computer
  } catch { return null; }
}

export function findSecrets(text) {
  const hits = [];
  const taken = [];
  const free = (i, len) => !taken.some(([a, b]) => i < b && i + len > a);
  for (const m of text.matchAll(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}/g)) {
    const role = jwtRole(m[0]);
    taken.push([m.index, m.index + m[0].length]);
    if (role === 'service_role') hits.push({ name: 'Supabase admin key (service_role)', value: m[0], index: m.index, severity: 'critical' });
  }
  for (const [name, re, severity] of KEYS) {
    for (const m of text.matchAll(re)) {
      const checked = m[1] || m[0];
      if (!free(m.index, m[0].length) || PLACEHOLDER.test(checked) || /^\[.*\]$|^[A-Z_]{4,}$/.test(m[1] || '') || /(.)\1{7,}/.test(checked)) continue;
      if (name.startsWith('Database') && (LOCAL_DB.test(m[0]) || /^(password|postgres|root|admin|pass|user|secret|mysecretpassword)$/i.test(checked) || /example\.|\bhost\b|\bHOST\b/.test(m[0]) || !m[0].split('@').pop().includes('.'))) continue;
      if (/^(Stripe|Clerk)/.test(name) && entropy(m[0].slice(8)) < 3) continue;
      taken.push([m.index, m.index + m[0].length]);
      hits.push({ name, value: m[0], index: m.index, severity });
    }
  }
  return hits;
}

export function checkSecrets(project, report) {
  const firebase = project.deps.has('firebase') || project.files.some((f) => /firebaseConfig|initializeApp/.test(f.text));
  for (const f of project.files) {
    if (isLockfile(f.rel)) continue;
    const isEnv = /^\.env/i.test(f.name) || f.ext === '.env';
    const example = /(example|sample|template|dist)/i.test(f.name);
    if (isEnv && !example) { checkEnvFile(f, project, report); continue; }

    const soft = isTestFile(f.rel) || isExampleFile(f.rel);
    for (const h of findSecrets(f.text)) {
      if (h.name === 'Google API key' && firebase) continue; // Firebase web keys are meant to be public
      if (h.name.startsWith('Private key') && soft) continue;
      report('secret-in-code', { file: f.rel, line: lineAt(f.text, h.index), severity: soft && h.severity === 'critical' ? 'high' : h.severity, confidence: soft ? 'possible' : 'confirmed', detail: `${h.name}: ${redact(h.value)}`, secret: h.value });
    }

    // const adminPassword = "..."
    if (soft || example || !/\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte|astro|py|php|rb|go|java|cs|html|ya?ml|toml|json)$/i.test(f.rel)) continue;
    if (/(^|\/)(locales?|i18n|lang|translations?|messages)\//i.test(f.rel) || /package\.json$|tsconfig/.test(f.rel)) continue;
    for (const m of f.text.matchAll(GENERIC)) {
      const [, key, value] = m;
      const before = f.text.slice(Math.max(0, m.index - 40), m.index);
      const quoted = /^["']/.test(m[0]); const tail = m[0].slice(m[0].indexOf(key) + key.length);
      if ((!quoted && /^["']/.test(tail)) || /\?\s*(["'][\w.-]*)?$/.test(before)) continue; // end of a longer text, or  a ? "password" : "x"
      if (PLACEHOLDER.test(value) || /^(https?:|\/|\.|#|env\(|\$\(|process\.env|import\.meta|\{|\[|text|password|bearer$|required|string|number|hidden)/i.test(value)) continue;
      if (/^[A-Za-z]+([-_ ./:][A-Za-z]+)*$/.test(value) && !/pass|pwd/i.test(key)) continue; // plain words are labels, not keys
      if (/(label|title|message|error|placeholder|hint|name|type|field|input|id|url|path|route|header|column|class|selector|regex|pattern|prefix)$/i.test(key)) continue;
      if (/pass|pwd/i.test(key) ? !/\d|[^A-Za-z0-9]/.test(value) || /^[A-Z][a-z]+ |[.!?]$/.test(value) : entropy(value) < 3.2 || value.length < 12) continue;
      if (/^(new|current|old|confirm|reset|forgot|update|change)[-_ ]?password$/i.test(value) || /(^|\/)(seeds?|scripts?|fixtures?)(\/|\.)/i.test(f.rel)) continue;
      if (/^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_)/.test(value) || /^[A-Z][A-Z0-9_]+$/.test(value)) continue;
      const index = m.index + m[0].indexOf(value);
      if (findSecrets(m[0]).length || jwtRole(value) === 'anon') continue;
      report('secret-in-code', { file: f.rel, line: lineAt(f.text, index), severity: 'high', confidence: 'likely', detail: `"${key}" has a fixed value: ${redact(value)}`, secret: value });
    }

    // Public variable names that hold private things
    if (isExampleFile(f.rel)) continue;
    for (const m of f.text.matchAll(/(?:process\.env\.|import\.meta\.env\.|env\.|process\.env\[["'])([A-Z][A-Z0-9_]+)/g)) {
      if (PUBLIC_PREFIX.test(m[1]) && PRIVATE_WORD.test(m[1]) && !PRIVATE_OK.test(m[1])) report('secret-in-browser', { file: f.rel, line: lineAt(f.text, m.index), confidence: 'likely', detail: `${m[1]} is copied into the public website code because its name starts with ${PUBLIC_PREFIX.exec(m[1])[0]}` });
    }
  }
}

function checkEnvFile(f, project, report) {
  const state = project.gitState(f.rel);
  let index = 0;
  let filled = 0;
  for (const line of f.text.split('\n')) {
    const m = /^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*["']?(.*?)["']?\s*$/.exec(line);
    if (m && m[2] && !PLACEHOLDER.test(m[2])) {
      const [, key, value] = m;
      const at = { file: f.rel, line: lineAt(f.text, index) };
      const real = findSecrets(value).filter((h) => h.name !== 'Google API key');
      if (real.length || (PRIVATE_WORD.test(key) && !PRIVATE_OK.test(key))) filled++;
      if (PUBLIC_PREFIX.test(key) && (real.some((h) => h.severity !== 'medium') || (PRIVATE_WORD.test(key) && !PRIVATE_OK.test(key)))) report('secret-in-browser', { ...at, confidence: real.length ? 'confirmed' : 'likely', detail: `${key} is copied into the public website code because its name starts with ${PUBLIC_PREFIX.exec(key)[0]}${real[0] ? `, and it holds a ${real[0].name}` : ''}`, secret: value });
    }
    index += line.length + 1;
  }
  if (!filled) return;
  if (state === 'tracked') report('env-file-exposed', { file: f.rel, line: 1, severity: 'critical', confidence: 'confirmed', detail: `${f.rel} is saved in git with ${filled} private value${filled > 1 ? 's' : ''}.` });
  else if (state === 'exposed') report('env-file-exposed', { file: f.rel, line: 1, confidence: 'confirmed', detail: `${f.rel} is not in .gitignore, so the next "git add ." uploads it.` });
  else if (state === 'unknown') report('env-file-exposed', { file: f.rel, line: 1, severity: 'medium', detail: `There is no .gitignore, so ${f.rel} will be uploaded when you put this project on GitHub.` });
}

/** Looks for keys that were deleted from the files but still sit in old commits. */
export function checkHistory(project, report) {
  if (!project.insideGit) return { checked: false };
  const log = project.git(['log', '--all', '-p', '--no-color', '--no-ext-diff', '--no-textconv', '--unified=0', '--format=commit %H', '--', '.', ':(exclude)*.lock', ':(exclude)*package-lock.json', ':(exclude)*pnpm-lock.yaml', ':(exclude)*.svg', ':(exclude)*.min.js']);
  if (log === null) return { checked: false };
  const now = project.files.map((f) => f.text).join('\n');
  const seen = new Set();
  let commit = ''; let file = '';
  for (const line of log.split('\n')) {
    if (line.startsWith('commit ')) { commit = line.slice(7, 17); continue; }
    if (line.startsWith('+++ ')) { file = line.slice(6); continue; }
    if (!line.startsWith('+') || line.length > 20000 || isTestFile(file) || isExampleFile(file)) continue;
    for (const h of findSecrets(line)) {
      if (h.severity === 'medium' || seen.has(h.value) || now.includes(h.value)) continue;
      seen.add(h.value);
      report('secret-in-history', { file, line: 1, severity: h.severity, confidence: 'confirmed', detail: `${h.name} in commit ${commit}: ${redact(h.value)}`, secret: h.value, noSnippet: true });
    }
  }
  return { checked: true };
}
