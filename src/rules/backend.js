// Python (Flask, FastAPI, Django) and PHP. These are read line by line with simple input tracking per function,
// so they catch the common mistakes but are less thorough than the JavaScript checks.
import { isTestFile } from '../files.js';

const PY_SOURCE = /\b(request\.(args|form|json|values|data|files|cookies|headers|GET|POST|body|query_params|get_json|path_params)|flask\.request|await request\.(json|form|body)|sys\.argv|input\()/;
const PY_SQL = /\b(select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b/i;

export function checkPython(f, report) {
  if (isTestFile(f.rel)) return;
  const lines = f.text.split('\n');
  const at = (i, extra = {}) => ({ file: f.rel, line: i + 1, ...extra });
  const web = /\b(flask|fastapi|django|starlette|bottle|aiohttp|sanic)\b/i.test(f.text);
  let tainted = new Map(); // variable -> { sql }
  let routeParams = false; let decorators = []; let depth = 0;
  const uses = (text) => PY_SOURCE.test(text) || [...tainted.keys()].some((v) => new RegExp(`(?<![\\w."'])${v}\\b(?!\\s*=[^=])`).test(text.replace(/(["'])(?:(?!\1)[^\\\n]|\\.)*\1/g, (s, q, off) => (/[fF]$/.test(text.slice(Math.max(0, off - 2), off)) ? (s.match(/\{[^}]*\}/g) || []).join(' ') : '""'))));

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    if (/^\s*#/.test(line)) continue;
    // Join calls that run over several lines
    for (let j = 1; j < 12 && i + j < lines.length && (line.match(/\(/g) || []).length > (line.match(/\)/g) || []).length; j++) line += ` ${lines[i + j].trim()}`;
    const dec = /^\s*@([\w.]+)(\(.*)?/.exec(line);
    if (dec) { decorators.push({ name: dec[1], args: dec[2] || '', line: i }); continue; }
    const def = /^(\s*)(?:async\s+)?def\s+(\w+)\s*\((.*)\)\s*(?:->.*)?:/.exec(line);
    if (def) {
      tainted = new Map(); depth = def[1].length;
      const route = decorators.find((d) => /\.(route|get|post|put|patch|delete|api_route|websocket)$/.test(d.name));
      routeParams = !!route;
      if (route) {
        for (const p of def[3].split(',')) { const n = /^\s*(\w+)\s*(?::\s*([\w.[\]]+))?/.exec(p); if (n && !/^(self|request|db|session|response|background_tasks|current_user|user)$/.test(n[1]) && !/^(int|float|bool|UUID|uuid\.UUID|Session|AsyncSession|Request|Response)$/.test(n[2] || '') && !/Depends\(/.test(p)) tainted.set(n[1], {}); }
        const body = []; for (let j = i + 1; j < lines.length && (lines[j].trim() === '' || lines[j].search(/\S/) > depth); j++) body.push(lines[j]);
        const code = body.join('\n');
        const verb = route.name.split('.').pop();
        const changes = /\.(add|delete|commit|insert_one|update_one|delete_one|insert|update|save)\(/.test(code) && (/^(post|put|patch|delete)$/.test(verb) || /methods\s*=\s*\[[^\]]*(POST|PUT|DELETE|PATCH)/.test(route.args));
        const authed = decorators.some((d) => /(login_required|auth|require|permission|protected|admin|jwt)/i.test(d.name)) || /(Depends|Security)\([^)]*(user|auth|token|admin|session|verify|current|api_key|oauth)/i.test(def[3] + route.args) || /(current_user|session\[|session\.get|get_jwt|verify_|g\.user|check_auth|authenticate|require_|Authorization|compare_digest)/i.test(code) || /(before_request|dependencies\s*=\s*\[\s*Depends|app\.add_middleware\(\s*\w*Auth)/.test(f.text);
        const open = /(login|signup|sign_up|register|contact|subscribe|webhook|health|feedback|newsletter|auth|token|reset|verify)/i.test(route.args + def[2]);
        if (changes && !authed && !open) report('missing-auth', at(route.line, { confidence: 'likely', detail: `${def[2]} changes data, and no login check was found.` }));
        if (/webhook|stripe/i.test(route.args + def[2]) && !/(construct_event|signature|hmac|compare_digest|verify)/i.test(code)) report('unsigned-webhook', at(route.line, { confidence: 'likely', severity: 'high', detail: `${def[2]} uses the message without checking a signature.` }));
      }
      decorators = []; continue;
    }
    if (/^\S/.test(line) && !/^[)\]}]/.test(line)) { decorators = []; }

    const assign = /^\s*(\w+)\s*(?::\s*[\w.[\], ]+)?\s*\+?=\s*(.+)$/.exec(line);
    if (assign && !/^\s*(if|while|for|return)\b/.test(line)) {
      const [, v, rhs] = assign;
      if (uses(rhs) && !/^\s*(int|float|bool|len|escape|bleach\.clean|secure_filename|html\.escape|shlex\.quote|hash\w*)\(/.test(rhs)) tainted.set(v, { sql: PY_SQL.test(rhs) && /(\bf["']|%\s*[\w(]|\+|\.format\()/.test(rhs) });
      else if (tainted.has(v) && !/\+=/.test(line)) tainted.delete(v);
    }
    const hot = uses(line);

    const ex = /\.(execute|executemany|executescript|raw|extra|text)\(\s*(.*)$/.exec(line);
    if (ex) {
      const first = ex[2];
      const built = /^(text\(\s*)?(f["']|["'][^"']*["']\s*(%(?!s)|\+|\.format)|\w+\s*\+)/.test(first) || (/^f"""|^f'''/.test(first));
      const variable = /^(?:text\(\s*)?(\w+)\s*[),]/.exec(first)?.[1];
      if ((built && /\{|%|\+|format/.test(first) && (PY_SQL.test(first) || /execute/.test(ex[1]))) || tainted.get(variable)?.sql) report('sql-injection', at(i, { confidence: hot || tainted.get(variable)?.sql ? 'likely' : 'possible', severity: hot || tainted.get(variable)?.sql ? 'critical' : 'medium', detail: hot || tainted.get(variable)?.sql ? 'Visitor input is built into the database command.' : 'The database command is built from text.' }));
    }
    if (/\b(os\.(system|popen)|subprocess\.(run|call|Popen|check_output|check_call|getoutput)|commands\.getoutput)\(/.test(line)) {
      const shell = /os\.(system|popen)|getoutput|shell\s*=\s*True/.test(line);
      if (shell && hot) report('command-injection', at(i, { confidence: 'likely' }));
      else if (shell && /(\bf["']|\.format\(|["']\s*\+|%\s*\()/.test(line)) report('command-injection', at(i, { confidence: 'possible', severity: 'medium', detail: 'A system command is built from text.' }));
    }
    if (/(?<![\w.])(eval|exec)\(\s*(?!["'][^"'{]*["']\s*\))/.test(line) && (hot || web)) report('code-injection', at(i, { severity: hot ? 'critical' : 'high', confidence: hot ? 'likely' : 'possible' }));
    if (/\b(pickle|cPickle|dill|shelve|marshal)\.(loads?|open)\(/.test(line) && (hot || web)) report('unsafe-deserialization', at(i, { confidence: hot ? 'likely' : 'possible', severity: hot ? 'critical' : 'medium' }));
    if (/\byaml\.(load|unsafe_load)\(/.test(line) && !/SafeLoader|CSafeLoader|safe_load/.test(line)) report('unsafe-deserialization', at(i, { severity: 'high', detail: 'yaml.load can run code. Use yaml.safe_load.' }));
    if (/render_template_string\(/.test(line) && hot) report('template-injection', at(i));
    if (/(?<![\w.])(open|send_file|FileResponse)\(/.test(line) && hot && !/secure_filename|basename|send_from_directory/.test(line)) report('path-traversal', at(i, { confidence: 'likely' }));
    if (/\b(requests|httpx|aiohttp|urllib\.request)\.(get|post|put|request|urlopen)\(/.test(line) && uses(/\(\s*([^,)]*)/.exec(line.slice(line.search(/\.(get|post|put|request|urlopen)\(/)))?.[1] || '') && !/\(\s*f?["']https?:\/\/[^/{"']+\//.test(line)) report('ssrf', at(i, { confidence: 'likely' }));
    if (/(?<![\w.])redirect\(/.test(line) && uses(/redirect\(\s*([^)]*)/.exec(line)?.[1] || '') && !/url_for/.test(line)) report('open-redirect', at(i, { confidence: 'likely' }));
    if (/\b(mark_safe|Markup)\(/.test(line) && !/\(\s*["'][^{]*["']\s*\)/.test(line)) report('unsafe-html', at(i));
    if (routeParams && hot && /return\s+(f["'][^"']*<|["'][^"']*<[^"']*["']\s*(%|\+|\.format))/.test(line)) report('xss', at(i, { confidence: 'likely' }));
    if (/\bverify\s*=\s*False\b/.test(line) && /(requests|httpx|session|client)\b/.test(line)) report('tls-off', at(i));
    if (/verify_signature["']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False/.test(line)) report('jwt-not-verified', at(i));
    if (/\.run\([^)]*debug\s*=\s*True/.test(line) || /^\s*DEBUG\s*=\s*True\b/.test(line)) report('debug-on', at(i, { severity: /\.run\(/.test(line) ? 'high' : 'medium' }));
    if (/^\s*ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']/.test(line)) report('debug-on', at(i, { severity: 'low', detail: 'ALLOWED_HOSTS accepts every host name.' }));
    if (/@csrf_exempt/.test(line) && !/webhook/i.test(lines[i + 1] || '')) report('csrf-off', at(i));
    if (/allow_origins\s*=\s*\[\s*["']\*["']\s*\]/.test(line) && /allow_credentials\s*=\s*True/.test(lines.slice(Math.max(0, i - 6), i + 8).join(' '))) report('cors-open', at(i));
    if (/hashlib\.(md5|sha1|sha256)\([^)]*passw/i.test(line)) report('weak-password-storage', at(i));
    if (/\b(token|otp|code|secret|password)\w*\s*=.*\brandom\.(randint|choice|choices|random|randrange)\(/i.test(line)) report('predictable-token', at(i, { detail: 'The random module is predictable. Use the secrets module.' }));
    if (/os\.(environ\.get|getenv)\(\s*["']\w*(SECRET|JWT)\w*["']\s*,\s*["'][^"']+["']/.test(line)) report('weak-signing-secret', at(i, { confidence: 'confirmed', secret: /,\s*["']([^"']+)["']/.exec(line)[1] }));
  }
}

export function checkPhp(f, report) {
  if (isTestFile(f.rel)) return;
  const lines = f.text.split('\n');
  const at = (i, extra = {}) => ({ file: f.rel, line: i + 1, ...extra });
  const SRC = /\$_(GET|POST|REQUEST|COOKIE|FILES)\b|php:\/\/input/;
  const CLEAN = /(htmlspecialchars|htmlentities|intval|\(int\)|filter_var|esc_(html|attr|url|sql)|sanitize_\w+|absint|wp_kses|strip_tags|basename|escapeshellarg|real_escape_string|number_format|json_encode|password_hash|\$wpdb->prepare)/;
  const tainted = new Set();
  const hot = (s) => SRC.test(s) || [...tainted].some((v) => new RegExp(`\\$${v}\\b`).test(s));
  lines.forEach((line, i) => {
    if (/^\s*(\/\/|#|\*)/.test(line)) return;
    const a = /^\s*\$(\w+)\s*\.?=\s*(.+)$/.exec(line);
    const danger = hot(line) && !CLEAN.test(line);
    if (a) { if (danger && hot(a[2])) tainted.add(a[1]); else if (!/\.=/.test(line)) tainted.delete(a[1]); }
    if (!danger) { if (/\b(eval|assert)\s*\(\s*\$/.test(line)) report('code-injection', at(i, { confidence: 'possible', severity: 'high' })); return; }
    if (/(mysqli_query|mysql_query|->query|->exec|->get_results|->get_row|->get_var|pg_query)\s*\(/.test(line)) report('sql-injection', at(i, { confidence: 'likely' }));
    if (/\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`[^`]*\$/.test(line)) report('command-injection', at(i, { confidence: 'likely' }));
    if (/\b(include|require)(_once)?\b/.test(line)) report('php-file-include', at(i, { confidence: 'likely' }));
    if (/\b(eval|assert|create_function)\s*\(/.test(line)) report('code-injection', at(i, { confidence: 'likely' }));
    if (/\bunserialize\s*\(/.test(line)) report('unsafe-deserialization', at(i, { confidence: 'likely' }));
    if (/\b(file_get_contents|fopen|readfile|unlink|file_put_contents)\s*\(/.test(line)) report('path-traversal', at(i, { confidence: 'likely' }));
    if (/\b(echo|print)\b|<\?=/.test(line)) report('xss', at(i, { confidence: 'likely' }));
    if (/header\s*\(\s*["']Location:/i.test(line)) report('open-redirect', at(i, { confidence: 'likely' }));
    if (/\b(md5|sha1)\s*\([^)]*pass/i.test(line)) report('weak-password-storage', at(i));
    if (/move_uploaded_file\s*\(/.test(line) && !/(pathinfo|mime_content_type|finfo|getimagesize)/.test(f.text)) report('unsafe-upload', at(i, { severity: 'high' }));
  });
}
