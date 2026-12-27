import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { RULES, SEVERITIES, scan } from './index.js';
import { fixPrompt, html, sarif, summaryMarkdown, terminal, terminalMap } from './report.js';

const { version } = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const HELP = `
Hullcheck ${version}
Finds security holes in websites built with AI. Your code stays on your computer.

  hullcheck [folder]            check a project (this folder if you leave it out)

Give the result to someone
  --fix-prompt [file]           write a to-do file for Claude, Cursor or another AI (hullcheck-fixes.md)
  --html [file]                 write a report you can open in the browser (hullcheck-report.html)
  --json [file]                 write everything as data (hullcheck.json)
  --sarif [file]                write a file for GitHub code scanning (hullcheck.sarif)

Look deeper
  --history                     also search old git commits for keys
  --map                         list every address strangers can call, and what protects it
  --all                         show every place, not only the first five

Settings
  --min <level>                 only show this level and above: critical, high, medium, low
  --fail-on <level>             exit with an error from this level on (default high, or "none")
  --ignore <pattern>            skip files, for example --ignore "old/**"
  --disable <rule>              switch a rule off
  --offline                     do not compare packages with npm and osv.dev
  --rules                       list all rules
  --explain <rule>              explain one rule
`;

const FILE_FLAGS = { 'fix-prompt': 'hullcheck-fixes.md', html: 'hullcheck-report.html', json: 'hullcheck.json', sarif: 'hullcheck.sarif', summary: 'hullcheck-summary.md' };

export async function main(argv) {
  // "--html" may stand alone or carry a file name
  const files = {};
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const m = /^--([\w-]+)(?:=(.*))?$/.exec(argv[i]);
    if (m && FILE_FLAGS[m[1]]) {
      if (m[2]) files[m[1]] = m[2];
      else if (argv[i + 1] && !argv[i + 1].startsWith('-') && /\.(md|html?|json|sarif)$/i.test(argv[i + 1])) files[m[1]] = argv[++i];
      else files[m[1]] = FILE_FLAGS[m[1]];
    } else rest.push(argv[i]);
  }
  const { values, positionals } = parseArgs({
    args: rest, allowPositionals: true,
    options: {
      help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' }, history: { type: 'boolean' }, map: { type: 'boolean' }, all: { type: 'boolean' },
      offline: { type: 'boolean' }, rules: { type: 'boolean' }, explain: { type: 'string' }, min: { type: 'string', default: 'low' }, 'fail-on': { type: 'string' },
      ignore: { type: 'string', multiple: true }, disable: { type: 'string', multiple: true }, 'no-color': { type: 'boolean' }, 'no-config': { type: 'boolean' }, debug: { type: 'boolean' },
    },
  });
  if (values.help) { console.log(HELP); return 0; }
  if (values.version) { console.log(version); return 0; }
  if (values.rules) { for (const s of SEVERITIES) for (const [id, r] of Object.entries(RULES)) if (r.severity === s) console.log(`${s.padEnd(9)} ${id.padEnd(28)} ${r.title}`); return 0; }
  if (values.explain) {
    const r = RULES[values.explain];
    if (!r) throw new Error(`There is no rule called "${values.explain}". Use --rules to see all of them.`);
    console.log(`\n${r.title}\n${r.severity}, CWE-${r.cwe}\n\n${r.why}\n\nFix: ${r.fix}\n`);
    return 0;
  }
  if (positionals.length > 1) throw new Error('Give one folder at a time.');
  for (const [flag, ok] of [['min', SEVERITIES], ['fail-on', [...SEVERITIES, 'none']]]) if (values[flag] && !ok.includes(values[flag])) throw new Error(`--${flag} must be one of: ${ok.join(', ')}`);
  for (const d of values.disable || []) if (!RULES[d]) throw new Error(`There is no rule called "${d}". Use --rules to see all of them.`);

  const target = positionals[0] || '.';
  // Files written by an earlier run should not be checked again
  const own = [...Object.values(FILE_FLAGS), ...Object.values(files)].map((f) => path.relative(path.resolve(target), path.resolve(f)).split(path.sep).join('/')).filter((f) => f && !f.startsWith('..'));
  const result = await scan(target, { offline: values.offline, history: values.history, ignore: [...(values.ignore || []), ...own], disable: values.disable, useConfig: !values['no-config'], debug: values.debug });

  const color = !values['no-color'] && !process.env.NO_COLOR && (process.stdout.isTTY || !!process.env.FORCE_COLOR);
  if (values.map) console.log(terminalMap(result));
  else console.log(terminal(result, { color, limit: values.all ? Infinity : 5, min: values.min }));

  const { config, ...data } = result;
  const make = { 'fix-prompt': () => fixPrompt(result), html: () => html(result, path.basename(result.root)), json: () => `${JSON.stringify({ version, ...data, root: undefined }, null, 2)}\n`, sarif: () => `${JSON.stringify(sarif(result, version), null, 2)}\n`, summary: () => summaryMarkdown(result) };
  for (const [flag, file] of Object.entries(files)) { fs.writeFileSync(file, make[flag]()); console.log(`Saved ${file}`); }

  const failOn = values['fail-on'] || config.failOn || 'high';
  if (failOn === 'none') return 0;
  return result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= SEVERITIES.indexOf(failOn)) ? 1 : 0;
}
