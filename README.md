# Hullcheck

**Find the holes before you launch.** Hullcheck reads the code of a website built with Claude, Cursor, Lovable, Bolt, v0 or any other AI tool, finds the security holes, and tells you in plain words what could happen and how to fix it.

```
npx github:grmveliki/hullcheck
```

Run it in your project folder. You need [Node.js](https://nodejs.org) 20 or newer and [Git](https://git-scm.com). There is no account and no setup, and your code stays on your computer.

![A Hullcheck report that says "Do not launch yet" and lists the problems by danger](docs/report.png)

## Let your AI fix it

```
npx github:grmveliki/hullcheck --fix-prompt
```

This writes `hullcheck-fixes.md`. Give that file to your AI tool and say: *"Follow this file."* It holds every problem, where it is, how to fix it, and rules that stop the AI from hiding problems instead of fixing them. It also makes the AI look for mistakes no scanner can see, such as a coupon that works twice.

**With Claude Code**, copy the folder `skills/hullcheck` into `~/.claude/skills`. Then ask: *"Is my site safe to launch?"*

## What it finds

| | Examples |
|---|---|
| **Open doors** | Pages, API routes and server actions without a login check, one user opening another user's data, admin checks that only exist in the browser |
| **Open databases** | Supabase tables without row level security, rules that let anyone change rows, users who can give themselves admin or credits, open Firebase rules |
| **Leaked keys** | Keys in the code, in the browser, in `.env` files that get uploaded, and in old git commits |
| **Money** | Prices sent by the browser, fake payment messages, AI and email routes that anyone can run up a bill on |
| **Visitor input** | SQL injection, scripts in pages, stolen files, system commands, fake redirects, unchecked AI answers |
| **Logins** | Weak password storage, guessable reset codes, unprotected cookies, tokens that are never verified |
| **Packages** | Versions with known holes, from the live npm and OSV lists, and package names your AI made up |
| **Settings** | Open CORS, debug mode, missing security headers, unsafe GitHub workflows, invisible instructions in AI rule files |

`--rules` lists every rule, and `--explain <rule>` tells you more about one.

It is most thorough for JavaScript and TypeScript: Next.js, React, Vue, Svelte, Astro, Nuxt, Express, Hono, tRPC and plain HTML. There it follows visitor input through your helper functions, also across files. Python (Flask, FastAPI, Django) and PHP get simpler checks for the most common mistakes.

## What it cannot do

No tool can find every hole, and a clean result does not prove that your site is safe. Hullcheck reads code. It cannot see:

- settings in your Supabase, Firebase, Vercel or Cloudflare dashboard
- mistakes in your own rules, such as a refund without a limit
- weak passwords on your accounts
- holes nobody has reported yet

It can also be wrong. Every finding says how sure it is: **certain**, **likely** or **please check**. If you handle payments, health data or many users, also have a person test the site.

## More options

| | |
|---|---|
| `--html` | Write a report you can open in the browser |
| `--map` | List every address strangers can call, and what protects it |
| `--history` | Also search old git commits for keys |
| `--min high` | Only show high and critical |
| `--offline` | Send nothing at all. Otherwise only package names and versions go to npm and osv.dev |
| `--ignore "old/**"` | Skip files |
| `--json`, `--sarif` | Write the result as data |

To hide one false alarm, put this above the line and say why:

```js
// hullcheck-ignore-next-line unsafe-html  this text is written by us
```

Settings for a whole project go into `.hullcheckrc.json`:

```json
{ "ignore": ["old/**"], "disable": ["missing-headers"], "failOn": "high" }
```

## Check every change on GitHub

Save this as `.github/workflows/hullcheck.yml`:

```yaml
name: Hullcheck
on: [push, pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: grmveliki/hullcheck@v1
```

The check turns red when something high or critical is found.

## How it is tested

Every rule has a test with unsafe code that must be found and safe code that must stay quiet. [`examples/leaky-shop`](examples/leaky-shop) is a small shop with 26 holes, and all of them have to be found. Hullcheck was also run on well-known open source projects to find and remove false alarms.

Found a hole it misses, or a false alarm? [Open an issue](https://github.com/grmveliki/hullcheck/issues) with a short piece of code. See [CONTRIBUTING.md](CONTRIBUTING.md).

Only check projects you own or are allowed to check. [MIT license](LICENSE).
