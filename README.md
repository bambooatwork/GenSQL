# GenSQL

**Built by Jeevraj.**

GenSQL is a security toolkit with two halves:

| Half | What it does | How to start it |
|------|--------------|-----------------|
| **Attack engine** | Finds and dumps SQL injection on a system you own or have written permission to test. | `python3 gensql.py` then pick **2** |
| **Defense** | Checks your own code and your own website for common weaknesses and tells you how to fix them. Tested by 211 tests, covering every command and report format. | `python3 gensql.py` then pick **1** |

You can work in a **menu** (pick numbers, answer a few questions) or with
**commands** directly. The menu shows the exact command before it runs, so you
can move to commands whenever you like.

Use the attack engine only on systems you own or have written permission to test.

---

## Features

**Attack engine**

- SQL injection detection with boolean blind, error based, UNION, stacked and
  time based techniques.
- Database dump: database names, tables, columns, rows, credentials.
- 107 tamper scripts to change how a payload looks, for WAF evasion.
- 33 database plugins (MySQL, PostgreSQL, MSSQL, Oracle, SQLite and more).
- Scan profiles: `stealth`, `api`, `cloud`, `pentest`, `aggressive`, `dump`.
- Guided wizard, HTML/JSON reports and a live dashboard.
- A local WAF lab (ModSecurity + OWASP CRS, four paranoia levels) in `lab/waf/`.

**Defense**

- 116 rules in 9 categories: injection, secrets, configuration, cryptography,
  authentication, supply chain, exposure, AI and infrastructure.
- Reachability check: shows if user input can really reach a finding.
- Verified autofix: rewrites, re-scans, and writes only when the finding is gone.
- Passive website check: TLS, headers, cookies, CORS and more, with no payloads.
- Dependency audit with known CVEs, SBOM, baselines and CI setup.
- HTML, JSON, SARIF, JUnit, Markdown and CSV reports.

---

## Install

You need Python 3.8 or newer. Tested on Python 3.10 to 3.13.
The defense half needs no extra packages.

```bash
git clone https://github.com/bambooatwork/GenSQL.git
cd GenSQL
python3 --version
```

Check that it runs:

```bash
python3 gensql.py --version
python3 -m defense version
```

Optional, for a `gensql-defense` command anywhere:

```bash
pip install -e .
```

On Windows, use `python` in place of `python3`.

The attack engine needs nothing else to start scanning. The optional WAF lab
needs Apache, ModSecurity, OWASP CRS and MySQL; its build steps are in
[`lab/waf/README.md`](lab/waf/README.md).

---

## Menu mode

Start the menu from the repository folder:

```bash
python3 gensql.py
```

The menu has these entries:

```
1) Defense        audit your own code and your own website
2) Attack engine  guided scan: pick a goal, answer a few questions
3) Manual mode    type defense or engine commands yourself
4) Desktop app    open the graphical window
5) Learn          what the checks look for
6) About
0) Exit
```

### Scan a target from the menu

1. Run `python3 gensql.py`.
2. Type `2` and press Enter.
3. Type the target URL, for example `http://127.0.0.1/page?id=1`.
4. Pick a goal:

   | Number | Goal | What it does |
   |--------|------|--------------|
   | 1 | Quick check | Is the URL injectable? About 10 seconds. |
   | 2 | Standard scan | Normal depth, safe payloads. |
   | 3 | Deep scan | More parameters, slower. |
   | 4 | List databases | Database names only. |
   | 5 | Dump one table | You give the database and table. |
   | 6 | Dump everything | Every database, table and row. |
   | 7 | WAF bypass | Uses the tamper chain `collatediv,randomcase`. |
   | 8 | Stealth scan | Slow and evasive. |
   | 9 | Full pentest | Scan, dump and report. |
   | 10 | Scan a URL list | One URL per line in a file. |
   | 11 | Own options | Type any engine option yourself. |

5. Answer the optional questions. Press Enter to skip any of them:

   - test only one parameter
   - session cookie
   - POST body
   - save an HTML report

6. The menu prints the exact command, for example:

   ```
   Command: python3 gensql.py -u 'http://127.0.0.1/page?id=1' --batch --dbs
   ```

7. Press Enter to run it, or type `n` to go back without running.

### Check your own code from the menu

1. Run `python3 gensql.py`.
2. Type `1` and press Enter.
3. Pick a check:

   ```
   1) Quick scan        code + secrets + dependencies, one grade
   2) Source audit      every rule, with reachability paths
   3) Secrets only      keys, tokens, passwords in the repo
   4) Dependencies      versions with known CVEs
   5) My website        passive check, no payloads sent
   6) Fix what is safe  rewrite, verify, show the diff
   7) Hardening pack    checklist, WAF, server and DB rules
   8) Rule browser      explain or search any rule
   9) Set up CI         config, baseline, GitHub workflow
   10) Learn            what the checks mean
   ```

4. Type the folder when asked. Press Enter to use the current folder.
5. Read the result. Press Enter to return to the menu.

Every menu path prints the same command you could type yourself.

---

## Command mode

Every menu action has a command. Scripts and CI use this form.

### Attack engine

```bash
python3 gensql.py -u "http://target/page?id=1" --batch
```

| Command | What it does |
|---------|--------------|
| `python3 gensql.py -h` | Short help. `-hh` shows the full engine options. |
| `python3 gensql.py --wizard` | Guided questions in the terminal. |
| `python3 gensql.py scan -u URL` | Scan a URL. |
| `python3 gensql.py dump -u URL` | Scan and dump data. |
| `python3 gensql.py bypass -u URL` | Try to get past a blocking WAF first. |
| `python3 gensql.py recon -u URL` | Look for parameters and endpoints. |

Common options:

| Option | Use it to |
|--------|-----------|
| `-u URL` | Set the target URL. |
| `-f "user=a&pass=b"` | Send a POST form. |
| `--cookie "name=value"` | Send a session cookie. |
| `-p name` | Test only this parameter. |
| `--level 1-5` | Test more places (default 1). |
| `--risk 1-3` | Allow heavier payloads (default 1). |
| `--technique BEUQT` | Choose techniques: B blind, E error, U union, Q stacked, T time. |
| `--tamper "collatediv,randomcase"` | Change the payload for WAF evasion. |
| `--dbms mysql` | Tell the engine the database type. |
| `--dbs` | List database names. |
| `--tables` | List tables. |
| `--dump` | Dump rows. |
| `-D db -T table` | Pick a database and table. |
| `--profile stealth` | Load a preset: `stealth`, `api`, `cloud`, `pentest`, `aggressive`, `dump`. |
| `--batch` | Answer all questions automatically. |
| `--flush-session` | Ignore saved results and start fresh. |
| `--report out.html` | Save an HTML report. |
| `--proxy http://127.0.0.1:8080` | Send traffic through a proxy. |

Examples:

```bash
# Is this parameter injectable?
python3 gensql.py -u "http://site/page?id=1" --batch

# List databases on a MySQL target
python3 gensql.py -u "http://site/page?id=1" --batch --dbms mysql --dbs

# Dump one table, save a report
python3 gensql.py -u "http://site/page?id=1" --batch -D shop -T users --dump --report users.html

# Try to get past a WAF
python3 gensql.py -u "http://site/page?id=1" --batch --tamper "collatediv,randomcase"

# Scan many URLs from a file, one per line
python3 gensql.py -m urls.txt --batch
```

### What the privacy options hide

GenSQL is **not** an anonymity tool. It does not make you untraceable.
`--tor`, `--proxy` and `--random-agent` change part of the traffic. They do not
change who you are.

| Option | Hides | Does not hide |
|--------|-------|---------------|
| `--tor` | Your IP address at the target, when Tor works and is not blocked. | Your IP address from your internet provider. That you use Tor. Your actions. |
| `--proxy` | Your IP address at the target, if the proxy is honest and does not leak. | Your IP address from the proxy owner. Your IP address from your internet provider. |
| `--proxy-file` | A single IP pattern across many requests. | Your traffic from the proxy owners. Requests that fail over and leak. |
| `--random-agent` | A constant browser name that marks your requests. | Your IP address. Timing, payload style or other patterns. |

Still visible to the target and to others:

- The target's web server and WAF log your IP, time, URL, payload and headers.
- Your internet provider sees the connection to Tor or the proxy, and its timing and size.
- Free or public proxies can log your traffic and sell it.
- Your machine can link the scan to you: cookies, logins, shell history, saved sessions and the report file from `--report`.
- Behaviour can link scans: request rate, payload style, browser fingerprint.
- The law. Unauthorised scanning is a crime in most countries, whatever tools you use.

To lower the risk (not remove it):

```bash
python3 gensql.py -u "http://target/page?id=1" --batch --tor --check-tor --random-agent --delay 1
python3 gensql.py -u "http://target/page?id=1" --batch --proxy http://127.0.0.1:8080 --random-agent
```

Use these options only on systems you own or have written permission to test.

### Defense

```bash
python3 -m defense quick   .                     # code + secrets + dependencies, one grade
python3 -m defense audit   .                     # source code
python3 -m defense secrets .                     # credentials only
python3 -m defense deps    . --online            # dependency versions and known CVEs
python3 -m defense web     https://example.com   # your own live site
python3 -m defense fix     . --apply             # rewrite the findings with a safe fix
python3 -m defense harden  ./hardening-pack      # checklist, WAF, server and DB rules
python3 -m defense sbom    .                     # CycloneDX SBOM
python3 -m defense rules   --explain SQLI-STRING-BUILD
python3 -m defense init    .                     # config, baseline, CI workflow
```

`python3 -m defense --help` lists every option.

### Manual mode

Menu entry **3** is a prompt. Type defense or engine commands there:

```
gensql> quick .
gensql> audit . --reachable-only
gensql> scan -u http://127.0.0.1/page?id=1
gensql> dump -u http://127.0.0.1/page?id=1 --batch
```

Type `help` for the command list, `back` to return to the menu.

---

## Desktop app

One window for both halves of the toolkit, for macOS, Windows and Linux:

```bash
python3 gensql_gui.py
```

**Defense** (the tab on the left): choose a mode, point it at your project
folder or your own site, press **Run**. Findings fill the table; click one to
read what it means and how to fix it. Save the report as HTML, JSON, SARIF,
Markdown or CSV from the File menu.

The window is blue on the Defense tab and red on the Attack tab. When you
switch, the tab pill slides across and the accent colour blends. The button in
the top-right switches between following the system, Light and Dark (also
Command/Control+Shift+T), with a short cross-fade; the choice is remembered.
Cards, fields, buttons, switches and the grade ring all animate their hover,
focus and press states.

**Attack**: choose a goal, type the target address, turn on the permission
switch and press **Run**. The console shows the live engine output. The table lists what
the engine found: the parameter, the injection type, the technique and payload,
the database and its banner, and the request count. **Stop** ends a run;
**Copy command** shows the same command for a terminal; **Save log** writes the
console to a file.

Use the attack tab only on systems you own or have written permission to test.
The permission switch must be on; the window does not start without it.

### macOS .app + .dmg, Windows .exe

```bash
bash tools/build_macos.sh              # macOS: dist/GenSQL Defense.app + .dmg
python tools\build_windows.py          # Windows: dist\GenSQL Defense\GenSQL Defense.exe
```

Both bundle Python, Tk and the attack engine, so the machine they run on needs
nothing installed, and both follow the OS light/dark theme.

Neither build is signed. On macOS the first launch is right-click → **Open** (or
`xattr -dr com.apple.quarantine "/Applications/GenSQL Defense.app"`); on Windows,
SmartScreen → **More info** → **Run anyway**. Build details, universal binaries,
icons, notarisation and the optional Inno Setup installer:
[`tools/build.md`](tools/build.md).

On macOS 14 and later Apple's Tk 8.5 (the system Python's) no longer opens a
window. Run the app with a Python that has a current Tk (`brew install
python-tk`, or the python.org installer), or let the launcher switch to one
automatically when it finds it: `python3 gensql_gui.py`.

---

## Working on your own machine

This repo is the shared copy: changes land here, you pull them.

| Where | What to do |
|-------|------------|
| **macOS** | double-click `tools/update.command` — pulls the latest commits and opens the app |
| **Windows** | double-click `tools/update.bat` — same |
| **Terminal** | `git pull` then `python3 gensql_gui.py` |
| **VS Code** | open the folder; ⌘⇧B / Ctrl+Shift+B runs the quick scan, the Run panel starts the app, and the test task runs the suite |
| **No clone** | `pip install -e .` gives you the `gensql-defense` command anywhere |

`tools/update.command` needs the executable bit once:

```bash
chmod +x tools/update.command
```

---

## Defense in detail

Checks for your own application. The code checks read files on disk and send
nothing; the website check sends three ordinary requests and one TLS handshake,
with no injection payloads.

### What it checks

**116 rules in 9 categories**, each with a plain-language explanation, CWE and
OWASP reference, and the exact fix.

| Category | Rules | Examples |
|----------|-------|----------|
| Injection | 43 | SQL built with f-strings, `%`, `.format()`, `.format_map()`, `+`, template literals or `$var`; raw SQL APIs; shell commands; `eval`/`exec`; `__import__` from a name; `pickle`, `yaml.load`, `unserialize`, `ObjectInputStream`; `innerHTML`; path traversal; SSRF; open redirect; XXE; XPath expressions; Ruby backticks; `location.href` from a value |
| Secrets | 27 | AWS, Google, GitHub (classic and fine-grained), GitLab, Slack, Stripe, SendGrid, Twilio, Azure, OpenAI, Anthropic, Hugging Face, Supabase, Telegram, Discord, PyPI and DigitalOcean keys; Google service-account files; private key blocks; JWTs; database URLs with passwords; high-entropy `name = "value"` pairs; credential-bearing files |
| Configuration | 13 | debug mode, wildcard CORS, placeholder `SECRET_KEY`, `ALLOWED_HOSTS = ['*']`, CSRF off, cookie flags, `chmod 777`, `mktemp` |
| Cryptography | 7 | MD5/SHA-1, passwords hashed with a fast hash, AES-ECB, DES/RC4, TLS verification disabled, `Math.random` for tokens |
| Authentication | 5 | JWT signature not verified, `alg: none`, default logins, credentials in URLs, short password minimums |
| Supply chain | 9 | GitHub Actions pinned to a tag instead of a commit, `curl … \| bash`, credentials in workflow files, `permissions: write-all`, `pip --trusted-host` and http indexes, `FROM :latest`, `ADD http://`, TLS 1.0/1.1 still enabled, `SameSite=None` without `Secure` |
| Exposure | 3 | secrets written to logs, environment dumps, credentials in comments |
| AI | 4 | user input pasted into a model prompt, model output passed to `eval`/`exec`/a shell, `trust_remote_code=True`, `torch.load` without `weights_only` |
| Infrastructure | 5 | privileged containers, `hostPath` mounts, containers running as root, ingress open to `0.0.0.0/0`, public buckets |

Plus, for a live site: TLS version, cipher and certificate expiry, HSTS
(including preload readiness), CSP quality, COOP/CORP, cookie flags and
`__Host-` prefixes, SRI on external scripts, cache headers, version banners,
verbose errors, directory listing, CORS, TRACE, mixed content, `security.txt`.

And for dependencies: manifest parsing for pip, npm, go, composer, gem and
maven, a curated list of widely exploited versions (Log4Shell, Spring4Shell,
Text4Shell, PyYAML, lodash and others), unpinned ranges, and with `--online`
the OSV vulnerability API plus the newest release on PyPI/npm.

### Why the findings are worth reading

Two things most scanners skip. They are the reason this one is quieter than the
rest.

**Reachability.** Every injection finding carries a verdict: does user input
actually get there?

```
[HIGH] SQLI-STRING-BUILD
  at: app/dao.py:7
  path: request.args (line 5) -> get_user() -> execute (line 7)

[HIGH] SQLI-STRING-BUILD
  at: app/dao.py:29
  path: no path from user input found in this project - still review it
```

The second one is the false positive you would normally spend ten minutes
proving by hand. The analysis follows values through assignments, f-strings,
`%`, `+`, `.format()`, `.format_map()`, `.join()`, `return` values and calls
between functions in the project - through helper after helper, as deep as the
path goes - against a fixed list of sources (Flask/Django/DRF request objects,
`input()`, `sys.argv`) and sinks (SQL execute, shell, eval, open, pickle,
template rendering, outbound requests). `--reachable-only` hides the injection
findings nothing reaches; `--no-taint` turns the analysis off.

*Limits, stated plainly:* Python only, one project at a time, no analysis across
services. A `False` verdict means "no path found here", never "this is safe".

**Verified autofix.** `defense fix` rewrites the code, re-parses it, re-scans
it, and only writes a file when the finding is actually gone and the file still
parses:

```
app.py
  would fix DESERIALIZE-YAML         line 9    yaml.load -> yaml.safe_load
  would fix CRYPTO-WEAK-HASH         line 12   md5/sha1 -> sha256
  would fix CRYPTO-TLS-VERIFY-OFF    line 15   certificate verification turned back on
  skipped   CONFIG-DEBUG-TRUE        line 5    needs review - rerun with --include-review
```

Dry run by default. `--apply` writes; `--include-review` also applies the fixes
that change behaviour (debug flags, wildcard CORS, `innerHTML`). Eleven rules
have a fixer today; the rest tell you what to change in words. Nothing is ever
written on a guess - if the re-scan still reports the rule, the file is left
untouched.

### Defense options

| Option | Use it when |
|--------|-------------|
| `--preset beginner` | you want the ten most urgent findings and the fix text (default for a first look) |
| `--preset pro` | all severities, parallel scan, fail the run on MEDIUM |
| `--preset ci` | plain output, parallel scan, fail on HIGH |
| `--top N` | you want only the N most urgent (`0` = all) |
| `--no-fix` | a compact list without the fix paragraphs |
| `--reachable-only` | only the injection findings user input can actually reach |
| `--no-taint` | skip the reachability pass on a huge tree |
| `--html FILE` / `--out DIR` | you want something to read or send on |
| `--format sarif --output x.sarif` | GitHub code scanning or a SIEM |
| `--changed [REF]` | only the files you have touched (`--changed origin/main` in CI) |
| `--jobs N` | a large codebase, several files at once |
| `--progress` | a slow scan, to see it working |
| `--baseline f.json` / `--write-baseline f.json` | the codebase already has findings you accept |
| `--fail-on LEVEL` | the CI step should fail only on the serious ones |
| `--quiet` | scripts and cron: one summary line |

Reports: text, HTML, JSON, SARIF, JUnit, Markdown, CSV. Every run ends with a
grade (A+ to F), a score out of 100 and a "fix these first" list.

Exit codes: `0` nothing at or above `--fail-on` (default HIGH), `1` findings to
fix, `2` the check could not run.

### Quiet on a big codebase

```python
# gensql-defense: ignore
os.system(trusted_constant)

password = "..."          # gensql-defense: ignore-line
query = build()           # gensql-defense: ignore SQLI-STRING-BUILD
```

`ignore-line` silences the rule on the comment's own line, and `ignore` the line below;
both cover every rule, including the raw-API checks.

```bash
python3 -m defense audit . --write-baseline .gensql-defense-baseline.json   # accept today
python3 -m defense audit . --baseline .gensql-defense-baseline.json         # only new issues
```

`.gensql-defense.json` (written by `init`) sets excludes, ignore patterns
(`RULE-ID`, `RULE-ID:path/glob`), a severity floor, the fail threshold and the
report paths, all resolved relative to the config file.

### Hardening pack

`harden` writes eight files: a 12-point review checklist, ModSecurity SQLi rules
(detection-only first), nginx and Apache header snippets, least-privilege grants
for MySQL/PostgreSQL/SQL Server, a GitHub Actions workflow and a pre-commit hook.

---

## Attack engine in detail

`gensql.py` is the front end. The engine does the scanning; the CLI parses the
options, maps them onto it, and adds optional modules.

The engine core is a fork of sqlmap's GPL-2.0 engine. This build adds 22 tamper
scripts (107 in total), two more database plugins (33) and GenSQL option
profiles. The measured comparison is in [`doc/COMPARISON.md`](doc/COMPARISON.md);
it covers SQLite and MySQL targets and a ModSecurity/CRS lab.

### Experimental

These flags exist and are wired to modules under `lib/` (GraphQL, NoSQL, JWT,
gRPC, SSTI, cloud, recon, OOB, exploit chain, hash identification, smart tamper,
advanced dump, report engine). **They have unit tests, but none of them has been
validated against a live target in this repository**: treat their output as
unproven.

```
--graphql  --nosql  --jwt  --ssti  --grpc  --cloud  --recon  --oob
--exploit  --harvest  --privesc  --live  --encode  --evade  --ai-evade  --auto-bypass
```

`--dump` extracts data with the engine's own dump. The advanced dump engine runs
when you ask for a mode the engine does not offer: `--blind`, `--bitwise`,
`--parallel`, `--resume` or `--creds`.

The advanced dump probes the working boundary and the column count, so it fits
both quoted and numeric inputs, then collects a table in one UNION query. It
stops after 5000 requests, so a blind run can never loop without end. Checked
against the bundled server (numeric `id`): all three tables, 81 rows in under a
minute, and against a quoted `name` context: every row, every field.

```
python3 gensql.py -u "http://127.0.0.1:8440/?id=1" --batch --dump --resume
  Tables dumped : 3
  Total rows    : 81
```

### Tamper scripts

107 tampers. All 85 from sqlmap are present, plus GenSQL's own, for example
`collatediv`, `nestedkeywords`, `keywordsplit`, `stringtohex`,
`sleep2benchmark`, `ai_mutate`, `cloudflarebypass`, `awswafbypass`, `gzipbody`
and `http3upgrade`.

`--tamper nestedkeywords` doubles each SQL keyword inside itself
(`SELECT` → `SELSELECTECT`). It targets filters that delete a keyword once in a
single pass: the inner copy is removed and the original keyword is left behind.
It has no effect on filters that scan repeatedly or match whole words. Verified
only against a one-pass substring filter in the test suite, not against a live
WAF.

`keywordsplit` (MSSQL) splits keywords with an inline comment
(`SELECT` → `SEL/**/ECT`) without touching string literals; `stringtohex`
(MySQL) rewrites every single-quoted literal as a hex literal
(`'admin'` → `0x61646d696e`); `sleep2benchmark` (MySQL) replaces `SLEEP(n)` with
`BENCHMARK(n*1000000, MD5(1))` where SLEEP is filtered but BENCHMARK is not -
the delay is approximate, not equal to n seconds. `collatediv`
(MySQL/MariaDB) rewrites a numeric boolean comparison as
`AND(min COLLATE utf8mb4_bin DIV max)`. It is the one bypass in this build
measured against a live WAF: MariaDB 11.4.2 behind OWASP CRS 3.3.5 at paranoia
levels 2 and 3, where rule 942100 blocked every plain boolean payload.

### WAF lab

`lab/waf/` holds a local lab: Apache, ModSecurity 2.9, OWASP CRS 3.3.5 at
paranoia levels 1 to 4, and a small MySQL app. It shows a plain payload blocked
at every level and the chain `collatediv,randomcase` getting through at every
level. Setup and run steps: [`lab/waf/README.md`](lab/waf/README.md). The
measured numbers: [`doc/COMPARISON.md`](doc/COMPARISON.md).

### Removed

Earlier versions of this README documented 69 options that no code implemented
(`--dump-hex`, `--jwt-attack`, `--nosql-inject`, `--ssti-inject`, `--oob-exfil`,
`--ai-assist`, `--report-html` and so on). They are gone from the docs and from
the option parser. Passing one now prints
`--flag is not implemented in this build and was ignored` instead of being
silently dropped.

---

## Tests

```bash
python3 -m unittest tests.test_defense tests.test_defense_advanced tests.test_report tests.test_advanced_dump
```

217 tests: the rule engine, secret scanning, dependency audit, report formats,
TLS handling against a self-signed server, config and baselines, presets, the
CLI, the JSON report contract used by the REST API, and the advanced dump's
boundary, column count and row parsing. The ModSecurity rule test skips itself
when Apache and mod_security2 are not installed; CI installs them, so the check
always runs there.

Extra engine checks:

```bash
python3 -m unittest tests.test_tamper tests.test_wafbypass
```

---

## Licence and credits

GPL-2.0. See `LICENSE`.

The scanning engine is a fork of an earlier GPL-2.0 project. Its original
authors' copyright notices are kept in every source file, in `doc/AUTHORS` and
in `doc/THIRD-PARTY.md`, as that licence requires; those notices name the
upstream project, and they are deliberately left intact rather than rewritten.

Everything under `defense/`, `menu.py` and the documentation in this README is
part of this fork.
