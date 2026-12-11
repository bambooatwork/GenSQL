# GenSQL

**Built by Jeevraj.**

A SQL injection engine with a defense toolkit on top of it.
The two halves do opposite jobs and are at different stages of maturity, so they are
documented separately and honestly.

| Part | Command | State |
|------|---------|-------|
| **Defense** — audit your own code and your own site | `python -m defense` | Complete and tested: 202 tests, every command and report format exercised |
| **Attack** — run the engine against a system you are authorised to test | `python gensql.py` | the engine core plus a GenSQL option layer; the optional modules are experimental (see [Attack](#attack)) |

Nothing here is a claim about your security. The defense half reports what it can see;
the attack half is a scanner, not an oracle.

---

## Install

Python 3.8+, tested on 3.10-3.13. The defense half needs no third-party packages.

```bash
git clone https://github.com/bambooatwork/GenSQL.git
cd GenSQL
python -m defense version            # works from the repo root

pip install -e .                     # optional: gives you a `gensql-defense` command anywhere
```

---

## Menu

```bash
python gensql.py          # the menu, with the animated logo
python gensql.py -u URL   # or go straight to the engine, exactly as before
```

The logo animates on a terminal and prints as plain text when the output is piped
or `NO_COLOR` is set, so scripts and CI logs stay clean. `GENSQL_NO_ANIM=1` skips it.

The menu has three ways to work:

| Option | For |
|--------|-----|
| **1) Defense** | pick a check from a list and answer a few prompts - no commands to remember |
| **2) Attack engine** | type a target or any engine option, and it shows you the exact command before running it |
| **3) Manual mode** | type `audit . --reachable-only` or paste a full command; `help` lists everything |
| **4) Desktop app** | opens the window |
| **5) Learn / 6) About** | what the checks mean, and what this is |

Nothing needs to be typed twice: every menu path prints the equivalent command, so
you can move to the CLI whenever you want.

Only the no-argument case opens the menu. Every argument path goes to the engine
unchanged.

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

## Desktop app

A window over the same checks, for macOS, Windows and Linux:

```bash
python3 gensql_gui.py
```

Choose a mode on the left, point it at your project folder (or your own site), press
**Run**. Findings fill the table; click one to read what it means and how to fix it.
Save the report as HTML, JSON, SARIF, Markdown or CSV from the File menu.

### macOS .app + .dmg, Windows .exe

```bash
bash tools/build_macos.sh              # macOS: dist/GenSQL Defense.app + .dmg
python tools\build_windows.py          # Windows: dist\GenSQL Defense\GenSQL Defense.exe
```

Both bundle Python and Tk, so the machine they run on needs nothing installed, and
both follow the OS light/dark theme.

Neither build is signed. On macOS the first launch is right-click → **Open** (or
`xattr -dr com.apple.quarantine "/Applications/GenSQL Defense.app"`); on Windows,
SmartScreen → **More info** → **Run anyway**. Build details, universal binaries,
icons, notarisation and the optional Inno Setup installer:
[`tools/build.md`](tools/build.md).

The window covers the defense checks. The engine stays a command-line tool.

---

## Defense

Checks for your own application. The code checks read files on disk and send nothing;
the website check sends three ordinary requests and one TLS handshake, with no
injection payloads.

```bash
python -m defense quick   .                     # code + secrets + dependencies, one grade
python -m defense audit   .                     # source code
python -m defense secrets .                     # credentials only
python -m defense deps    . --online            # dependency versions and known CVEs
python -m defense web     https://example.com   # your own live site
python -m defense harden  ./hardening-pack      # checklist, WAF, server and DB rules
python -m defense all     --path . --url https://example.com --out ./report
python -m defense fix     . --apply            # rewrite the findings that have a safe fix
python -m defense sbom    .                    # CycloneDX SBOM of the dependencies
python -m defense rules   --explain SQLI-STRING-BUILD
python -m defense init    .                     # config, baseline, CI workflow
```

### What it checks

**116 rules in 9 categories**, each with a plain-language explanation, CWE and OWASP
reference, and the exact fix.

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

Plus, for a live site: TLS version, cipher and certificate expiry, HSTS (including
preload readiness), CSP quality, COOP/CORP, cookie flags and `__Host-` prefixes, SRI on
external scripts, cache headers, version banners, verbose errors, directory listing,
CORS, TRACE, mixed content, `security.txt`.

And for dependencies: manifest parsing for pip, npm, go, composer, gem and maven, a
curated list of widely exploited versions (Log4Shell, Spring4Shell, Text4Shell, PyYAML,
lodash and others), unpinned ranges, and with `--online` the OSV vulnerability API plus
the newest release on PyPI/npm.

### Why the findings are worth reading

Two things most scanners skip. They are the reason this one is quieter than the rest.

**Reachability.** Every injection finding carries a verdict: does user input actually
get there?

```
[HIGH] SQLI-STRING-BUILD
  at: app/dao.py:7
  path: request.args (line 5) -> get_user() -> execute (line 7)

[HIGH] SQLI-STRING-BUILD
  at: app/dao.py:29
  path: no path from user input found in this project - still review it
```

The second one is the false positive you would normally spend ten minutes proving
by hand. The analysis follows values through assignments, f-strings, `%`, `+`,
`.format()`, `.format_map()`, `.join()`, `return` values and calls between
functions in the project - through helper after helper, as deep as the path goes -
against a fixed list of sources (Flask/Django/DRF request objects, `input()`,
`sys.argv`) and sinks (SQL execute, shell, eval, open, pickle, template
rendering, outbound requests).
`--reachable-only` hides the injection findings nothing reaches; `--no-taint` turns
the analysis off.

*Limits, stated plainly:* Python only, one project at a time, no analysis across
services. A `False` verdict means "no path found here", never "this is safe".

**Verified autofix.** `defense fix` rewrites the code, re-parses it, re-scans it, and
only writes a file when the finding is actually gone and the file still parses:

```
app.py
  would fix DESERIALIZE-YAML         line 9    yaml.load -> yaml.safe_load
  would fix CRYPTO-WEAK-HASH         line 12   md5/sha1 -> sha256
  would fix CRYPTO-TLS-VERIFY-OFF    line 15   certificate verification turned back on
  skipped   CONFIG-DEBUG-TRUE        line 5    needs review - rerun with --include-review
```

Dry run by default. `--apply` writes; `--include-review` also applies the fixes that
change behaviour (debug flags, wildcard CORS, `innerHTML`). Eleven rules have a fixer
today; the rest tell you what to change in words. Nothing is ever written on a
guess - if the re-scan still reports the rule, the file is left untouched.

### Options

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

Reports: text, HTML, JSON, SARIF, JUnit, Markdown, CSV. Every run ends with a grade
(A+ to F), a score out of 100 and a "fix these first" list.

Exit codes: `0` nothing at or above `--fail-on` (default HIGH), `1` findings to fix,
`2` the check could not run.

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
python -m defense audit . --write-baseline .gensql-defense-baseline.json   # accept today
python -m defense audit . --baseline .gensql-defense-baseline.json         # only new issues
```

`.gensql-defense.json` (written by `init`) sets excludes, ignore patterns
(`RULE-ID`, `RULE-ID:path/glob`), a severity floor, the fail threshold and the report
paths, all resolved relative to the config file.

### Hardening pack

`harden` writes eight files: a 12-point review checklist, ModSecurity SQLi rules
(detection-only first), nginx and Apache header snippets, least-privilege grants for
MySQL/PostgreSQL/SQL Server, a GitHub Actions workflow and a pre-commit hook.

---

## Attack

`gensql.py` is the front end. The engine does the scanning; the CLI parses the
options, maps them onto it, and adds optional modules.

```bash
python gensql.py -h                      # the options this build supports
python gensql.py -u "http://target/page?id=1"
```

Options it understands are mapped to the engine: `--level`, `--risk`, `--speed`,
`--param`, `--dbms`, `--technique`, `--tamper`, `--form-data`, `--cookie`, `--proxy`,
`-H`, `--batch`, `--verbose`, plus scan profiles (`--profile stealth|api|cloud|pentest|aggressive|dump`)
and a wizard (`--wizard`).

### Experimental

These flags exist and are wired to modules under `lib/` (GraphQL, NoSQL, JWT, gRPC,
SSTI, cloud, recon, OOB, exploit chain, hash identification, smart tamper, advanced
dump, report engine). **They have unit tests, but none of them has been validated against a live
target in this repository**: treat their output as unproven.

```
--graphql  --nosql  --jwt  --ssti  --grpc  --cloud  --recon  --oob
--exploit  --harvest  --privesc  --live  --encode  --evade  --ai-evade  --auto-bypass
```

`--dump` extracts data with the engine's own dump. The advanced dump engine runs
when you ask for a mode the engine does not offer: `--blind`, `--bitwise`,
`--parallel`, `--resume` or `--creds`.

The advanced dump probes the working boundary and the column count, so it fits both
quoted and numeric inputs, then collects a table in one UNION query. It stops after
5000 requests, so a blind run can never loop without end. Checked against the bundled
server (numeric `id`): all three tables, 81 rows in under a minute, and against a
quoted `name` context: every row, every field.

```
python gensql.py -u "http://127.0.0.1:8440/?id=1" --batch --dump --resume
  Tables dumped : 3
  Total rows    : 81
```

### Removed

Earlier versions of this README documented 69 options that no code implemented
(`--dump-hex`, `--jwt-attack`, `--nosql-inject`, `--ssti-inject`, `--oob-exfil`,
`--ai-assist`, `--report-html` and so on). They are gone from the docs and from the
option parser. Passing one now prints
`--flag is not implemented in this build and was ignored` instead of being silently
dropped.

### New tamper: `nestedkeywords`

`--tamper nestedkeywords` doubles each SQL keyword inside itself (`SELECT` → `SELSELECTECT`).
It targets filters that delete a keyword once in a single pass: the inner copy is removed and
the original keyword is left behind. It has no effect on filters that scan repeatedly or match
whole words. Verified only against a one-pass substring filter in the test suite, not against a
live WAF.

Four further tampers join it. `keywordsplit` (MSSQL) splits keywords with an inline comment
(`SELECT` → `SEL/**/ECT`) without touching string literals; `stringtohex` (MySQL) rewrites every
single-quoted literal as a hex literal (`'admin'` → `0x61646d696e`); `sleep2benchmark`
(MySQL) replaces `SLEEP(n)` with `BENCHMARK(n*1000000, MD5(1))` where SLEEP is filtered but
BENCHMARK is not - the delay is approximate, not equal to n seconds. `collatediv`
(MySQL/MariaDB) rewrites a numeric boolean comparison as `AND(min COLLATE utf8mb4_bin DIV max)`,
which is the one bypass in this build measured against a live WAF: MariaDB 11.4.2 behind OWASP
CRS 3.3.5 at paranoia level 2 and 3, where rule 942100 blocked every plain boolean payload.

**Use the engine only on systems you own or have written permission to test.**

---

## Tests

```bash
python -m unittest tests.test_defense tests.test_defense_advanced tests.test_report tests.test_advanced_dump
```

202 tests: the rule engine, secret scanning, dependency audit, report formats, TLS
handling against a self-signed server, config and baselines, presets, the CLI, the
JSON report contract used by the REST API, and the advanced dump's boundary, column
count and row parsing. The ModSecurity rule test skips itself when Apache and
mod_security2 are not installed; CI installs them, so the check always runs there.

---

## Licence and credits

GPL-2.0. See `LICENSE`.

The scanning engine is a fork of an earlier GPL-2.0 project. Its original authors'
copyright notices are kept in every source file, in `doc/AUTHORS` and in
`doc/THIRD-PARTY.md`, as that licence requires; those notices name the upstream
project, and they are deliberately left intact rather than rewritten.

Everything under `defense/`, `menu.py` and the documentation in this README is part
of this fork.
