# GenSQL compared with sqlmap

This file records what was measured, not what is claimed. It is a living report:
each number below comes from a run on 2026-12-11 against two local targets:
an SQLite app (`/tmp/bench/app.py`) and a MySQL app (`lab/waf/app.php` with
MySQL 9.4). Each target has three routes: numeric GET, string GET, POST form.

## What GenSQL already is

GenSQL's scanning engine is a fork of sqlmap's GPL-2.0 engine, kept in
`lib/`, `data/`, `plugins/` and `tamper/`. The fork adds:

| | GenSQL 2.0 | sqlmap 1.10.12.28 |
|---|---|---|
| Tampers | 107 | 85 |
| DBMS plugins | 33 | 31 |
| Techniques modules | 20 | 15 |
| Extra parts | defense, evasion, recon, exploit, report, API, GUI, menu | engine only |

All 85 sqlmap tampers are present, plus 22 of GenSQL's own (for example
`collatediv`, `nestedkeywords`, `keywordsplit`, `stringtohex`, `sleep2benchmark`,
`ai_mutate`, `cloudflarebypass`, `awswafbypass`, `gzipbody`, `http3upgrade`).

## Detection and dump: measured

Same target, same URL, `--batch --flush-session`, default level and risk.

### SQLite target

| Vector | GenSQL | sqlmap |
|---|---|---|
| GET numeric `?id=1` | injectable, 13 s, 4 techniques | injectable, 3 s, 4 techniques |
| GET string `?name=luther` | injectable, 12 s, 4 techniques | injectable, 3 s, 4 techniques |
| POST form `id=1` | injectable, 13 s, 4 techniques | injectable, 63 s, 4 techniques |

Both tools report the same four techniques: boolean blind, error based (SQLite
JSON path), time based (heavy query) and UNION.

Dump of table `users` through the numeric vector:

| | GenSQL | sqlmap |
|---|---|---|
| Rows | 3 of 3, correct values | 3 of 3, correct values |
| Time | under 1 s | 3 s |

### MySQL target

MySQL 9.4, PHP 8.4 app that pastes the value into the query with no filter.
Rerun with `bash lab/bench/mysql_bench.sh`; the script starts MySQL and the app,
runs both tools, and stops them.

| Vector | GenSQL | sqlmap |
|---|---|---|
| GET numeric `?id=1` | injectable, 11.2 s, 4 techniques | injectable, 11.3 s, 4 techniques |
| GET string `?name=luther` | injectable, 11.2 s, 4 techniques | injectable, 11.3 s, 4 techniques |
| POST form `id=1` | injectable, 11.2 s, 4 techniques | injectable, 11.3 s, 4 techniques |

Both report the same four techniques: boolean blind, error based
(`extractvalue`), time based (`SLEEP`) and UNION. The 11 s is mostly the
time-based check on both tools, so the gap seen on SQLite does not appear here.

Dump of table `users` in database `bench` through the numeric vector:

| | GenSQL | sqlmap |
|---|---|---|
| Rows | 3 of 3, correct values | 3 of 3, correct values |
| Time | 11.2 s | 11.3 s |

So on MySQL the two tools are equal in detection, techniques, rows and time.
The faster GenSQL dump on SQLite did not repeat on MySQL.

Single-technique runs on SQLite: both tools confirm B, and both fail to confirm E alone
and T alone on this SQLite target, even though both list E and T in the default
run. That is shared engine behaviour, not a GenSQL regression.

## Options that exist but are hidden

`gensql.py -h` prints a short option list (59 long options). The engine accepts
the full sqlmap set, and `gensql.py -hh` prints it. These were run against the
local target and work: `--dbs`, `--tables`, `--schema`, `--current-db`,
`--current-user`, `--passwords`, `--random-agent`, `--flush-session`.
On SQLite the DBMS-specific ones give the correct "not possible on SQLite"
warning instead of an error.

The short help now names these options and points to `-hh`.

## WAF evasion: measured

A lab runs on this machine: Apache 2.4 + ModSecurity 2.9 (built from
source) + OWASP CRS 3.3.5, with four paranoia levels on ports 8080 to 8083 and a
MySQL 9.4 backend. The chain is `collatediv` then `randomcase`. The lab scripts
are in `lab/waf/`, with the setup and run steps in `lab/waf/README.md`; these
results reproduced from that folder on 2026-12-11.

Payload: `luther' AND 4137=9275` (false) and `luther' AND 4137=4137` (true) in a
quoted context, sent as GET, POST form and JSON body.

| Body | Plain payload | Chain |
|---|---|---|
| GET | 403 at PL1 to PL4 | 200, false 0 rows, true 1 row, no 94xxx rule |
| POST form | 403 at PL1 to PL4 | same |
| JSON | 403 at PL1 to PL4 | same |

The JSON result is real now: the lab parses JSON bodies and blocks the plain
payload, because ModSecurity was rebuilt with its JSON library (yajl) and a
request-body-processor rule. Without that, JSON bodies are not inspected at all,
which is why an earlier test looked like a JSON bypass but was not one.

A two-comparison payload (`luther' AND 4137=9275 AND (8642=8642`) is not blocked
by CRS even in plain form, but it breaks the SQL. The chain makes it work: 0 rows
for false, 1 row for true, at every level.

End-to-end scan through PL3 (`python3 gensql.py -u
"http://127.0.0.1:8082/name?name=luther" --batch --tamper="collatediv,randomcase"`):
GenSQL confirms the parameter is injectable (boolean blind and error based).
On the same URL, without a tamper, sqlmap answers "does not seem to be
injectable".

## Not measured

- Other WAF products (Cloudflare, AWS WAF, Imperva). Only CRS was tested.
- PostgreSQL, MSSQL and Oracle targets. SQLite and MySQL were tested.
- Blind dump speed and request count, and the experimental modules
  (`--graphql`, `--nosql`, `--jwt`, `--ssti`, `--oob` and others). Their unit
  tests pass, but no live target has confirmed them.

## Order of work

1. Detection and dump parity with sqlmap on SQLite and MySQL - done, results above.
2. Options sqlmap has and GenSQL does not - none found; only the short help hid them.
3. WAF evasion on a rebuilt ModSecurity lab (PL1 to PL4) - done and rerunnable
   from `lab/waf/`.
4. Keep this report current as each step finishes.
