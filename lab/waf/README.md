# WAF evasion lab (ModSecurity 2.9 + OWASP CRS 3.3.5)

This lab shows a small result: the CRS rules block a plain boolean payload at
paranoia levels 1 to 4, and the GenSQL chain `collatediv,randomcase` gets the
same payload through at all four levels.

The measured numbers are in `doc/COMPARISON.md`.

## What the lab contains

| File | Use |
|---|---|
| `run_lab.sh` | start MySQL, the PHP app and four Apache instances |
| `stop_lab.sh` | stop them |
| `gen_conf.sh` | write one Apache config per paranoia level |
| `app.php` | small vulnerable app, routes `/name` (quoted) and `/num` (numeric) |
| `schema.sql` | database `bench`, tables `users` and `orders` |
| `probe.py` | plain vs chain matrix, reads the CRS rule ids from the logs |

Ports: MySQL 3307, PHP app 9041, Apache with CRS 8080 (PL1), 8081 (PL2),
8082 (PL3), 8083 (PL4). Every Apache instance proxies to the PHP app.

## One-time setup

The lab needs parts that Homebrew does not ship as an Apache module. Build them
once into the lab folder:

1. **ModSecurity 2.9 for Apache 2.4.** Build with APR, APU, PCRE and yajl:

   ```sh
   ./autogen.sh
   ./configure --with-apxs=/opt/homebrew/opt/httpd/bin/apxs \
       --with-apr=/opt/homebrew/opt/apr \
       --with-apu=/opt/homebrew/opt/apr-util \
       --with-pcre=/opt/homebrew/opt/pcre \
       --with-yajl=/opt/homebrew/opt/yajl
   make
   ```

   yajl is needed for JSON bodies. Without it, ModSecurity does not read JSON
   bodies at all, and a JSON test looks like a bypass when it is not one.

   The module must be at `$LAB_ROOT/ModSecurity/apache2/.libs/mod_security2.so`.

2. **OWASP CRS 3.3.5** in `$LAB_ROOT/coreruleset`. Copy
   `crs-setup.conf.example` to `crs-setup.conf` (`gen_conf.sh` does this too).

3. **MySQL data folder** in `$LAB_ROOT/mysql`, then load the rows:

   ```sh
   mysql --socket=$LAB_ROOT/mysql.sock -u root < schema.sql
   ```

`/tmp/waf` is the default `LAB_ROOT`. Set `LAB_ROOT` to use another folder.

## Run it

```sh
bash lab/waf/run_lab.sh
python3 lab/waf/probe.py
bash lab/waf/stop_lab.sh
```

`probe.py` prints one line per level, body type and payload, for example:

```
PL3  json false-1cmp plain=403/? chain=200/0 rules=none
PL3  json true-1cmp  plain=403/? chain=200/1 rules=none
```

`plain` is the raw payload, `chain` is the payload after `collatediv` then
`randomcase`. The two numbers are the HTTP status and the row count (`?` when
the body is not JSON, for example a 403 page). `rules` lists the 94xxx CRS rule
ids that fired for the chained request.

Last full run of `probe.py`: every level 1 to 4, every body type, plain 403
for the one-comparison payload, chain 200 with 0 rows for false and 1 row for
true, no 94xxx rule. The two-comparison payload is not blocked even plain; it
gives `err` in plain form and works in chain form.

To scan through the WAF with GenSQL itself:

```sh
python3 gensql.py -u "http://127.0.0.1:8082/name?name=luther" --batch \
    --tamper="collatediv,randomcase"
```

## Limits

- Only CRS was tested. Cloudflare, AWS WAF and Imperva were not.
- The lab uses a deliberately simple app with no input filtering. It measures
  the WAF rules, not the app.
- Apache paths in `gen_conf.sh` are for Homebrew on macOS.
