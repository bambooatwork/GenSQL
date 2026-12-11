"""Checklist plus server, WAF and database rules to hand to ops."""

import os
from typing import Dict, List

CHECKLIST = (
    {
        "id": "Q1",
        "title": "Every query uses placeholders",
        "why": "Values sent separately from the statement can never change its "
               "structure, whatever characters they contain.",
        "how": "Use prepared statements in every language: cursor.execute(sql, params) "
               "in Python, $stmt->execute([$v]) in PHP, ? with PreparedStatement in "
               "Java, $1 with pg in Node. Ban string building for SQL in code review.",
    },
    {
        "id": "Q2",
        "title": "Table and column names come from an allow-list",
        "why": "Placeholders cannot cover identifiers, and sorting or filtering "
               "parameters are the usual way a 'safe' app becomes injectable.",
        "how": "Map user input to a fixed set: sort = {'date': 'created_at', "
               "'name': 'full_name'}.get(request.args.get('sort')) or reject the "
               "request. Never concatenate ORDER BY, LIMIT or column names.",
    },
    {
        "id": "Q3",
        "title": "The database account has the least privilege it needs",
        "why": "If the app connects as root or dbo, one injection reads or drops "
               "everything. A narrow account limits the damage.",
        "how": "Create a per-application user with SELECT/INSERT/UPDATE/DELETE on "
               "its own schema only. No DROP, no FILE, no xp_cmdshell, no access to "
               "other databases. Use a separate read-only account for reporting.",
    },
    {
        "id": "Q4",
        "title": "Errors are generic in the browser, detailed in the log",
        "why": "Driver messages tell an attacker the DBMS, version and often the "
               "query text, which is what makes blind injection fast.",
        "how": "Turn debug mode off in production, wrap handlers so the client sees "
               "one error page with an id, and log the full exception server-side "
               "with that id.",
    },
    {
        "id": "Q5",
        "title": "Input is validated, and sizes are capped",
        "why": "Validation catches mistakes early and stops oversized payloads from "
               "reaching the database or the logs.",
        "how": "Check type, length and format at the edge (schema validation, typed "
               "parsers). Reject rather than silently coerce. Cap request body and "
               "parameter length at the proxy.",
    },
    {
        "id": "Q6",
        "title": "Sessions are protected",
        "why": "An injection or XSS is far worse if the session cookie can be read "
               "or replayed.",
        "how": "Cookies: Secure, HttpOnly, SameSite=Lax. Rotate the session id at "
               "login, expire idle sessions, and store server-side sessions, not "
               "signed data the client can reuse forever.",
    },
    {
        "id": "Q7",
        "title": "Security headers are set at the edge",
        "why": "Headers cost nothing and block whole classes of attack: framing, "
               "sniffing, referrer leakage, inline script.",
        "how": "Send CSP, X-Content-Type-Options, Referrer-Policy, "
               "Permissions-Policy, X-Frame-Options and HSTS. See the nginx and "
               "Apache snippets in this bundle.",
    },
    {
        "id": "Q8",
        "title": "HTTPS everywhere, with HSTS",
        "why": "Plain HTTP lets anyone on the network read or rewrite the request, "
               "including any token or session cookie.",
        "how": "Redirect 301 from http to https, then add "
               "Strict-Transport-Security: max-age=31536000; includeSubDomains once "
               "subdomains are ready. Renew certificates automatically.",
    },
    {
        "id": "Q9",
        "title": "A WAF sits in front of the app",
        "why": "A WAF is a safety net, not a fix, but it stops the noisy, automated "
               "attempts and buys time.",
        "how": "Deploy the ModSecurity rules in this bundle (or an equivalent "
               "managed rule set), start in detection-only mode, tune false "
               "positives, then switch to blocking.",
    },
    {
        "id": "Q10",
        "title": "Logging and alerting catch what the rules miss",
        "why": "Injection attempts leave a trace: quotes in odd places, repeated "
               "errors, unusual parameter counts.",
        "how": "Log every 4xx/5xx with the parameter names involved, alert on bursts "
               "of DB errors or on WAF hits, and keep logs out of the web root.",
    },
    {
        "id": "Q11",
        "title": "Rate limits and timeouts on every endpoint",
        "why": "Blind injection needs thousands of requests; limits make it slow and "
               "visible.",
        "how": "Limit requests per IP and per session at the proxy, cap query "
               "timeouts in the database, and cap connection pool size.",
    },
    {
        "id": "Q12",
        "title": "Dependencies and secrets are kept current",
        "why": "An outdated driver or framework reintroduces the same bugs; a leaked "
               "DB password makes every other control irrelevant.",
        "how": "Pin and update dependencies (Dependabot, pip-audit, npm audit), keep "
               "secrets in a manager or environment, never in the repo, and rotate "
               "them on any suspicion.",
    },
)

MODSECURITY_RULES = """# ---------------------------------------------------------------------------
# GenSQL Defense - ModSecurity rules for SQL injection
#
# The engine blocks (403). While you tune, change "On" to "DetectionOnly": rules
# still log, but nothing is blocked. Read the audit log, then put "On" back.
#
# SecDefaultAction denies, so a rule that matches and does not name its own action
# blocks. Rules that must only log say "pass" themselves.
# ---------------------------------------------------------------------------

SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecDefaultAction "phase:1,log,auditlog,deny,status:403"

# 1. SQL keywords and functions that should not appear in request values. The second
#    urlDecodeUni pass also reads payloads that were encoded twice.
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS_NAMES|ARGS|XML:/* \\
    "@rx (?i)(?:union[\\s/**]+(?:all[\\s/**]+)?select|select[\\s/**]+[\\w\\*,\\s.`\\[\\]()]+[\\s/**]+from|insert[\\s/**]+into|delete[\\s/**]+from|update[\\s/**]+[\\w.`\\[\\]]+[\\s/**]+set|information_schema|load_file[\\s/**]*\\(|into[\\s/**]+(?:out|dump)file|xp_cmdshell|pg_sleep[\\s/**]*\\(|benchmark[\\s/**]*\\(|sleep[\\s/**]*\\([\\s]*\\d|waitfor[\\s/**]+delay)" \\
    "id:9100001,phase:2,block,t:none,t:urlDecodeUni,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:utf8toUnicode,t:compressWhitespace,msg:'SQL injection keyword in request',logdata:'%{MATCHED_VAR_NAME}',severity:'CRITICAL',tag:'OWASP_CRS',tag:'attack-sqli',tag:'paranoia-level/1'"

# 2. Comment or whitespace obfuscation between two SQL words.
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS|XML:/* \\
    "@rx (?i)(?:\\bselect\\b[\\s\\S]{0,40}?/\\*|/\\*!\\d{0,6}|--\\s|#[\\s\\S]{0,10}?(?:select|union|where))" \\
    "id:9100002,phase:2,block,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:utf8toUnicode,msg:'SQL comment obfuscation',logdata:'%{MATCHED_VAR_NAME}',severity:'HIGH',tag:'attack-sqli'"

# 3. Tautology and stacked-query patterns.
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS|XML:/* \\
    "@rx (?i)(?:'\\s*(?:or|and)\\s*'?\\w+'?\\s*=\\s*'?\\w|\\d\\s*(?:or|and)\\s*\\d+\\s*=\\s*\\d+|'\\s*;\\s*(?:select|insert|update|delete|drop|alter|create|exec))" \\
    "id:9100003,phase:2,block,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:utf8toUnicode,t:compressWhitespace,msg:'SQL tautology or stacked query',logdata:'%{MATCHED_VAR_NAME}',severity:'CRITICAL',tag:'attack-sqli'"

# 4. A quote or comment sequence where a plain value belongs.
SecRule ARGS|REQUEST_COOKIES|XML:/* \\
    "@rx (?:'|\\"|--|/\\*|\\*/|\\x00)" \\
    "id:9100004,phase:2,log,pass,t:none,t:urlDecodeUni,t:htmlEntityDecode,msg:'SQL metacharacter in request value (log only, review before blocking)',severity:'WARNING',tag:'attack-sqli'"

# 5. Keep the method surface small.
SecRule REQUEST_METHOD "!@rx ^(?:GET|HEAD|POST|OPTIONS)$" \\
    "id:9100005,phase:1,block,t:none,msg:'Method not allowed',severity:'NOTICE'"

# 6. Cap request sizes so oversized payloads never reach the application.
SecRequestBodyLimit 13107200
SecRequestBodyInMemoryLimit 131072
SecRequestBodyLimitAction Reject

# 7. Boolean comparison after AND/OR, whatever the operator. This catches tampers that replace
#    '=' with LIKE/BETWEEN/IN or wrap it in a function, so the payload no longer matches rule 1.
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|ARGS|XML:/* \\
    "@rx (?i)\\b(?:and|or)\\b[\\s\\S]{0,40}?(?:=|<>|!=|<=|>=|\\blike\\b|\\brlike\\b|\\bbetween\\b|\\bin\\b|\\bregexp\\b|\\bsimilar\\s+to\\b)" \\
    "id:9100006,phase:2,block,t:none,t:urlDecodeUni,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:utf8toUnicode,t:compressWhitespace,msg:'SQL boolean comparison after AND/OR (tamper shape)',logdata:'%{MATCHED_VAR_NAME}',severity:'HIGH',tag:'attack-sqli',tag:'paranoia-level/2'"

# 8. Repeated percent, %u or JSON \\u encoding of a quote, space or equals sign. A filter that
#    decodes once misses a payload that is encoded twice; this flags the encoding stack itself.
SecRule ARGS|REQUEST_COOKIES|REQUEST_HEADERS|XML:/* \\
    "@rx (?i)(?:%25(?:27|22|20|3d)|%u00(?:27|22|20|3d)|\\\\\\\\u00(?:27|22|20|3d))" \\
    "id:9100007,phase:2,log,pass,t:none,msg:'Encoded SQL metacharacter (double or unicode encoding)',logdata:'%{MATCHED_VAR_NAME}',severity:'WARNING',tag:'attack-sqli'"
"""

NGINX_SNIPPET = """# GenSQL Defense - security headers for nginx
# Put this inside the server { } block that serves the site, or in a snippet
# included by it. Reload with: nginx -t && systemctl reload nginx

# HTTPS only: redirect anything plain to the encrypted site.
server {
    listen 80;
    server_name example.com www.example.com;
    return 301 https://$host$request_uri;
}

# Headers (add to the https server block).
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;

# Do not advertise the version.
server_tokens off;

# No directory indexes.
autoindex off;

# No TRACE.
if ($request_method = TRACE) { return 405; }

# Basic rate limit (define the zone in the http { } block):
#   limit_req_zone $binary_remote_addr zone=app:10m rate=20r/s;
limit_req zone=app burst=40 nodelay;
limit_req_status 429;
"""

APACHE_SNIPPET = """# GenSQL Defense - security headers for Apache 2.4
# Save as /etc/apache2/conf-available/security-headers.conf and enable with
#   a2enconf security-headers && apachectl configtest && systemctl reload apache2
# Requires: a2enmod headers ssl rewrite

ServerTokens Prod
ServerSignature Off
TraceEnable Off

<IfModule mod_headers.c>
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
    Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"
    Header always unset X-Powered-By
    Header unset X-Powered-By
</IfModule>

<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{HTTPS} !=on
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</IfModule>

# No directory listing.
<Directory /var/www/html>
    Options -Indexes
    AllowOverride None
</Directory>
"""

DB_SNIPPET = """-- ---------------------------------------------------------------------------
-- GenSQL Defense - least-privilege database accounts
-- Replace app_user / app_password / appdb with your own values, and keep the
-- password in a secret manager or the environment, never in this file.
-- ---------------------------------------------------------------------------

-- MySQL / MariaDB -----------------------------------------------------------
CREATE DATABASE IF NOT EXISTS appdb CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS 'app_user'@'10.0.0.%' IDENTIFIED BY 'app_password';
GRANT SELECT, INSERT, UPDATE, DELETE ON appdb.* TO 'app_user'@'10.0.0.%';
-- Deliberately NOT granted: FILE, PROCESS, SUPER, CREATE, DROP, ALTER,
-- GRANT OPTION, or anything on other schemas.
REVOKE ALL PRIVILEGES ON *.* FROM 'app_user'@'10.0.0.%';
FLUSH PRIVILEGES;

-- Read-only reporting account.
CREATE USER IF NOT EXISTS 'report_user'@'10.0.0.%' IDENTIFIED BY 'report_password';
GRANT SELECT ON appdb.* TO 'report_user'@'10.0.0.%';
FLUSH PRIVILEGES;

-- PostgreSQL ----------------------------------------------------------------
-- CREATE ROLE app_user LOGIN PASSWORD 'app_password' NOSUPERUSER NOCREATEDB
--     NOCREATEROLE NOINHERIT;
-- REVOKE ALL ON SCHEMA public FROM PUBLIC;
-- GRANT CONNECT ON DATABASE appdb TO app_user;
-- GRANT USAGE ON SCHEMA public TO app_user;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_user;
-- ALTER DEFAULT PRIVILEGES IN SCHEMA public
--     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_user;
-- -- No CREATE on schema, no TRUNCATE, no ownership, no pg_read_server_files.

-- SQL Server ----------------------------------------------------------------
-- CREATE LOGIN app_user WITH PASSWORD = 'app_password';
-- CREATE USER app_user FOR LOGIN app_user;
-- GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dbo TO app_user;
-- DENY ALTER, CONTROL, EXECUTE ON SCHEMA::dbo TO app_user;
-- -- Ensure the app account is NOT in db_owner, sysadmin or db_ddladmin.
"""

BUNDLE_README = """# GenSQL Defense - hardening pack

Files in this folder:

| File | What it is |
|------|------------|
| `hardening_checklist.md` | Twelve controls to review against your own app, with the reason and the concrete step for each. |
| `modsecurity-sqli.conf` | SQL injection detection rules for ModSecurity. Starts in detection-only mode. |
| `nginx-security-headers.conf` | HTTPS redirect, security headers, no directory index, no TRACE, rate limit. |
| `apache-security-headers.conf` | The same controls for Apache 2.4. |
| `db-least-privilege.sql` | Narrow database accounts for MySQL, PostgreSQL and SQL Server. |
| `github-action.yml` | CI workflow: audit on every push and pull request, upload the SARIF report to code scanning. |
| `pre-commit-config.yaml` | Runs the secret scan before each commit, so a key never reaches the remote. |

How to use this pack:

1. Run `python -m defense audit <your-project>` and fix the findings in code first.
   Server rules do not repair an injectable query, they only make it harder to reach.
2. Work through `hardening_checklist.md` and tick each item you have actually verified.
3. Add the header snippet for your web server, reload, and confirm with
   `python -m defense web https://your-site.example`.
4. The WAF rules ship with `SecRuleEngine On`, so they block at once. Watch the audit
   log for a week. If you see false positives, set `SecRuleEngine DetectionOnly` while
   you tune, then put `On` back.
5. Apply the database grants and confirm the app still works with the narrow account.

Nothing here is applied automatically. Read each file before you deploy it.
"""


GITHUB_ACTION = """# GenSQL Defense - CI workflow
# Copy to .github/workflows/gensql-defense.yml
# Runs the audit on every push and pull request, and on a weekly schedule so a
# newly published CVE in your dependency list shows up without a code change.

name: GenSQL Defense

on:
  push:
    branches: [main, master]
  pull_request:
  schedule:
    - cron: "0 3 * * 1"
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  defense:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Audit source code
        run: python -m defense audit . --format sarif --output defense.sarif --fail-on HIGH

      - name: Check dependencies
        run: python -m defense deps . --online

      - name: Scan for secrets
        run: python -m defense secrets . --fail-on HIGH

      - name: Upload SARIF to code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: defense.sarif

      - name: Keep the HTML report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: defense-report
          path: |
            defense.sarif
            defense-report.html
"""

PRE_COMMIT = """# GenSQL Defense - pre-commit hook
# Copy to .pre-commit-config.yaml, then run: pre-commit install
# It stops a commit that adds a credential. Remove the hook with: pre-commit uninstall

repos:
  - repo: local
    hooks:
      - id: gensql-defense-secrets
        name: GenSQL Defense - secret scan
        entry: python -m defense secrets .
        language: system
        pass_filenames: false
        always_run: true
"""


def checklist_markdown():
    # type: () -> str
    lines = [
        "# SQL injection hardening checklist",
        "",
        "Work through these against your own application. A tick means you have",
        "checked it in the running system, not that it sounds reasonable.",
        "",
    ]
    for item in CHECKLIST:
        lines.extend(
            [
                "## %s. %s" % (item["id"], item["title"]),
                "",
                "- [ ] Verified",
                "",
                "**Why it matters.** %s" % item["why"],
                "",
                "**What to do.** %s" % item["how"],
                "",
            ]
        )
    lines.extend(
        [
            "---",
            "",
            "Generated by GenSQL Defense. Re-run `python -m defense audit .` after",
            "each round of fixes to confirm the code findings are gone.",
            "",
        ]
    )
    return "\n".join(lines)


def bundle():
    # type: () -> Dict[str, str]
    """Return ``{filename: contents}`` for the hardening pack."""
    return {
        "README.md": BUNDLE_README,
        "hardening_checklist.md": checklist_markdown(),
        "modsecurity-sqli.conf": MODSECURITY_RULES,
        "nginx-security-headers.conf": NGINX_SNIPPET,
        "apache-security-headers.conf": APACHE_SNIPPET,
        "db-least-privilege.sql": DB_SNIPPET,
        "github-action.yml": GITHUB_ACTION,
        "pre-commit-config.yaml": PRE_COMMIT,
    }


def write_bundle(outdir):
    # type: (str) -> List[str]
    """Write the pack into ``outdir`` and return the paths written."""
    if not os.path.isdir(outdir):
        os.makedirs(outdir)
    written = []
    for name, contents in sorted(bundle().items()):
        path = os.path.join(outdir, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(contents)
        written.append(path)
    return written
