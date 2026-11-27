"""Passive checks against a live website.

Only ordinary requests are made: one GET for the page as a browser would ask
for it, and one OPTIONS to see which methods the server advertises.  No
injection payload is sent, so nothing here can change data or trigger an
exploit; it reads the response and reports how the site is configured.
"""

import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from defense.models import Finding, Severity

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; GenSQL-Defense/1.0; +passive-check)"
MAX_BODY_BYTES = 512 * 1024

HSTS_MIN_MAX_AGE = 15552000  # 180 days

# Signatures of a server that prints database or framework errors to the client.
ERROR_SIGNATURES = (
    (r"You have an error in your SQL|SQL\s+syntax", "MySQL error message"),
    (r"Warning[\s\S]{0,40}?mysql[i]?_[a-z_]+\(\)", "PHP MySQL warning"),
    (r"MySqlException|MySQLSyntaxErrorException|com\.mysql\.jdbc", "MySQL driver error"),
    (r"valid MySQL result", "MySQL result warning"),
    (r"PostgreSQL[\s\S]{0,40}?ERROR|Warning[\s\S]{0,40}?\bpg_[a-z_]+\(\)"
     r"|PSQLException", "PostgreSQL error"),
    (r"ORA-\d{5}", "Oracle error"),
    (r"SQLite/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite\.SQLiteException",
     "SQLite error"),
    (r"Microsoft OLE DB Provider for ODBC|ODBC SQL Server Driver|SQLServer JDBC Driver"
     r"|SQLServerException|System\.Data\.SqlClient", "SQL Server error"),
    (r"Unclosed quotation mark after the character string", "SQL Server parse error"),
    (r"quoted string not properly terminated", "SQL parse error"),
    (r"SQLSTATE\[\w+\]", "PDO SQLSTATE error"),
    (r"Traceback \(most recent call last\)", "Python traceback"),
    (r"Fatal error[\s\S]{0,40}?on line \d+|Parse error[\s\S]{0,40}?on line \d+",
     "PHP fatal error"),
    (r"(?i)\bstack trace:|\bat System\.Web\.|at Microsoft\.", "framework stack trace"),
    (r"(?i)DEBUG\s*=\s*True|Whoops\\Exception|Laravel[\s\S]{0,40}?debug mode",
     "debug mode enabled"),
)

SECURITY_HEADERS = (
    ("Content-Security-Policy", Severity.MEDIUM, "CSP-MISSING",
     "No Content-Security-Policy",
     "A CSP is the strongest brake on script injection and clickjacking. Start "
     "with default-src 'self'; object-src 'none'; base-uri 'self'; "
     "frame-ancestors 'none', then loosen only what the site really needs."),
    ("X-Content-Type-Options", Severity.LOW, "XCTO-MISSING",
     "No X-Content-Type-Options",
     "Add 'X-Content-Type-Options: nosniff' so browsers stop guessing file types "
     "and cannot be tricked into running an upload as a script."),
    ("Referrer-Policy", Severity.LOW, "REFERRER-POLICY-MISSING",
     "No Referrer-Policy",
     "Add 'Referrer-Policy: strict-origin-when-cross-origin' (or no-referrer) so "
     "URLs, which may carry tokens, are not leaked to third parties."),
)

COOKIE_RULES = (
    ("Secure", Severity.MEDIUM, "COOKIE-NO-SECURE",
     "Cookie sent without the Secure flag",
     "Add 'Secure' to every session cookie so it is never sent over plain HTTP."),
    ("HttpOnly", Severity.MEDIUM, "COOKIE-NO-HTTPONLY",
     "Cookie readable from JavaScript",
     "Add 'HttpOnly' so a cross-site scripting bug cannot read the session cookie."),
    ("SameSite", Severity.LOW, "COOKIE-NO-SAMESITE",
     "Cookie without a SameSite attribute",
     "Add 'SameSite=Lax' (or Strict) so the browser does not attach the cookie to "
     "cross-site requests, which blocks most CSRF."),
)


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []  # type: List[Tuple[int, str]]

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((code, newurl))
        return urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl
        )


def _normalize(url):
    # type: (str) -> str
    url = (url or "").strip()
    if not url:
        raise ValueError("no URL given")
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("only http and https URLs are supported")
    if not parsed.netloc:
        raise ValueError("URL has no host: %s" % url)
    return urllib.parse.urlunsplit(parsed)


def _build_opener(insecure, recorder):
    # type: (bool, _RedirectRecorder) -> urllib.request.OpenerDirector
    handlers = [recorder]
    if insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers)


def _request(opener, url, method, timeout, origin):
    # type: (urllib.request.OpenerDirector, str, str, float, str) -> tuple
    request = urllib.request.Request(url, method=method)
    request.add_header("User-Agent", DEFAULT_USER_AGENT)
    request.add_header("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
    request.add_header("Accept-Language", "en")
    request.add_header("Accept-Encoding", "identity")
    request.add_header("Origin", origin)
    request.add_header("Cache-Control", "no-cache")
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        # A 4xx/5xx page is still worth reading: headers and body included.
        response = error
    body = b""
    try:
        body = response.read(MAX_BODY_BYTES)
    except Exception:  # noqa: BLE001 - a truncated body must not abort the check
        body = b""
    headers = response.headers
    status = getattr(response, "status", None) or getattr(response, "code", None)
    final_url = response.geturl() if hasattr(response, "geturl") else url
    try:
        response.close()
    except Exception:  # noqa: BLE001
        pass
    return status, headers, final_url, body


def _header(headers, name):
    # type: (object, str) -> Optional[str]
    value = headers.get(name)
    return value.strip() if isinstance(value, str) else value


def check_url(url, timeout=10.0, insecure=False):
    # type: (str, float, bool) -> Tuple[List[Finding], Dict[str, object]]
    """Run the passive checks.  Returns ``(findings, info)``."""
    target = _normalize(url)
    parsed = urllib.parse.urlsplit(target)
    origin = "%s://%s" % (parsed.scheme, parsed.netloc)

    recorder = _RedirectRecorder()
    opener = _build_opener(insecure, recorder)
    status, headers, final_url, body = _request(
        opener, target, "GET", timeout, origin
    )
    text = body.decode("utf-8", "replace")

    findings = []  # type: List[Finding]
    info = {
        "url": target,
        "final_url": final_url,
        "status": status,
        "redirects": list(recorder.chain),
        "server": _header(headers, "Server"),
        "body_bytes": len(body),
    }

    def add(rule, title, severity, detail, fix, evidence=""):
        findings.append(
            Finding(
                rule=rule,
                title=title,
                severity=severity,
                detail=detail,
                fix=fix,
                target=final_url,
                evidence=evidence,
            )
        )

    final_scheme = urllib.parse.urlsplit(final_url).scheme or parsed.scheme

    # ── Transport ────────────────────────────────────────────────────────────
    if parsed.scheme == "http" and final_scheme != "https":
        add(
            "NO-HTTPS", "Site is served over plain HTTP", Severity.HIGH,
            "The page loaded over http:// and was not redirected to https://, so "
            "credentials, session cookies and query strings travel in clear text "
            "and can be read or changed on the way.",
            "Serve the site over HTTPS only: get a certificate (Let's Encrypt is "
            "free), redirect every http:// request with a 301, and keep HSTS on.",
            "status=%s final=%s" % (status, final_url),
        )
    elif parsed.scheme == "http":
        add(
            "HTTP-TO-HTTPS-REDIRECT", "Plain HTTP redirects to HTTPS", Severity.INFO,
            "http:// was redirected to https://, which is the right behaviour.",
            "Nothing to change here; make sure the redirect is a 301 and that HSTS "
            "is also set.",
            "final=%s" % final_url,
        )

    if final_scheme == "https":
        hsts = _header(headers, "Strict-Transport-Security")
        if not hsts:
            add(
                "HSTS-MISSING", "No Strict-Transport-Security header", Severity.MEDIUM,
                "Without HSTS a browser may still try http:// first, which gives an "
                "attacker on the network a window to downgrade the connection.",
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                "once you are sure every subdomain supports HTTPS.",
            )
        else:
            match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            max_age = int(match.group(1)) if match else 0
            info["hsts"] = hsts
            if max_age < HSTS_MIN_MAX_AGE:
                add(
                    "HSTS-SHORT-MAX-AGE", "HSTS max-age is very short", Severity.LOW,
                    "The header is present but max-age=%d is under 180 days, so the "
                    "protection expires quickly." % max_age,
                    "Raise max-age to 31536000 (one year) and add includeSubDomains.",
                    hsts,
                )
            if "includesubdomains" not in hsts.lower():
                add(
                    "HSTS-NO-SUBDOMAINS", "HSTS does not cover subdomains", Severity.INFO,
                    "includeSubDomains is absent, so subdomains can still be reached "
                    "over HTTP.",
                    "Add includeSubDomains to the header once all subdomains are HTTPS.",
                    hsts,
                )

    # ── Headers ──────────────────────────────────────────────────────────────
    csp = _header(headers, "Content-Security-Policy")
    for name, severity, rule, title, fix in SECURITY_HEADERS:
        if name == "Content-Security-Policy" and csp:
            continue
        if _header(headers, name):
            continue
        add(rule, title, severity,
            "The response has no %s header, so the browser applies no policy for it."
            % name, fix)

    if csp and "'unsafe-inline'" in csp:
        add(
            "CSP-UNSAFE-INLINE", "CSP allows 'unsafe-inline'", Severity.LOW,
            "The policy permits inline scripts, so it no longer stops the most "
            "common cross-site scripting payloads.",
            "Move inline scripts to files and use a nonce or hash with "
            "script-src, then drop 'unsafe-inline'.",
            csp[:200],
        )

    xfo = _header(headers, "X-Frame-Options")
    if not xfo and not (csp and "frame-ancestors" in csp.lower()):
        add(
            "XFO-MISSING", "Page can be framed by any site", Severity.LOW,
            "Neither X-Frame-Options nor a CSP frame-ancestors directive is set, "
            "so the page can be loaded inside an attacker's iframe (clickjacking).",
            "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and/or "
            "frame-ancestors 'none' in the CSP.",
        )

    if not _header(headers, "Permissions-Policy"):
        add(
            "PERMISSIONS-POLICY-MISSING", "No Permissions-Policy header", Severity.INFO,
            "Camera, microphone, geolocation and similar features are not "
            "restricted for embedded content.",
            "Add 'Permissions-Policy: camera=(), microphone=(), geolocation=()' "
            "and enable only what the site uses.",
        )

    # ── Cookies ──────────────────────────────────────────────────────────────
    set_cookies = headers.get_all("Set-Cookie") or []
    if set_cookies:
        info["cookies"] = len(set_cookies)
    for cookie in set_cookies:
        name = cookie.split("=", 1)[0].strip() or "cookie"
        lowered = cookie.lower()
        for flag, severity, rule, title, fix in COOKIE_RULES:
            if flag.lower() in lowered:
                continue
            if flag == "Secure" and final_scheme != "https":
                continue  # Secure is impossible over plain HTTP; NO-HTTPS covers it
            add(rule, "%s: %s" % (title, name), severity,
                "The cookie '%s' is set without the %s attribute." % (name, flag),
                fix, cookie[:180])

    # ── Information leakage ──────────────────────────────────────────────────
    for header_name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        value = _header(headers, header_name)
        if value and re.search(r"\d+\.\d+", value):
            add(
                "BANNER-DISCLOSURE", "Software version exposed in %s" % header_name,
                Severity.LOW,
                "The response advertises '%s: %s', which tells an attacker exactly "
                "which version to look up for known bugs." % (header_name, value),
                "Remove or generalise the header (ServerTokens Prod in Apache, "
                "server_tokens off in nginx) and keep the software patched.",
                "%s: %s" % (header_name, value),
            )

    for pattern, label in ERROR_SIGNATURES:
        match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
        if not match:
            continue
        start = max(0, match.start() - 60)
        snippet = text[start:match.end() + 80].replace("\n", " ").strip()
        add(
            "ERROR-DISCLOSURE", "Server error details shown to the visitor",
            Severity.HIGH,
            "The page contains what looks like a %s. Detailed database or framework "
            "errors confirm the technology in use and help an attacker tune "
            "injection attempts; they can also expose query text and data." % label,
            "Turn debug mode off in production, catch exceptions and show one "
            "generic error page, and log the details server-side only. For "
            "database calls, never echo the driver's message.",
            snippet[:200],
        )
        break  # one report per page is enough

    if re.search(r"<title>\s*Index of /", text, re.IGNORECASE):
        add(
            "DIRECTORY-LISTING", "Directory listing is enabled", Severity.MEDIUM,
            "The server returned a directory index, so anyone can browse files that "
            "were not meant to be public (backups, .env, source dumps).",
            "Turn auto-indexing off (Options -Indexes in Apache, autoindex off in "
            "nginx) and move configuration or backup files out of the web root.",
            "<title>Index of /</title>",
        )

    # ── CORS ─────────────────────────────────────────────────────────────────
    allow_origin = _header(headers, "Access-Control-Allow-Origin")
    allow_creds = (_header(headers, "Access-Control-Allow-Credentials") or "").lower()
    if allow_origin:
        info["cors"] = allow_origin
        if allow_origin.strip() == "*" and allow_creds == "true":
            add(
                "CORS-WILDCARD-CREDENTIALS", "CORS allows any origin with credentials",
                Severity.HIGH,
                "The response sets Access-Control-Allow-Origin: * together with "
                "Allow-Credentials: true. Browsers reject that combination, but it "
                "signals the policy is broken and often hides a reflected-origin "
                "check that does let other sites read the response.",
                "Echo only origins from a fixed allow-list, and never combine a "
                "wildcard with credentials.",
                "%s / credentials=%s" % (allow_origin, allow_creds),
            )
        elif allow_origin.strip() == origin:
            add(
                "CORS-ORIGIN-REFLECTED", "CORS reflects any origin", Severity.MEDIUM,
                "The response echoed back the Origin header it was sent. If this "
                "happens for every origin, any website can read authenticated "
                "responses from your users' browsers.",
                "Compare the Origin against an explicit allow-list and return it "
                "only when it matches; otherwise omit the header.",
                "Access-Control-Allow-Origin: %s" % allow_origin,
            )

    # ── Mixed content ────────────────────────────────────────────────────────
    if final_scheme == "https":
        mixed = re.search(r'(?:src|href|action)\s*=\s*["\']http://', text, re.IGNORECASE)
        if mixed:
            add(
                "MIXED-CONTENT", "HTTPS page loads resources over HTTP", Severity.LOW,
                "The page is served over HTTPS but pulls at least one resource over "
                "http://, which browsers block or warn about and which can be "
                "tampered with in transit.",
                "Reference every resource with https:// or a protocol-relative path, "
                "and add 'upgrade-insecure-requests' to the CSP.",
                mixed.group(0)[:120],
            )

    # ── Advertised methods ───────────────────────────────────────────────────
    try:
        opt_status, opt_headers, _, _ = _request(
            opener, final_url, "OPTIONS", timeout, origin
        )
        allow = _header(opt_headers, "Allow") or ""
        info["allow"] = allow
        info["options_status"] = opt_status
        if "trace" in allow.lower():
            add(
                "TRACE-ENABLED", "HTTP TRACE method is enabled", Severity.MEDIUM,
                "The server advertises TRACE, which can echo request headers back "
                "and help an attacker read cookies protected only by HttpOnly.",
                "Disable TRACE (TraceEnable off in Apache, "
                "limit_except in nginx) and allow only the methods the app needs.",
                "Allow: %s" % allow,
            )
        elif re.search(r"\bput\b|\bdelete\b", allow, re.IGNORECASE):
            add(
                "RISKY-METHODS", "Server advertises write methods", Severity.LOW,
                "OPTIONS reports PUT or DELETE as allowed, which is unusual for a "
                "public page and may let files be uploaded or removed.",
                "Allow only GET/POST/HEAD on public routes and require "
                "authentication for anything else.",
                "Allow: %s" % allow,
            )
    except Exception:  # noqa: BLE001 - OPTIONS is a bonus check, never fatal
        info["allow"] = None

    info["headers_seen"] = sorted(
        name for name in headers.keys() if name.lower() not in ("date", "connection")
    )
    return findings, info
