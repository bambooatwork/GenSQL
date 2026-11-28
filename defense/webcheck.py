"""Passive checks against a live website.

Only ordinary requests are made: one GET for the page as a browser would ask for
it, one OPTIONS to see which methods the server advertises, one GET of
``/.well-known/security.txt``, and a TLS handshake on port 443.  No injection
payload is sent, so nothing here can change data or trigger an exploit; it reads
what the site already tells anyone who visits.
"""

import datetime
import os
import re
import socket
import tempfile
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from defense.models import Finding, Severity

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; GenSQL-Defense/1.1; +passive-check)"
MAX_BODY_BYTES = 512 * 1024

HSTS_MIN_MAX_AGE = 15552000          # 180 days
HSTS_PRELOAD_MAX_AGE = 31536000      # one year, the preload list requirement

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


def _decode_der_cert(der_bytes):
    # type: (bytes) -> Dict[str, object]
    """Decode raw DER certificate bytes using stdlib's internal decoder."""
    if not der_bytes:
        return {}
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return {}
    path = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
        handle.write(pem)
        handle.close()
        path = handle.name
        return decoder(path) or {}
    except Exception:  # noqa: BLE001 - details are a bonus, never fatal
        return {}
    finally:
        if path and os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass


def _tls_probe(host, port, timeout):
    # type: (str, int, float) -> Dict[str, object]
    """One TLS handshake: certificate dates, issuer, protocol and cipher.

    The probe always verifies, whatever ``--insecure`` says about the page
    request, so an invalid certificate is reported even on a dev site.
    """
    info = {}  # type: Dict[str, object]
    context = ssl.create_default_context()

    def handshake(ctx):
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                der = None if cert else tls.getpeercert(binary_form=True)
                return tls.version(), tls.cipher(), cert, der

    try:
        version, cipher, cert, der = handshake(context)
    except ssl.SSLCertVerificationError as error:
        info["verify_error"] = str(error)
        # Retry without verification so we can still describe the certificate.
        fallback = ssl.create_default_context()
        fallback.check_hostname = False
        fallback.verify_mode = ssl.CERT_NONE
        try:
            version, cipher, cert, der = handshake(fallback)
            info["unverified"] = True
            if not cert and der:
                # getpeercert() is empty when verification is off; decode the
                # binary certificate from the same handshake so dates and
                # subject still appear on Python 3.8+.
                cert = _decode_der_cert(der)
            if not cert:
                cert = _decode_server_cert(host, port, timeout)
        except Exception as second:  # noqa: BLE001
            info["error"] = "%s (%s)" % (error, second)
            return info
    except Exception as error:  # noqa: BLE001 - TLS is a bonus check, never fatal
        info["error"] = "%s: %s" % (type(error).__name__, error)
        return info

    info["version"] = version
    info["cipher"] = cipher[0] if cipher else None
    info["bits"] = cipher[2] if cipher and len(cipher) > 2 else None
    info["subject"] = _flatten_name(cert.get("subject"))
    info["issuer"] = _flatten_name(cert.get("issuer"))
    info["sans"] = [value for key, value in cert.get("subjectAltName", ()) if key.lower() == "dns"]
    if cert.get("notAfter"):
        try:
            expiry = ssl.cert_time_to_seconds(cert["notAfter"])
            info["expires_in_days"] = int((expiry - datetime.datetime.now().timestamp()) // 86400)
            info["expires_on"] = cert["notAfter"]
        except ValueError:
            pass
    return info


def _decode_server_cert(host, port, timeout):
    # type: (str, int, float) -> Dict[str, object]
    """Certificate details for a server whose chain does not verify.

    Best effort: if the stdlib decoder is unavailable or the fetch fails, an
    empty dict is returned and the report simply carries fewer details.
    """
    fallback = ssl.create_default_context()
    fallback.check_hostname = False
    fallback.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with fallback.wrap_socket(raw, server_hostname=host) as tls:
                return _decode_der_cert(tls.getpeercert(binary_form=True))
    except Exception:  # noqa: BLE001 - details are a bonus, never fatal
        return {}


def _csp_directives(csp):
    # type: (str) -> Dict[str, List[str]]
    """Parse a CSP header into {directive: [sources]}."""
    directives = {}  # type: Dict[str, List[str]]
    for part in (csp or "").split(";"):
        bits = part.strip().split()
        if not bits:
            continue
        directives[bits[0].lower()] = bits[1:]
    return directives


def _flatten_name(name):
    # type: (object) -> str
    try:
        return ", ".join(
            "%s=%s" % (key, value) for group in name for key, value in group
        )
    except Exception:  # noqa: BLE001
        return ""


def check_url(url, timeout=10.0, insecure=False):
    # type: (str, float, bool) -> Tuple[List[Finding], Dict[str, object]]
    """Run the passive checks.  Returns ``(findings, info)``."""
    target = _normalize(url)
    parsed = urllib.parse.urlsplit(target)
    origin = "%s://%s" % (parsed.scheme, parsed.netloc)

    recorder = _RedirectRecorder()
    opener = _build_opener(insecure, recorder)
    status, headers, final_url, body = _request(opener, target, "GET", timeout, origin)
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

    def add(rule, title, severity, detail, fix, evidence="", category="Configuration"):
        findings.append(
            Finding(
                rule=rule,
                title=title,
                severity=severity,
                detail=detail,
                fix=fix,
                target=final_url,
                evidence=evidence,
                extra={"category": category, "owasp": _owasp_for(rule)},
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
            "Cryptography",
        )
    elif parsed.scheme == "http":
        add(
            "HTTP-TO-HTTPS-REDIRECT", "Plain HTTP redirects to HTTPS", Severity.INFO,
            "http:// was redirected to https://, which is the right behaviour.",
            "Nothing to change here; make sure the redirect is a 301 and that HSTS "
            "is also set.",
            "final=%s" % final_url,
            "Cryptography",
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
                category="Configuration",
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
            elif max_age >= HSTS_PRELOAD_MAX_AGE and "preload" not in hsts.lower():
                add(
                    "HSTS-PRELOAD-READY", "HSTS is ready for the preload list", Severity.INFO,
                    "max-age and includeSubDomains already meet the browser preload "
                    "requirement; only the preload token is missing.",
                    "Add 'preload' and submit the domain at hstspreload.org - it is "
                    "hard to reverse, so be sure every subdomain is HTTPS.",
                    hsts,
                )

    # ── TLS ──────────────────────────────────────────────────────────────────
    if final_scheme == "https":
        host = urllib.parse.urlsplit(final_url).hostname or parsed.hostname or ""
        port = urllib.parse.urlsplit(final_url).port or 443
        tls = _tls_probe(host, port, timeout)
        info["tls"] = tls
        if tls.get("error"):
            info["tls_error"] = tls["error"]
        if tls.get("unverified") or "verify_error" in tls:
            add(
                "TLS-INVALID-CERTIFICATE", "Certificate does not validate", Severity.HIGH,
                "The certificate failed verification (%s), so visitors get a browser "
                "warning and cannot tell your site from an impostor."
                % (tls.get("verify_error") or "verification failed"),
                "Install a certificate from a public CA for this exact hostname, "
                "include the intermediate chain, and renew before it expires.",
                tls.get("subject", ""),
                "Cryptography",
            )
        if tls.get("version") in ("SSLv3", "TLSv1", "TLSv1.1"):
            add(
                "TLS-OLD-PROTOCOL", "Old TLS version accepted", Severity.MEDIUM,
                "The handshake used %s, which is deprecated and has known weaknesses."
                % tls.get("version"),
                "Require TLS 1.2 or newer in the server configuration "
                "(ssl_protocols TLSv1.2 TLSv1.3 in nginx).",
                str(tls.get("version")),
                "Cryptography",
            )
        if tls.get("bits") and int(tls["bits"]) < 128:
            add(
                "TLS-WEAK-CIPHER", "Weak TLS cipher negotiated", Severity.MEDIUM,
                "The negotiated cipher %s provides only %s bits."
                % (tls.get("cipher"), tls.get("bits")),
                "Restrict the cipher list to AEAD suites (ECDHE + AES-GCM or "
                "ChaCha20-Poly1305) and drop CBC and RC4.",
                "%s (%s bits)" % (tls.get("cipher"), tls.get("bits")),
                "Cryptography",
            )
        days = tls.get("expires_in_days")
        if isinstance(days, int):
            if days < 0:
                add(
                    "TLS-EXPIRED", "Certificate has expired", Severity.CRITICAL,
                    "The certificate expired %d day(s) ago, so every visitor sees a "
                    "security warning and cannot safely use the site." % abs(days),
                    "Renew the certificate now and set up automatic renewal "
                    "(certbot renew with a systemd timer or cron).",
                    str(tls.get("expires_on")),
                    "Cryptography",
                )
            elif days < 21:
                add(
                    "TLS-EXPIRING", "Certificate expires soon", Severity.MEDIUM,
                    "The certificate expires in %d day(s)." % days,
                    "Renew it now and automate renewal, then alert on expiry so this "
                    "never becomes an outage.",
                    str(tls.get("expires_on")),
                    "Cryptography",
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

    if csp:
        directives = _csp_directives(csp)
        script_sources = directives.get("script-src", directives.get("default-src", []))
        if "'unsafe-inline'" in script_sources:
            add(
                "CSP-UNSAFE-INLINE", "CSP allows 'unsafe-inline' for scripts", Severity.LOW,
                "The policy permits inline scripts, so it no longer stops the most "
                "common cross-site scripting payloads.",
                "Move inline scripts to files and use a nonce or hash with "
                "script-src, then drop 'unsafe-inline'.",
                csp[:200],
            )
        if "'unsafe-eval'" in script_sources:
            add(
                "CSP-UNSAFE-EVAL", "CSP allows 'unsafe-eval' for scripts", Severity.LOW,
                "'unsafe-eval' re-enables eval() and new Function(), the exact "
                "constructs an attacker uses after an injection.",
                "Remove 'unsafe-eval'; rewrite the library that needs it, or move "
                "that work to the server.",
                csp[:200],
            )
        wildcard = [
            source for source in script_sources if source in ("*", "http:", "https:")
        ]
        if wildcard:
            add(
                "CSP-WILDCARD", "CSP allows scripts from any host", Severity.MEDIUM,
                "script-src (or the default-src it falls back to) contains '%s', so "
                "any domain can serve code that runs on your page." % wildcard[0],
                "List the exact hosts you load from, and use 'self' for your own "
                "assets. A named subdomain wildcard such as *.cdn.example.com is "
                "acceptable; a bare * or a whole scheme is not.",
                "script-src ... %s" % wildcard[0],
            )
        if "default-src" not in directives:
            add(
                "CSP-NO-DEFAULT-SRC", "CSP has no default-src", Severity.LOW,
                "Without default-src, any resource type the policy does not name is "
                "unrestricted.",
                "Add default-src 'self' as the baseline, then open only what you need.",
                csp[:200],
            )
        if "object-src" not in directives and directives.get("default-src") != ["'none'"]:
            add(
                "CSP-NO-OBJECT-SRC", "CSP does not block plugins", Severity.INFO,
                "object-src is not set and default-src does not forbid everything, so "
                "legacy plugin content is still allowed.",
                "Add object-src 'none'.",
                csp[:200],
            )
        insecure = [
            source
            for sources in directives.values()
            for source in sources
            if source.startswith("http://")
        ]
        if insecure:
            add(
                "CSP-HTTP-SOURCE", "CSP allows resources over plain HTTP", Severity.MEDIUM,
                "The policy lists '%s', which can be tampered with in transit, so the "
                "protection it offers is only as good as the network." % insecure[0],
                "Use https:// for every source, and add upgrade-insecure-requests.",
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

    if not _header(headers, "Cross-Origin-Opener-Policy"):
        add(
            "COOP-MISSING", "No Cross-Origin-Opener-Policy", Severity.INFO,
            "Without COOP, a page opened from another site can keep a handle on "
            "your window, which enables cross-window attacks.",
            "Add 'Cross-Origin-Opener-Policy: same-origin'.",
        )

    if not _header(headers, "Cross-Origin-Resource-Policy"):
        add(
            "CORP-MISSING", "No Cross-Origin-Resource-Policy", Severity.INFO,
            "Without CORP, other sites can embed your responses as resources, which "
            "is how some cross-site leaks work.",
            "Add 'Cross-Origin-Resource-Policy: same-origin' (or same-site).",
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

        if name.startswith("__Host-"):
            if "secure" not in lowered or "path=/" not in lowered.replace(" ", "") or "domain=" in lowered:
                add(
                    "COOKIE-PREFIX-INSECURE", "__Host- cookie breaks its own rules",
                    Severity.MEDIUM,
                    "A cookie named __Host- must be Secure, use Path=/ and set no "
                    "Domain; otherwise the browser rejects it, which silently breaks "
                    "the session.",
                    "Set the attributes the prefix requires, or drop the prefix.",
                    cookie[:180],
                )
        elif name.startswith("__Secure-") and "secure" not in lowered:
            add(
                "COOKIE-PREFIX-INSECURE", "__Secure- cookie without Secure",
                Severity.MEDIUM,
                "A cookie named __Secure- must carry the Secure attribute or the "
                "browser drops it.",
                "Add Secure to the cookie.",
                cookie[:180],
            )

    if set_cookies and not _header(headers, "Cache-Control"):
        add(
            "CACHE-STORED-SESSION", "Page sets a cookie without Cache-Control",
            Severity.LOW,
            "A response that sets a cookie and carries no Cache-Control may be "
            "stored by a shared cache or a browser, which can hand one user's page "
            "to another.",
            "Send 'Cache-Control: no-store' on any authenticated page or response "
            "that sets a session cookie.",
            "Set-Cookie present, no Cache-Control",
        )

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

    # ── Page content ─────────────────────────────────────────────────────────
    script_tags = re.findall(r"<script\b[^>]*>", text, re.IGNORECASE)
    external = []
    missing_sri = []
    for tag in script_tags:
        match = re.search(r"\bsrc\s*=\s*[\"']([^\"']+)[\"']", tag, re.IGNORECASE)
        if not match:
            continue
        source = match.group(1)
        if not re.match(r"^(?:https?:)?//", source):
            continue
        external.append(source)
        if "integrity=" not in tag.lower():
            missing_sri.append(source)

    if external:
        info["external_scripts"] = len(external)
    if missing_sri:
        add(
            "SRI-MISSING", "External script without an integrity hash", Severity.MEDIUM,
            "%d external script(s) load without an integrity attribute, so if the "
            "CDN or the file is compromised, the tampered script runs on your page."
            % len(missing_sri),
            "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to every "
            "external script, or host the file yourself.",
            missing_sri[0][:160],
        )

    if re.search(r"<form\b[^>]*\baction\s*=\s*[\"']http://", text, re.IGNORECASE):
        add(
            "FORM-INSECURE-ACTION", "Form submits over plain HTTP", Severity.HIGH,
            "A form posting to http:// sends its fields, including any password, "
            "in clear text.",
            "Point the action at https:// and add HSTS.",
            "action=\"http://...\"",
            "Cryptography",
        )

    if re.search(r"<input\b[^>]*\btype\s*=\s*[\"']password[\"'][^>]*>", text, re.IGNORECASE) and \
            re.search(r"<input\b[^>]*\btype\s*=\s*[\"']password[\"'][^>]*\bautocomplete\s*=\s*[\"']on", text, re.IGNORECASE):
        add(
            "FORM-PASSWORD-AUTOCOMPLETE", "Password field caches the value",
            Severity.INFO,
            "autocomplete=on on a password field lets the browser store it on a "
            "shared machine.",
            "Use autocomplete=\"current-password\" for login and "
            "\"new-password\" for registration.",
            "input type=password autocomplete=on",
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

    # ── security.txt ─────────────────────────────────────────────────────────
    try:
        sec_url = urllib.parse.urljoin(final_url, "/.well-known/security.txt")
        sec_status, _, _, sec_body = _request(opener, sec_url, "GET", timeout, origin)
        sec_text = sec_body.decode("utf-8", "replace")
        if sec_status == 200 and re.search(r"(?im)^\s*contact\s*:", sec_text):
            info["security_txt"] = sec_url
            add(
                "SECURITY-TXT-FOUND", "security.txt is published", Severity.INFO,
                "Researchers have a documented way to report a vulnerability to you.",
                "Keep the Contact and Expires fields current.",
                sec_url,
            )
        else:
            add(
                "SECURITY-TXT-MISSING", "No security.txt", Severity.INFO,
                "There is no /.well-known/security.txt, so someone who finds a bug "
                "has to guess how to tell you.",
                "Publish /.well-known/security.txt with a Contact: line and an "
                "Expires: date, and add a security@ alias.",
                sec_url,
            )
    except Exception:  # noqa: BLE001
        info["security_txt"] = None

    info["headers_seen"] = sorted(
        name for name in headers.keys() if name.lower() not in ("date", "connection")
    )
    return findings, info


def _owasp_for(rule):
    # type: (str) -> str
    if rule.startswith(("NO-HTTPS", "HSTS", "TLS-", "MIXED-CONTENT", "FORM-INSECURE")):
        return "A02:2021 Cryptographic Failures"
    if rule.startswith(("COOKIE", "CACHE")):
        return "A05:2021 Security Misconfiguration"
    if rule.startswith("CORS"):
        return "A01:2021 Broken Access Control"
    if rule.startswith(("ERROR-DISCLOSURE", "BANNER", "DIRECTORY")):
        return "A05:2021 Security Misconfiguration"
    return "A05:2021 Security Misconfiguration"
