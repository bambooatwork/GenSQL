"""Tests for the scanner, web check, hardening pack and report writers."""

import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from defense import cli, hardening, report, scanner, webcheck  # noqa: E402
from defense.models import Report, Severity  # noqa: E402

VULN_PY = '''import sqlite3


def find(conn, email, sort):
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE email = '{email}'")
    cur.execute("SELECT * FROM users WHERE id = %s" % email)
    cur.execute("SELECT * FROM users WHERE name = '" + email + "'")
    cur.execute("SELECT * FROM users ORDER BY " + sort)
    # cur.execute("SELECT * FROM users WHERE x = '%s'" % email)
    cur.execute("SELECT * FROM users WHERE email = ?", (email,))
    cur.execute("SELECT * FROM users WHERE email = %s", (email,))
    return cur.fetchall()


def delete(conn, user_id):
    conn.execute("DELETE FROM users WHERE id = " + str(user_id))
'''

SAFE_PY = '''import sqlite3


def find(conn, email):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE email = ?", (email,))
    cur.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,),
    )
    cur.execute("SELECT * FROM users WHERE email = %s", (email,))
    return cur.fetchall()
'''

VULN_PHP = '''<?php
$id = $_GET['id'];
$sql = "SELECT * FROM users WHERE id = $id";
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);
$pdo->query("SELECT * FROM users WHERE id = " . $id);
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$id]);
'''

VULN_JS = '''const rows = await db.query(`SELECT * FROM users WHERE id = ${id}`);
const rows2 = await db.query("SELECT * FROM users WHERE id = " + id);
const rows3 = await db.query('SELECT * FROM users WHERE id = $1', [id]);
'''

VULN_JAVA = '''import java.sql.*;

class Dao {
    void find(Connection conn, String name) throws Exception {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
'''

MULTILINE_PY = '''def find(conn, name):
    query = ("SELECT * FROM users WHERE name = '"
             + name + "'")
    conn.execute(query)
'''


class ScannerTests(unittest.TestCase):
    def _scan(self, text, language="python"):
        return scanner.scan_text(text, language, "sample")

    def test_python_interpolation_and_concatenation_are_found(self):
        findings = self._scan(VULN_PY)
        lines = sorted(f.line for f in findings)
        self.assertEqual(lines, [6, 7, 8, 9, 17])
        self.assertTrue(all(f.rule == "SQLI-STRING-BUILD" for f in findings))
        self.assertTrue(all(f.severity == Severity.HIGH for f in findings))
        self.assertTrue(all(f.cwe == "CWE-89" for f in findings))

    def test_parameterised_queries_are_not_reported(self):
        self.assertEqual(self._scan(SAFE_PY), [])

    def test_comment_is_ignored(self):
        self.assertEqual(self._scan('# cur.execute("SELECT * FROM t WHERE a = \'%s\'" % a)'), [])

    def test_multiline_concatenation_is_found(self):
        findings = self._scan(MULTILINE_PY)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)

    def test_php_is_found(self):
        findings = self._scan(VULN_PHP, "php")
        self.assertEqual(sorted(f.line for f in findings), [3, 4, 5])

    def test_javascript_is_found(self):
        findings = self._scan(VULN_JS, "javascript")
        self.assertEqual(sorted(f.line for f in findings), [1, 2])

    def test_java_statement_api_and_concatenation(self):
        findings = self._scan(VULN_JAVA, "java")
        rules = sorted(f.rule for f in findings)
        self.assertIn("SQLI-RAW-STATEMENT", rules)
        self.assertIn("SQLI-STRING-BUILD", rules)

    def test_tainted_input_raises_severity_to_critical(self):
        text = 'cur.execute("SELECT * FROM users WHERE id = " + request.args["id"])'
        findings = self._scan(text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_write_statement_is_noted(self):
        findings = self._scan('conn.execute("DELETE FROM users WHERE id = " + uid)')
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].extra["write_statement"])


class AuditPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-defense-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, relative, contents):
        path = os.path.join(self.tmp, relative)
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(contents)
        return path

    def test_audit_finds_file_and_line(self):
        self._write("app/dao.py", VULN_PY)
        findings, stats = scanner.audit_path(self.tmp)
        self.assertEqual(stats["files_scanned"], 1)
        self.assertEqual(len(findings), 5)
        self.assertTrue(findings[0].file.startswith("app" + os.sep))

    def test_node_modules_is_skipped(self):
        self._write("node_modules/pkg/index.js", VULN_JS)
        findings, stats = scanner.audit_path(self.tmp)
        self.assertEqual(findings, [])
        self.assertEqual(stats["files_scanned"], 0)

    def test_min_severity_filters(self):
        self._write("dao.py", VULN_PY)
        self._write("page.php", VULN_PHP)
        all_findings, _ = scanner.audit_path(self.tmp)
        critical, _ = scanner.audit_path(self.tmp, min_severity=Severity.CRITICAL)
        self.assertTrue(all_findings)
        self.assertEqual(critical, [])

    def test_missing_path_raises(self):
        with self.assertRaises(IOError):
            scanner.audit_path(os.path.join(self.tmp, "nope"))

    def test_ext_filter(self):
        self._write("dao.py", VULN_PY)
        self._write("page.php", VULN_PHP)
        findings, _ = scanner.audit_path(self.tmp, include_ext=(".php",))
        self.assertEqual(len(findings), 3)

    def test_cli_exit_codes(self):
        self._write("dao.py", VULN_PY)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.run_audit(self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("SQLI-STRING-BUILD", buffer.getvalue())

        clean = os.path.join(self.tmp, "clean")
        os.makedirs(clean)
        self._write("clean/safe.py", SAFE_PY)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.run_audit(clean), 0)

    def test_reports_are_written(self):
        self._write("dao.py", VULN_PY)
        findings, _ = scanner.audit_path(self.tmp)
        data = Report(title="audit", findings=findings, meta={"target": self.tmp})
        json_path = os.path.join(self.tmp, "out", "r.json")
        html_path = os.path.join(self.tmp, "out", "r.html")
        report.write_json(data, json_path)
        report.write_html(data, html_path)
        with open(json_path, encoding="utf-8") as handle:
            payload = json.load(handle)
        self.assertEqual(len(payload["findings"]), 5)
        self.assertEqual(payload["counts"]["HIGH"], 5)
        with open(html_path, encoding="utf-8") as handle:
            page = handle.read()
        self.assertIn("GenSQL Defense", page)
        self.assertIn("SQLI-STRING-BUILD", page)


SAFE_HEADERS = [
    ("Content-Security-Policy",
     "default-src 'self'; object-src 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
]

VULN_BODY = (
    b"<html><body>Warning: mysqli_connect(): You have an error in your SQL\n"
    b"syntax; check the manual that corresponds to your MySQL server version"
    b"</body></html>"
)
SAFE_BODY = b"<html><head><title>OK</title></head><body>hello</body></html>"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def version_string(self):
        # The "hardened" page must not advertise a version; the other one does.
        if self.path.startswith("/safe"):
            return "nginx"
        return "Apache/2.4.49 (Debian)"

    def do_GET(self):
        if self.path.startswith("/safe"):
            body = SAFE_BODY
            self.send_response(200)
            for name, value in SAFE_HEADERS:
                self.send_header(name, value)
            self.send_header("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax")
        else:
            body = VULN_BODY
            self.send_response(200)
            self.send_header("Set-Cookie", "session=abc; Path=/")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(200)
        if self.path.startswith("/safe"):
            self.send_header("Allow", "GET, HEAD, POST")
        else:
            self.send_header("Allow", "GET, HEAD, POST, TRACE")
        self.send_header("Content-Length", "0")
        self.end_headers()


class WebCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:%d" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_vulnerable_site_is_reported(self):
        findings, info = webcheck.check_url(self.base + "/vuln", timeout=5)
        rules = set(f.rule for f in findings)
        for expected in (
            "NO-HTTPS",
            "ERROR-DISCLOSURE",
            "BANNER-DISCLOSURE",
            "CSP-MISSING",
            "XCTO-MISSING",
            "XFO-MISSING",
            "REFERRER-POLICY-MISSING",
            "COOKIE-NO-HTTPONLY",
            "COOKIE-NO-SAMESITE",
            "TRACE-ENABLED",
        ):
            self.assertIn(expected, rules)
        self.assertEqual(info["status"], 200)

    def test_hardened_site_is_clean_of_those_rules(self):
        findings, _ = webcheck.check_url(self.base + "/safe", timeout=5)
        rules = set(f.rule for f in findings)
        for unexpected in (
            "ERROR-DISCLOSURE",
            "BANNER-DISCLOSURE",
            "CSP-MISSING",
            "XCTO-MISSING",
            "XFO-MISSING",
            "REFERRER-POLICY-MISSING",
            "COOKIE-NO-HTTPONLY",
            "COOKIE-NO-SAMESITE",
            "TRACE-ENABLED",
        ):
            self.assertNotIn(unexpected, rules)
        self.assertIn("NO-HTTPS", rules)  # the test server speaks plain HTTP

    def test_unsupported_scheme_is_rejected(self):
        with self.assertRaises(ValueError):
            webcheck.check_url("ftp://example.com")

    def test_cli_web_exit_code(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.run_web(self.base + "/vuln", cli.build_parser().parse_args(
                ["web", self.base + "/vuln", "--timeout", "5"]))
        self.assertEqual(code, 1)
        self.assertIn("passive website check", buffer.getvalue())


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-harden-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_bundle_has_every_file(self):
        files = hardening.bundle()
        self.assertEqual(
            sorted(files),
            [
                "README.md",
                "apache-security-headers.conf",
                "db-least-privilege.sql",
                "github-action.yml",
                "hardening_checklist.md",
                "modsecurity-sqli.conf",
                "nginx-security-headers.conf",
                "pre-commit-config.yaml",
            ],
        )
        # the shipped rules block by default; the audit log is still written
        self.assertIn("SecRuleEngine On", files["modsecurity-sqli.conf"])
        self.assertIn('SecDefaultAction "phase:1,log,auditlog,deny,status:403"', files["modsecurity-sqli.conf"])
        # the log-only rules name their own action, so the deny default cannot block them
        self.assertIn("id:9100004,phase:2,log,pass", files["modsecurity-sqli.conf"])
        self.assertIn("id:9100001", files["modsecurity-sqli.conf"])
        # evasion-aware coverage: JSON/unicode decoding and the tamper-shaped comparison rule
        self.assertIn("id:9100006", files["modsecurity-sqli.conf"])
        self.assertIn("id:9100007", files["modsecurity-sqli.conf"])
        self.assertIn("t:jsDecode", files["modsecurity-sqli.conf"])
        self.assertIn("Q12", files["hardening_checklist.md"])

    def test_write_bundle(self):
        outdir = os.path.join(self.tmp, "pack")
        written = hardening.write_bundle(outdir)
        self.assertEqual(len(written), 8)
        for path in written:
            self.assertTrue(os.path.isfile(path))
            self.assertGreater(os.path.getsize(path), 100)

    def test_cli_harden_exit_code(self):
        outdir = os.path.join(self.tmp, "pack2")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.run_harden(outdir), 0)
        self.assertTrue(os.path.isfile(os.path.join(outdir, "README.md")))


class ModSecurityRuleLoadTests(unittest.TestCase):
    """The generated rule file must compile in a real ModSecurity."""

    def test_generated_rules_load_in_modsecurity(self):
        path = os.path.join(ROOT, "tools", "check_modsecurity_rules.py")
        spec = importlib.util.spec_from_file_location("check_modsecurity_rules", path)
        check_modsecurity_rules = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check_modsecurity_rules)
        code, output = check_modsecurity_rules.check()
        if code == 2:
            self.skipTest(output)
        self.assertEqual(code, 0, output)


class SeverityTests(unittest.TestCase):
    def test_ordering(self):
        self.assertTrue(Severity.at_least(Severity.CRITICAL, Severity.MEDIUM))
        self.assertTrue(Severity.at_least(Severity.MEDIUM, Severity.MEDIUM))
        self.assertFalse(Severity.at_least(Severity.LOW, Severity.MEDIUM))

    def test_normalize(self):
        self.assertEqual(Severity.normalize("high"), Severity.HIGH)
        with self.assertRaises(ValueError):
            Severity.normalize("urgent")


if __name__ == "__main__":
    unittest.main(verbosity=2)
