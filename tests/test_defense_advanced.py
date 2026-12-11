"""Tests for the rule engine, secrets, dependencies, config and reports."""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from defense import cli, config, deps, engine, outputs, rules, scanner, scoring, secrets  # noqa: E402
from defense.models import Finding, Report, Severity  # noqa: E402


class RuleEngineTests(unittest.TestCase):
    def _scan(self, text, language="python"):
        return engine.scan_text(text, language, "sample.py")

    def _ids(self, text, language="python"):
        return set(f.rule for f in self._scan(text, language))

    def test_command_injection(self):
        ids = self._ids('os.system("rm -rf " + path)\n')
        self.assertIn("CMD-OS-SYSTEM", ids)

    def test_shell_true_window(self):
        text = "subprocess.run(\n    cmd,\n    shell=True,\n)\n"
        self.assertIn("CMD-SHELL-TRUE", self._ids(text))

    def test_eval_and_pickle(self):
        ids = self._ids("eval(data)\npickle.loads(blob)\n")
        self.assertIn("CODE-EVAL-PY", ids)
        self.assertIn("DESERIALIZE-PICKLE", ids)

    def test_yaml_safe_loader_is_not_flagged(self):
        self.assertEqual(self._ids("yaml.load(stream, Loader=yaml.SafeLoader)\n"), set())
        self.assertEqual(self._ids("yaml.safe_load(stream)\n"), set())

    def test_xss_rules_javascript(self):
        ids = self._ids("el.innerHTML = x;\ndocument.write(y);\n", "javascript")
        self.assertIn("XSS-INNERHTML", ids)
        self.assertIn("XSS-DOCUMENT-WRITE", ids)

    def test_php_rules(self):
        ids = self._ids('<?php\necho $_GET["name"];\ninclude $_GET["page"];\n', "php")
        self.assertIn("XSS-ECHO-INPUT", ids)
        self.assertIn("PHP-INCLUDE-INPUT", ids)

    def test_crypto_rules(self):
        ids = self._ids("hashlib.md5(password.encode())\nrequests.get(url, verify=False)\n")
        self.assertIn("CRYPTO-WEAK-HASH", ids)
        self.assertIn("CRYPTO-PASSWORD-PLAIN-HASH", ids)
        self.assertIn("CRYPTO-TLS-VERIFY-OFF", ids)

    def test_configuration_rules(self):
        ids = self._ids(
            "DEBUG = True\n"
            "ALLOWED_HOSTS = ['*']\n"
            "CORS_ORIGIN_ALLOW_ALL = True\n"
            "SESSION_COOKIE_SECURE = False\n"
        )
        self.assertIn("CONFIG-DEBUG-TRUE", ids)
        self.assertIn("CONFIG-ALLOWED-HOSTS-WILDCARD", ids)
        self.assertIn("CONFIG-CORS-WILDCARD", ids)
        self.assertIn("CONFIG-COOKIE-INSECURE", ids)

    def test_auth_rules(self):
        ids = self._ids('jwt.decode(token, options={"verify_signature": False})\n')
        self.assertIn("AUTH-JWT-NO-VERIFY", ids)

    def test_every_finding_carries_an_explanation(self):
        findings = self._scan("eval(x)\n")
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding.detail)
            self.assertTrue(finding.fix)
            self.assertTrue(finding.cwe)
            self.assertIn(finding.extra.get("category"), rules.CATEGORIES)

    def test_comment_lines_are_skipped_for_code_rules(self):
        self.assertEqual(self._ids("# eval(x) in a comment\n"), set())

    def test_text_files_only_get_config_rules(self):
        findings = engine.scan_text("DEBUG=True\nAWS=AKIAIOSFODNN7REALKEY\n", "text", ".env")
        self.assertNotIn("CODE-EVAL-PY", set(f.rule for f in findings))

    def test_catalogue_is_consistent(self):
        ids = [rule.id for rule in rules.RULES]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule id")
        for rule in rules.RULES:
            self.assertIn(rule.severity, Severity.ALL)
            self.assertTrue(rule.detail and rule.fix and rule.pattern)
            # every pattern must compile
            import re

            re.compile(rule.pattern)
            if rule.negative:
                re.compile(rule.negative)

    def test_rules_for_language_filtering(self):
        python_ids = set(rule.id for rule in rules.rules_for("python"))
        self.assertIn("CODE-EVAL-PY", python_ids)
        self.assertNotIn("PHP-INCLUDE-INPUT", python_ids)


class SuppressionTests(unittest.TestCase):
    def test_ignore_next_line(self):
        text = "# gensql-defense: ignore\nos.system(cmd)\nos.system(other)\n"
        findings = engine.scan_text(text, "python", "a.py")
        self.assertEqual([f.line for f in findings], [3])

    def test_ignore_specific_rule_only(self):
        text = (
            "# gensql-defense: ignore CMD-OS-SYSTEM\n"
            'os.system("x")\neval(y)\n'
        )
        findings = engine.scan_text(text, "python", "a.py")
        self.assertEqual(sorted(f.rule for f in findings), ["CODE-EVAL-PY"])

    def test_disable_file(self):
        text = "# gensql-defense: disable-file\nos.system(cmd)\neval(y)\n"
        self.assertEqual(engine.scan_text(text, "python", "a.py"), [])

    def test_ignore_line_on_the_same_line(self):
        text = 'os.system(cmd)  # gensql-defense: ignore-line\n'
        self.assertEqual(engine.scan_text(text, "python", "a.py"), [])


class SecretTests(unittest.TestCase):
    def _ids(self, text):
        return set(f.rule for f in secrets.scan_text(text, "config.py"))

    def test_aws_key(self):
        self.assertIn("SECRET-AWS-KEY", self._ids('key = "AKIAQ7Z2XK4MNP7RTWXY"\n'))

    def test_private_key_block(self):
        self.assertIn(
            "SECRET-PRIVATE-KEY",
            self._ids("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n"),
        )

    def test_connection_string(self):
        self.assertIn(
            "SECRET-CONNECTION-STRING",
            self._ids('DB = "postgres://app:S3cr3tPass@db.internal:5432/app"\n'),
        )

    def test_github_token(self):
        self.assertIn(
            "SECRET-GITHUB-TOKEN",
            self._ids('token = "ghp_9d8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d"\n'),
        )

    def test_placeholders_are_not_reported(self):
        self.assertEqual(self._ids('password = "your_password_here"\n'), set())
        self.assertEqual(self._ids('api_key = os.environ["API_KEY"]\n'), set())
        self.assertEqual(self._ids('password = "<insert-password>"\n'), set())

    def test_generic_high_entropy_secret(self):
        self.assertIn(
            "SECRET-HARDCODED",
            self._ids('client_secret = "Xk9mQ2vT7pL4zR8wB1nC6"\n'),
        )

    def test_evidence_is_masked(self):
        findings = secrets.scan_text('aws = "AKIAQ7Z2XK4MNP7RTWXY"\n', "a.py")
        self.assertTrue(findings)
        self.assertNotIn("AKIAQ7Z2XK4MNP7RTWXY", findings[0].evidence)

    def test_sensitive_file_is_flagged(self):
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, ".env")
            with open(path, "w") as handle:
                handle.write("DB_PASSWORD=abc\n")
            finding = secrets.sensitive_file_finding(path, ".env")
            self.assertIsNotNone(finding)
            self.assertEqual(finding.rule, "SECRET-FILE-IN-PROJECT")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ScoringTests(unittest.TestCase):
    def _findings(self, *severities):
        return [
            Finding(rule="R%d" % index, title="t", severity=level, detail="d")
            for index, level in enumerate(severities)
        ]

    def test_clean_project_is_top_grade(self):
        summary = scoring.summarise([])
        self.assertEqual(summary["grade"], "A+")
        self.assertEqual(summary["score"], 100)

    def test_critical_drops_the_grade(self):
        summary = scoring.summarise(self._findings(Severity.CRITICAL))
        self.assertEqual(summary["score"], 75)
        self.assertEqual(summary["grade"], "C")

    def test_many_highs_bottom_out(self):
        summary = scoring.summarise(self._findings(*([Severity.HIGH] * 20)))
        self.assertEqual(summary["score"], 0)
        self.assertEqual(summary["grade"], "F")

    def test_actions_are_ordered_by_severity(self):
        low = Finding(rule="LOW-RULE", title="t", severity=Severity.LOW, detail="d")
        critical = Finding(rule="CRIT-RULE", title="t", severity=Severity.CRITICAL, detail="d")
        summary = scoring.summarise([low, critical])
        self.assertEqual(summary["actions"][0]["severity"], Severity.CRITICAL)
        self.assertTrue(scoring.action_plan(summary))


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.findings = [
            Finding(
                rule="SQLI-STRING-BUILD",
                title="SQL query built by f-string interpolation",
                severity=Severity.HIGH,
                detail="A query is assembled.",
                fix="Use parameters.",
                file="app/dao.py",
                line=5,
                evidence="cur.execute(f'...')",
                cwe="CWE-89",
                extra={"category": "Injection", "owasp": "A03:2021 Injection"},
            ),
            Finding(
                rule="TLS-EXPIRED",
                title="Certificate has expired",
                severity=Severity.CRITICAL,
                detail="Expired.",
                fix="Renew.",
                target="https://example.com",
                extra={"category": "Cryptography"},
            ),
        ]
        self.report = Report(title="test report", findings=self.findings, meta={"target": "."})

    def test_sarif_is_valid_and_maps_severity(self):
        payload = json.loads(outputs.to_sarif(self.report))
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)
        levels = dict((r["ruleId"], r["level"]) for r in run["results"])
        self.assertEqual(levels["SQLI-STRING-BUILD"], "error")
        self.assertEqual(levels["TLS-EXPIRED"], "error")
        first = [r for r in run["results"] if r["ruleId"] == "SQLI-STRING-BUILD"][0]
        self.assertEqual(first["locations"][0]["physicalLocation"]["region"]["startLine"], 5)
        self.assertEqual(
            first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app/dao.py"
        )

    def test_junit_is_valid_xml(self):
        tree = ET.fromstring(outputs.to_junit(self.report))
        self.assertEqual(tree.tag, "testsuites")
        suite = tree.find("testsuite")
        self.assertEqual(suite.get("tests"), "2")
        self.assertEqual(suite.get("failures"), "2")

    def test_markdown_has_grade_and_table(self):
        text = outputs.to_markdown(self.report)
        self.assertIn("Grade", text)
        self.assertIn("| Severity | Rule |", text)
        self.assertIn("SQLI-STRING-BUILD", text)

    def test_csv_has_a_row_per_finding(self):
        rows = outputs.to_csv(self.report).strip().splitlines()
        self.assertEqual(len(rows), 3)

    def test_render_dispatch(self):
        for fmt in ("json", "sarif", "junit", "markdown", "csv", "text", "html"):
            self.assertTrue(outputs.render(self.report, fmt))


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-deps-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, contents):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(contents)
        return path

    def test_known_vulnerable_and_unpinned(self):
        self._write(
            "requirements.txt",
            "pyyaml==5.3\nrequests>=2.0\nflask==2.2.2\ndjango==4.2.7\n",
        )
        findings, stats = deps.audit(self.tmp)
        rules_hit = set(f.rule for f in findings)
        self.assertIn("DEP-KNOWN-VULNERABLE", rules_hit)
        self.assertIn("DEP-UNPINNED", rules_hit)
        titles = " ".join(f.title for f in findings)
        self.assertIn("pyyaml", titles)
        self.assertIn("flask", titles)
        self.assertNotIn("django", titles)
        self.assertEqual(stats["manifests"], 1)

    def test_package_json(self):
        self._write("package.json", json.dumps({"dependencies": {"lodash": "4.17.15"}}))
        findings, _ = deps.audit(self.tmp)
        self.assertTrue(any("lodash" in f.title for f in findings))

    def test_clean_manifest_has_no_findings(self):
        self._write("requirements.txt", "requests==2.32.3\n")
        findings, _ = deps.audit(self.tmp)
        self.assertEqual(findings, [])

    def test_version_helpers(self):
        self.assertTrue(deps._below("5.3", "5.4"))
        self.assertFalse(deps._below("2.17.1", "2.17.1"))
        self.assertEqual(deps._version_tuple("1.2.3-rc1"), (1, 2, 3))


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-config-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_ignore_patterns(self):
        cfg = {"ignore": ["CODE-EVAL-PY", "CONFIG-*", "TRANSPORT-HTTP-URL:docs/*"]}
        findings = [
            Finding(rule="CODE-EVAL-PY", title="t", severity=Severity.HIGH, detail="d", file="a.py"),
            Finding(rule="CONFIG-DEBUG-TRUE", title="t", severity=Severity.HIGH, detail="d", file="a.py"),
            Finding(rule="TRANSPORT-HTTP-URL", title="t", severity=Severity.INFO, detail="d", file="docs/x.md"),
            Finding(rule="TRANSPORT-HTTP-URL", title="t", severity=Severity.INFO, detail="d", file="app/x.py"),
        ]
        kept, ignored = config.filter_findings(cfg, findings)
        self.assertEqual(ignored, 3)
        self.assertEqual([f.file for f in kept], ["app/x.py"])

    def test_baseline_round_trip(self):
        findings = [
            Finding(rule="CODE-EVAL-PY", title="t", severity=Severity.HIGH, detail="d",
                    file="a.py", line=1, evidence="eval(x)"),
            Finding(rule="CODE-EVAL-PY", title="t", severity=Severity.HIGH, detail="d",
                    file="b.py", line=9, evidence="eval(y)"),
        ]
        path = os.path.join(self.tmp, "baseline.json")
        self.assertEqual(config.write_baseline(path, findings[:1]), 1)
        kept, suppressed = config.apply_baseline(findings, config.load_baseline(path))
        self.assertEqual(suppressed, 1)
        self.assertEqual([f.file for f in kept], ["b.py"])

    def test_config_file_is_found_and_merged(self):
        cfg_path = os.path.join(self.tmp, config.CONFIG_NAME)
        config.write_default(cfg_path)
        nested = os.path.join(self.tmp, "src", "deep")
        os.makedirs(nested)
        self.assertEqual(config.find_config(nested), cfg_path)
        loaded = config.load(None, nested)
        self.assertEqual(loaded["fail_on"], "HIGH")
        self.assertTrue(loaded["ignore"])

    def test_bad_config_reports_clearly(self):
        path = os.path.join(self.tmp, "bad.json")
        with open(path, "w") as handle:
            handle.write("{not json")
        with self.assertRaises(config.ConfigError):
            config.load(path)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-cli-")
        with open(os.path.join(self.tmp, "app.py"), "w", encoding="utf-8") as handle:
            handle.write("import os\nos.system(cmd)\nkey = \"AKIAQ7Z2XK4MNP7RTWXY\"\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, fn, *args, **kwargs):
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
            code = fn(*args, **kwargs)
        return code, buffer.getvalue()

    def test_audit_finds_everything_and_fails(self):
        code, text = self._run(cli.run_audit, self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("Grade", text)
        self.assertIn("CMD-OS-SYSTEM", text)

    def test_secrets_command_only_reports_secrets(self):
        code, text = self._run(cli.run_secrets, self.tmp)
        self.assertEqual(code, 1)
        self.assertIn("SECRET-AWS-KEY", text)
        self.assertNotIn("CMD-OS-SYSTEM", text)

    def test_baseline_makes_the_run_clean(self):
        baseline = os.path.join(self.tmp, "baseline.json")
        self._run(cli.run_audit, self.tmp, cli._defaults(write_baseline=baseline))
        code, _ = self._run(cli.run_audit, self.tmp, cli._defaults(baseline=baseline))
        self.assertEqual(code, 0)

    def test_fail_on_controls_the_exit_code(self):
        code, _ = self._run(
            cli.run_audit, self.tmp, cli._defaults(fail_on="CRITICAL", min_severity="LOW")
        )
        self.assertEqual(code, 1)
        code, _ = self._run(cli.run_audit, self.tmp, cli._defaults(fail_on="CRITICAL"))
        self.assertEqual(code, 1)

    def test_reports_are_written_in_every_format(self):
        out = os.path.join(self.tmp, "out")
        code, text = self._run(cli.run_audit, self.tmp, cli._defaults(out=out))
        self.assertEqual(code, 1)
        for name in ("audit-report.html", "audit-report.json", "audit-report.sarif", "audit-report.md"):
            path = os.path.join(out, name)
            self.assertTrue(os.path.isfile(path), name)
        with open(os.path.join(out, "audit-report.sarif"), encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["version"], "2.1.0")

    def test_single_format_to_a_file(self):
        target = os.path.join(self.tmp, "report.md")
        self._run(
            cli.run_audit, self.tmp,
            cli._defaults(format="markdown", output=target, quiet=True),
        )
        self.assertTrue(os.path.isfile(target))

    def test_rules_and_explain(self):
        code, text = self._run(cli.run_rules, cli._defaults())
        self.assertEqual(code, 0)
        self.assertIn("SQLI", text) if False else self.assertIn("CMD-OS-SYSTEM", text)
        code, text = self._run(cli.run_rules, cli._defaults(explain="CODE-EVAL-PY"))
        self.assertEqual(code, 0)
        self.assertIn("How to fix it", text)
        code, _ = self._run(cli.run_rules, cli._defaults(explain="NOPE"))
        self.assertEqual(code, 2)

    def test_init_writes_config_and_workflow(self):
        project = os.path.join(self.tmp, "project")
        os.makedirs(project)
        code, _ = self._run(cli.run_init, cli._defaults(directory=project))
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(os.path.join(project, config.CONFIG_NAME)))
        self.assertTrue(
            os.path.isfile(os.path.join(project, ".github", "workflows", "gensql-defense.yml"))
        )

    def test_version(self):
        code, text = self._run(cli.run_version, cli._defaults())
        self.assertEqual(code, 0)
        self.assertIn("GenSQL Defense", text)

    def test_main_dispatches(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
            code = cli.main(["version"])
        self.assertEqual(code, 0)
        self.assertIn("rules", buffer.getvalue())

    def test_quiet_prints_one_line(self):
        code, text = self._run(cli.run_audit, self.tmp, cli._defaults(quiet=True))
        self.assertEqual(code, 1)
        self.assertEqual(len(text.strip().splitlines()), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class CspTests(unittest.TestCase):
    """A wildcard subdomain or a style-src exception must not be reported."""

    @classmethod
    def setUpClass(cls):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/loose"):
                    csp = "default-src *; object-src 'none'"
                elif self.path.startswith("/http"):
                    csp = "default-src 'self'; script-src 'self' http://cdn.example.com"
                else:
                    csp = (
                        "default-src 'self'; object-src 'none'; "
                        "script-src 'self' https://cdn.example.com *.ethicalads.io; "
                        "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
                    )
                body = b"<html><body>ok</body></html>"
                self.send_response(200)
                self.send_header("Content-Security-Policy", csp)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response(200)
                self.send_header("Allow", "GET, HEAD")
                self.send_header("Content-Length", "0")
                self.end_headers()

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _rules(self, path):
        from defense.webcheck import check_url

        findings, _ = check_url(self.base + path, timeout=5)
        return set(f.rule for f in findings)

    def test_subdomain_wildcard_and_style_unsafe_inline_are_fine(self):
        rules = self._rules("/strict")
        self.assertNotIn("CSP-WILDCARD", rules)
        self.assertNotIn("CSP-UNSAFE-INLINE", rules)
        self.assertNotIn("CSP-NO-OBJECT-SRC", rules)
        self.assertNotIn("XFO-MISSING", rules)  # frame-ancestors covers it

    def test_bare_wildcard_is_reported(self):
        self.assertIn("CSP-WILDCARD", self._rules("/loose"))

    def test_http_source_is_reported(self):
        self.assertIn("CSP-HTTP-SOURCE", self._rules("/http"))


class TlsTests(unittest.TestCase):
    """A self-signed, short-lived certificate must be reported as invalid."""

    @classmethod
    def setUpClass(cls):
        import ssl
        import subprocess
        import threading
        from http.server import ThreadingHTTPServer

        from tests.test_defense import _Handler

        cls.tmp = tempfile.mkdtemp(prefix="gensql-tls-")
        cert = os.path.join(cls.tmp, "cert.pem")
        key = os.path.join(cls.tmp, "key.pem")
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", key, "-out", cert, "-days", "2",
                "-subj", "/CN=localhost",
            ],
            check=True,
            capture_output=True,
        )
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_self_signed_certificate_and_expiry(self):
        from defense.webcheck import check_url

        findings, info = check_url(
            "https://127.0.0.1:%d/safe" % self.port, timeout=8, insecure=True
        )
        rules = set(f.rule for f in findings)
        self.assertIn("TLS-INVALID-CERTIFICATE", rules)
        self.assertIn("TLS-EXPIRING", rules)
        self.assertNotIn("NO-HTTPS", rules)
        self.assertTrue(info.get("tls", {}).get("version"))


class NewOptionTests(unittest.TestCase):
    """quick, --changed, --jobs, --top, --progress and the pyproject fixes."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-new-")
        with open(os.path.join(self.tmp, "app.py"), "w", encoding="utf-8") as handle:
            handle.write("import os\nos.system(cmd)\n")
        with open(os.path.join(self.tmp, "requirements.txt"), "w", encoding="utf-8") as handle:
            handle.write("pyyaml==5.3\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, fn, *args, **kwargs):
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
            code = fn(*args, **kwargs)
        return code, buffer.getvalue()

    def test_quick_merges_code_and_dependencies(self):
        code, text = self._run(cli.run_quick, self.tmp, cli._defaults())
        self.assertEqual(code, 1)
        self.assertIn("quick scan", text)
        self.assertIn("CMD-OS-SYSTEM", text)
        self.assertIn("pyyaml", text)
        self.assertIn("Grade", text)

    def test_jobs_gives_the_same_answer_as_sequential(self):
        from defense import scanner  # noqa: F401 - used below

        for index in range(6):
            path = os.path.join(self.tmp, "m%d.py" % index)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("eval(x)\n")
        one, stats_one = scanner.audit_path(self.tmp, jobs=1)
        many, stats_many = scanner.audit_path(self.tmp, jobs=4)
        self.assertEqual(
            [(f.file, f.line, f.rule) for f in one],
            [(f.file, f.line, f.rule) for f in many],
        )
        self.assertEqual(stats_one["files_scanned"], stats_many["files_scanned"])

    def test_changed_only_scans_new_files(self):
        import subprocess

        repo = os.path.join(self.tmp, "repo")
        os.makedirs(repo)

        def git(*arguments):
            subprocess.run(
                ["git", "-c", "init.defaultBranch=main", "-C", repo] + list(arguments),
                check=True,
                capture_output=True,
            )

        git("init", "-q")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "t")
        with open(os.path.join(repo, "old.py"), "w", encoding="utf-8") as handle:
            handle.write("eval(a)\n")
        git("add", ".")
        git("commit", "-qm", "init")
        with open(os.path.join(repo, "new.py"), "w", encoding="utf-8") as handle:
            handle.write("import os\nos.system(cmd)\n")

        code, text = self._run(
            cli.run_audit, repo, cli._defaults(changed="HEAD")
        )
        self.assertEqual(code, 1)
        self.assertIn("new.py", text)
        self.assertNotIn("old.py", text)

    def test_changed_outside_a_repo_is_an_error(self):
        code, _ = self._run(cli.run_audit, self.tmp, cli._defaults(changed="HEAD"))
        self.assertEqual(code, 2)

    def test_top_limits_the_text_report(self):
        from defense.models import Report
        from defense.report import render_text

        findings = [
            Finding(rule="R%d" % i, title="t", severity=Severity.HIGH, detail="d", file="a.py", line=i + 1)
            for i in range(5)
        ]
        text = render_text(Report(title="t", findings=findings), color=False, limit=2)
        self.assertIn("Showing the 2 most urgent of 5 findings", text)
        self.assertEqual(text.count("[HIGH]"), 2)

    def test_progress_writes_to_stderr(self):
        errors = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(errors):
            cli.run_audit(self.tmp, cli._defaults(progress=True, quiet=True))
        self.assertIn("scanning", errors.getvalue())

    def test_pyproject_metadata_is_not_a_dependency(self):
        project = os.path.join(self.tmp, "proj")
        os.makedirs(project)
        with open(os.path.join(project, "pyproject.toml"), "w", encoding="utf-8") as handle:
            handle.write(
                '[project]\nname = "demo"\nversion = "1.0"\n'
                'requires-python = ">=3.9"\ndescription = "A demo"\n'
                'dependencies = ["requests==2.25.0"]\n'
            )
        findings, _ = deps.audit(project)
        names = " ".join(f.evidence for f in findings)
        self.assertNotIn("requires-python", names)
        self.assertNotIn("description", names)
        self.assertIn("requests", names)

    def test_ext_matches_a_dotfile(self):
        with open(os.path.join(self.tmp, ".env"), "w", encoding="utf-8") as handle:
            handle.write("DB_PASSWORD=hunter2secret\n")
        code, text = self._run(
            cli.run_audit, self.tmp, cli._defaults(ext=".env")
        )
        self.assertEqual(code, 1)
        self.assertIn("SECRET-FILE-IN-PROJECT", text)

    def test_menu_survives_a_failing_command(self):
        import menu

        def boom(*args, **kwargs):
            raise RuntimeError("kaboom")

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            self.assertEqual(menu._call(boom), 2)
        self.assertIn("kaboom", buffer.getvalue())

    def test_harden_quiet_prints_one_line(self):
        outdir = os.path.join(self.tmp, "pack")
        code, text = self._run(cli.run_harden, outdir, cli._defaults(quiet=True))
        self.assertEqual(code, 0)
        self.assertEqual(len(text.strip().splitlines()), 1)


class AuditAndUsabilityTests(unittest.TestCase):
    """Tests for fixed rule hints, category filtering, OSV/PEP508 deps, and beginner/pro options."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-fixes-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, fn, *args, **kwargs):
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
            code = fn(*args, **kwargs)
        return code, buffer.getvalue()

    def test_previously_missed_rule_branches_now_fire(self):
        py_sample = (
            "from jinja2 import Markup\n"
            "html = Markup(user_input)\n"
            "xml = ElementTree.fromstring(blob)\n"
            "r = httpx.get(input())\n"
            "h = hashlib.sha256(pwd.encode()).hexdigest()\n"
            "c = ARC4.new(b'k')\n"
            "ctx.verify_mode = ssl.CERT_NONE\n"
            "iv = '0123456789abcdef'\n"
            "APP_KEY = 'dev'\n"
            "root = '123456'\n"
            "print(password)\n"
            "# token = supersecret123\n"
        )
        py_ids = set(f.rule for f in engine.scan_text(py_sample, "python", "app.py"))
        for expected in (
            "XSS-TEMPLATE-SAFE",
            "XXE-PARSER",
            "SSRF-REQUEST-FROM-INPUT",
            "CRYPTO-PASSWORD-PLAIN-HASH",
            "CRYPTO-LEGACY-CIPHER",
            "CRYPTO-TLS-VERIFY-OFF",
            "CRYPTO-HARDCODED-IV",
            "CONFIG-WEAK-SECRET-KEY",
            "AUTH-HARDCODED-CREDENTIALS",
            "LOG-SENSITIVE-VALUE",
            "EXPOSE-SECRET-IN-COMMENT",
        ):
            self.assertIn(expected, py_ids, expected)

        js_sample = (
            "https.request({ rejectUnauthorized: false });\n"
            "res.cookie('sid', '1', { httpOnly: false });\n"
            "console.log(process.env);\n"
        )
        js_ids = set(f.rule for f in engine.scan_text(js_sample, "javascript", "app.js"))
        self.assertIn("CRYPTO-TLS-VERIFY-OFF", js_ids)
        self.assertIn("CONFIG-COOKIE-INSECURE", js_ids)
        self.assertIn("EXPOSE-ENV-DUMP", js_ids)

        php_sample = "<?php\nrequire $_GET['page'];\nini_set('display_errors = On');\n"
        php_ids = set(f.rule for f in engine.scan_text(php_sample, "php", "app.php"))
        self.assertIn("PHP-INCLUDE-INPUT", php_ids)
        self.assertIn("CONFIG-VERBOSE-ERRORS", php_ids)

    def test_category_filter_is_case_insensitive_and_does_not_leak_sqli(self):
        from defense import scanner

        with open(os.path.join(self.tmp, "app.py"), "w", encoding="utf-8") as handle:
            handle.write(
                'cur.execute(f"SELECT * FROM u WHERE id = {x}")\n'
                "requests.get(url, verify=False)\n"
            )
        findings, _ = scanner.audit_path(self.tmp, categories=["cryptography"])
        found_rules = set(f.rule for f in findings)
        self.assertIn("CRYPTO-TLS-VERIFY-OFF", found_rules)
        self.assertNotIn("SQLI-STRING-BUILD", found_rules)

    def test_pep508_requirements_and_online_osv_integration(self):
        from unittest import mock

        with open(os.path.join(self.tmp, "requirements.txt"), "w", encoding="utf-8") as handle:
            handle.write('urllib3==1.26.0 ; python_version >= "3.8"\n')
        with open(os.path.join(self.tmp, "pyproject.toml"), "w", encoding="utf-8") as handle:
            handle.write('dependencies = ["requests[security]==2.25.0"]\n')

        fake_osv = {
            ("pypi", "urllib3", "1.26.0"): [
                {
                    "id": "GHSA-test-0001",
                    "aliases": ["CVE-2099-0001"],
                    "summary": "Mocked OSV advisory for urllib3",
                    "affected": [{"ranges": [{"events": [{"fixed": "1.26.18"}]}]}],
                }
            ]
        }

        def _mock_osv(eco, name, ver, timeout=8.0):
            return fake_osv.get((eco, name.lower(), ver), [])

        with mock.patch("defense.deps.osv_lookup", side_effect=_mock_osv), \
             mock.patch("defense.deps._latest_version", return_value=None):
            findings, stats = deps.audit(self.tmp, online=True)

        rules_hit = set(f.rule for f in findings)
        self.assertNotIn("DEP-UNPINNED", rules_hit)
        self.assertIn("DEP-KNOWN-VULNERABLE", rules_hit)
        self.assertTrue(any("CVE-2099-0001" in f.title for f in findings))
        self.assertTrue(any("requests" in f.title for f in findings))
        self.assertTrue(stats["online"])

    def test_changed_works_from_subdirectory(self):
        import subprocess

        repo = os.path.join(self.tmp, "repo")
        sub = os.path.join(repo, "sub")
        os.makedirs(sub)

        def git(*arguments):
            subprocess.run(
                ["git", "-c", "init.defaultBranch=main", "-C", repo] + list(arguments),
                check=True, capture_output=True,
            )

        git("init", "-q")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "t")
        with open(os.path.join(repo, "root_only.py"), "w", encoding="utf-8") as handle:
            handle.write("eval(a)\n")
        git("add", ".")
        git("commit", "-qm", "init")
        with open(os.path.join(sub, "changed_sub.py"), "w", encoding="utf-8") as handle:
            handle.write("eval(b)\n")
        with open(os.path.join(repo, "root_changed.py"), "w", encoding="utf-8") as handle:
            handle.write("eval(c)\n")

        code, text = self._run(cli.run_audit, sub, cli._defaults(changed="HEAD"))
        self.assertEqual(code, 1)
        self.assertIn("changed_sub.py", text)
        self.assertNotIn("root_changed.py", text)

    def test_presets_no_fix_lowercase_severity_and_explain_all(self):
        with open(os.path.join(self.tmp, "app.py"), "w", encoding="utf-8") as handle:
            lines = ['cur.execute(f"SELECT * FROM u WHERE id = {x}")']
            lines += ['print("http://internal-service.corp/%d" % i)' for i in range(12)]
            handle.write("\n".join(lines) + "\n")

        # Beginner preset caps to 10 findings, skips INFO, prints tip
        args_beg = cli.build_parser().parse_args(["audit", self.tmp, "--preset", "beginner", "--fail-on", "high"])
        code_beg, text_beg = self._run(cli.run_audit, self.tmp, args_beg)
        self.assertEqual(code_beg, 1)
        self.assertIn("Tip: start with", text_beg)
        self.assertNotIn("[INFO]", text_beg)

        # Pro preset includes INFO, applies --no-fix
        args_pro = cli.build_parser().parse_args(["audit", self.tmp, "--preset", "pro", "--no-fix"])
        code_pro, text_pro = self._run(cli.run_audit, self.tmp, args_pro)
        self.assertEqual(code_pro, 1)
        self.assertIn("[INFO]", text_pro)
        self.assertNotIn("  fix:", text_pro)

        # all subparser accepts --jobs and --top
        args_all = cli.build_parser().parse_args(["all", "--path", self.tmp, "--out", os.path.join(self.tmp, "rep"), "--jobs", "2", "--top", "3", "--quiet"])
        code_all, _ = self._run(cli.run_all, args_all)
        self.assertEqual(code_all, 1)

        # rules --explain works for specialized rules + --category + --search
        for rid in ("SQLI-STRING-BUILD", "SECRET-AWS-KEY", "DEP-KNOWN-VULNERABLE", "TLS-EXPIRING"):
            rc, txt = self._run(cli.run_rules, cli._defaults(explain=rid))
            self.assertEqual(rc, 0, rid)
            self.assertIn("How to fix it", txt, rid)

        rc_cat, txt_cat = self._run(cli.run_rules, cli._defaults(category=["cryptography"]))
        self.assertEqual(rc_cat, 0)
        self.assertIn("CRYPTO-WEAK-HASH", txt_cat)
        self.assertNotIn("XSS-INNERHTML", txt_cat)

        rc_search, txt_search = self._run(cli.run_rules, cli._defaults(search="pickle"))
        self.assertEqual(rc_search, 0)
        self.assertIn("DESERIALIZE-PICKLE", txt_search)


class CatalogueTests(unittest.TestCase):
    """The rule browser must cover everything the audit can report."""

    def test_catalogue_includes_secret_patterns(self):
        entries = rules.catalogue()
        ids = set(rule.id for rule in entries)
        self.assertIn("SECRET-AWS-KEY", ids)
        self.assertIn("SECRET-PRIVATE-KEY", ids)
        self.assertIn("SECRET-FILE-IN-PROJECT", ids)
        self.assertGreater(len(entries), len(rules.RULES))

    def test_secret_severity_matches_the_scanner(self):
        from defense import secrets

        for rule_id, _title, severity, _pattern, _cwe, _fix in secrets.PATTERNS:
            explained = rules.explain_rule(rule_id)
            self.assertIsNotNone(explained, rule_id)
            self.assertEqual(explained.severity, severity, rule_id)
            self.assertEqual(explained.category, "Secrets", rule_id)

    def test_secrets_is_a_category(self):
        self.assertIn("Secrets", rules.CATEGORIES)

    def test_cli_lists_and_searches_secrets(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cli.run_rules(cli._defaults(category=["Secrets"]))
        text = buffer.getvalue()
        secret_count = sum(1 for rule in rules.catalogue() if rule.category == "Secrets")
        self.assertIn("SECRET-AWS-KEY", text)
        self.assertIn("%d of %d rule(s) shown" % (secret_count, len(rules.catalogue())), text)

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cli.run_rules(cli._defaults(search="aws"))
        self.assertIn("SECRET-AWS-KEY", buffer.getvalue())

    def test_category_filter_is_case_insensitive(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            cli.run_rules(cli._defaults(category=["injection"]))
        text = buffer.getvalue()
        self.assertIn("SQLI-STRING-BUILD", text)
        self.assertIn("CODE-EVAL-PY", text)


class PresetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-preset-")
        for index in range(14):
            path = os.path.join(self.tmp, "f%d.py" % index)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("eval(x)\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, **kwargs):
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(io.StringIO()):
            code = cli.run_audit(self.tmp, cli._defaults(**kwargs))
        return code, buffer.getvalue()

    def test_beginner_limits_to_ten_and_keeps_fixes(self):
        _code, text = self._run(preset="beginner", no_color=True)
        self.assertIn("Showing the 10 most urgent of 14", text)
        self.assertIn("fix:", text)

    def test_pro_shows_everything(self):
        _code, text = self._run(preset="pro", no_color=True)
        self.assertNotIn("Showing the", text)
        self.assertEqual(text.count("[HIGH]"), 14)

    def test_no_fix_hides_the_fix_paragraphs(self):
        _code, text = self._run(top=1, no_fix=True, no_color=True)
        self.assertNotIn("fix:", text)
        _code, text = self._run(top=1, no_color=True)
        self.assertIn("fix:", text)

    def test_preset_does_not_override_an_explicit_flag(self):
        _code, text = self._run(preset="beginner", top=3, no_color=True)
        self.assertIn("Showing the 3 most urgent of 14", text)


class ModernRuleTests(unittest.TestCase):
    """The 2026-era checks: modern keys, supply chain, ML code."""

    def _scan(self, text, language="text", name="sample"):
        from defense import engine

        return set(f.rule for f in engine.scan_text(text, language, name))

    def test_modern_api_keys(self):
        from defense import secrets

        samples = {
            "SECRET-OPENAI": 'k = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx"',
            "SECRET-ANTHROPIC": 'k = "sk-ant-api03-AbCdEfGhIjKlMnOpQrSt"',
            "SECRET-HUGGINGFACE": 't = "hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345"',
            "SECRET-TELEGRAM": 't = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"',
            "SECRET-DISCORD": 't = "MTAxOGE0NzI5MjM0NTY3ODkw.GhIjKl.MnOpQrStUvWxYz0123456789abc"',
        }
        for expected, text in samples.items():
            found = set(f.rule for f in secrets.scan_text(text, "x.py"))
            self.assertIn(expected, found, text)

    def test_anthropic_key_is_not_reported_as_openai(self):
        from defense import secrets

        found = set(f.rule for f in secrets.scan_text('k = "sk-ant-api03-AbCdEfGhIjKlMnOpQrSt"', "x.py"))
        self.assertNotIn("SECRET-OPENAI", found)

    def test_service_account_file(self):
        from defense import secrets

        text = '{"type": "service_account", "project_id": "x", "private_key": "-----BEGIN"}'
        found = set(f.rule for f in secrets.scan_text(text, "creds.json"))
        self.assertIn("SECRET-GCP-SERVICE-ACCOUNT", found)

    def test_action_pinned_to_tag_is_flagged(self):
        rules = self._scan("      - uses: actions/checkout@v4\n")
        self.assertIn("CI-UNPINNED-ACTION", rules)

    def test_action_pinned_to_a_sha_is_fine(self):
        rules = self._scan("      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n")
        self.assertNotIn("CI-UNPINNED-ACTION", rules)

    def test_curl_pipe_and_write_all(self):
        rules = self._scan("        run: curl -sSL https://x/install.sh | bash\npermissions: write-all\n")
        self.assertIn("CI-CURL-PIPE", rules)
        self.assertIn("CI-WRITE-ALL-PERMISSIONS", rules)

    def test_credential_in_a_workflow(self):
        rules = self._scan('          API_TOKEN: "ghp_9d8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d"\n')
        self.assertIn("CI-PLAINTEXT-SECRET", rules)

    def test_secret_reference_is_not_a_plaintext_secret(self):
        rules = self._scan('          API_TOKEN: ${{ secrets.API_TOKEN }}\n')
        self.assertNotIn("CI-PLAINTEXT-SECRET", rules)

    def test_dockerfile_rules(self):
        rules = self._scan("FROM python:latest\nADD https://example.com/a.tgz /a/\n")
        self.assertIn("CI-DOCKER-LATEST", rules)
        self.assertIn("CI-DOCKER-ADD-URL", rules)

    def test_insecure_package_index(self):
        rules = self._scan("RUN pip install --trusted-host pypi.example.com flask\n")
        self.assertIn("CI-INSECURE-INDEX", rules)

    def test_ml_rules(self):
        rules = self._scan("model = AutoModel.from_pretrained('m', trust_remote_code=True)\n",
                           "python", "m.py")
        self.assertIn("AI-TRUST-REMOTE-CODE", rules)

        flagged = self._scan("state = torch.load('w.pt')\n", "python", "m.py")
        self.assertIn("AI-TORCH-LOAD", flagged)

        safe = self._scan("state = torch.load('w.pt', weights_only=True)\n", "python", "m.py")
        self.assertNotIn("AI-TORCH-LOAD", safe)

    def test_dockerfile_is_scanned_at_all(self):
        import tempfile
        import shutil

        tmp = tempfile.mkdtemp(prefix="gensql-docker-")
        try:
            with open(os.path.join(tmp, "Dockerfile"), "w", encoding="utf-8") as handle:
                handle.write("FROM python:latest\n")
            findings, stats = scanner.audit_path(tmp)
            self.assertIn("Dockerfile", [f.file for f in findings])
            self.assertEqual(stats["files_scanned"], 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class InfrastructureTests(unittest.TestCase):
    """Kubernetes, Terraform and compose manifests."""

    def _scan(self, text):
        from defense import engine

        return set(f.rule for f in engine.scan_text(text, "text", "manifest"))

    def test_privileged_container(self):
        self.assertIn("IAC-PRIVILEGED-CONTAINER", self._scan("          privileged: true\n"))

    def test_hostpath_mount(self):
        self.assertIn("IAC-HOSTPATH-MOUNT", self._scan("          hostPath:\n            path: /\n"))

    def test_container_running_as_root(self):
        self.assertIn("IAC-CONTAINER-RUNS-AS-ROOT", self._scan("            runAsUser: 0\n"))

    def test_open_ingress(self):
        self.assertIn("IAC-OPEN-INGRESS", self._scan('    cidr_blocks = ["0.0.0.0/0"]\n'))

    def test_public_bucket(self):
        self.assertIn("IAC-PUBLIC-STORAGE", self._scan('  acl    = "public-read"\n'))

    def test_hardened_manifest_is_quiet(self):
        text = (
            "          securityContext:\n"
            "            privileged: false\n"
            "            runAsNonRoot: true\n"
            "            runAsUser: 10001\n"
        )
        self.assertEqual(set(), self._scan(text))


class SbomTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.tmp = tempfile.mkdtemp(prefix="gensql-sbom-")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, text):
        with open(os.path.join(self.tmp, name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_components_and_purls(self):
        from defense import sbom

        self._write("requirements.txt", "requests==2.31.0\nflask>=2.0\n")
        self._write("package.json", '{"dependencies": {"lodash": "4.17.21"}}')
        document = sbom.build(self.tmp)
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.5")
        purls = [c["purl"] for c in document["components"]]
        self.assertIn("pkg:pypi/requests@2.31.0", purls)
        self.assertIn("pkg:npm/lodash@4.17.21", purls)
        self.assertIn("pkg:pypi/flask", purls)  # a range has no concrete version

    def test_write_creates_a_json_file(self):
        from defense import sbom

        self._write("requirements.txt", "django==4.2.7\n")
        path = sbom.write(self.tmp, os.path.join(self.tmp, "out", "sbom.json"))
        self.assertTrue(os.path.isfile(path))
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
        self.assertEqual(len(document["components"]), 1)
        self.assertEqual(document["components"][0]["name"], "django")

    def test_cli_command(self):
        self._write("requirements.txt", "requests==2.31.0\n")
        target = os.path.join(self.tmp, "cli.json")
        code = cli.run_sbom(self.tmp, cli._defaults(output=target, quiet=True))
        self.assertEqual(code, 0)
        self.assertTrue(os.path.isfile(target))

    def test_missing_path_is_reported(self):
        self.assertEqual(cli.run_sbom(os.path.join(self.tmp, "nope"), cli._defaults(quiet=True)), 2)


class BannerTests(unittest.TestCase):
    def test_plain_has_no_escape_codes(self):
        from defense import banner

        text = banner.plain()
        self.assertIn("Jeevraj", text)
        self.assertNotIn("\033", text)

    def test_piped_output_is_static(self):
        import io

        from defense import banner

        stream = io.StringIO()
        banner.play(stream)
        self.assertNotIn("\033[?25l", stream.getvalue())

    def test_animation_restores_the_cursor(self):
        import io

        from defense import banner

        stream = io.StringIO()
        banner.animate(stream, frames=2, delay=0)
        self.assertIn(banner.HIDE_CURSOR, stream.getvalue())
        self.assertTrue(stream.getvalue().endswith(banner.SHOW_CURSOR))


class NewRuleTests(unittest.TestCase):
    """The rule additions: what they catch, and what they must leave alone."""

    def _ids(self, text, language="python"):
        from defense import scanner
        rule_ids = set(f.rule for f in engine.scan_text(text, language, "sample.py"))
        rule_ids |= set(f.rule for f in scanner.scan_text(text, language, "sample.py"))
        return rule_ids

    def test_command_injection_additions(self):
        ids = self._ids(
            'os.execl("/bin/sh", cmd, arg)\n'
            "subprocess.run([user_cmd, \"-l\"])\n"
            'subprocess.run("git log " + name)\n'
        )
        self.assertIn("CMD-OS-EXEC-FAMILY", ids)
        self.assertIn("CMD-ARG-INJECTION", ids)
        self.assertIn("CMD-STRING-COMMAND", ids)

    def test_dynamic_import_from_a_name(self):
        self.assertIn("CODE-DYNAMIC-IMPORT", self._ids("mod = __import__(name)\n"))
        self.assertNotIn("CODE-DYNAMIC-IMPORT", self._ids("__import__('json')\n"))
        self.assertNotIn("CODE-DYNAMIC-IMPORT", self._ids("import importlib\nimportlib.import_module('json')\n"))

    def test_xpath_and_urlopen_from_input(self):
        ids = self._ids(
            "forum.xpath(f\"//user[@name='{name}']\")\n"
            "urllib.request.urlopen(request.args['url'])\n"
        )
        self.assertIn("XPATH-INJECTION", ids)
        self.assertIn("SSRF-URLLIB-FROM-INPUT", ids)

    def test_ruby_and_dom_rules(self):
        self.assertIn("CMD-BACKTICK-RB", self._ids("result = `ls #{dir}`\n", "ruby"))
        self.assertIn("CMD-RB-SYSTEM-INTERP", self._ids('system("cat #{file}")\n', "ruby"))
        self.assertIn("XSS-LOCATION-HREF", self._ids("location.href = next\n", "javascript"))
        self.assertIn("XSS-LOCATION-HREF", self._ids("location.assign('/a' + path)\n", "javascript"))

    def test_literal_targets_are_left_alone(self):
        ids = self._ids(
            "subprocess.run([BINARY, '-l'])\n"
            "subprocess.run([sys.executable, 'x'])\n"
            "subprocess.run(['git', 'log', '-n', str(n)])\n"
            "tree.xpath('//user[@name=\"me\"]')\n"
            "urllib.request.urlopen('https://example.com/x')\n"
        )
        for rule in ("CMD-ARG-INJECTION", "CMD-STRING-COMMAND", "XPATH-INJECTION",
                     "SSRF-URLLIB-FROM-INPUT"):
            self.assertNotIn(rule, ids)
        self.assertNotIn("XSS-LOCATION-HREF", self._ids("location.href = '/home'\n", "javascript"))

    def test_format_map_counts_as_dynamic_sql(self):
        from defense import scanner
        findings = scanner.scan_text(
            "cursor.execute(\"SELECT x FROM t WHERE a = '{v}'\".format_map(v))\n",
            "python", "sample.py",
        )
        self.assertTrue(any(f.rule == "SQLI-STRING-BUILD" for f in findings))
        self.assertIn("format_map", findings[0].title)

    def test_new_secret_patterns(self):
        ids = self._ids(
            'GITHUB_PAT = "github_pat_11ABCDEFG0abcdefghijkl_" + "x"\n'
            "PYPI_TOKEN = 'pypi-AgEIcHlwaS5vcmcCJDUwY2Q3NzI1'\n"
            'DO_TOKEN = "dop_v1_' + "a" * 64 + '"\n'
        )
        self.assertIn("SECRET-GITHUB-FINE-GRAINED", ids)
        self.assertIn("SECRET-PYPI-TOKEN", ids)
        self.assertIn("SECRET-DIGITALOCEAN", ids)
        # a placeholder must not be reported for any of them
        self.assertNotIn("SECRET-PYPI-TOKEN", self._ids("PYPI_TOKEN = 'pypi-your-token-here'\n"))
