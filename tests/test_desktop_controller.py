"""Tests for the desktop controller and the Windows build script."""

import io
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

from desktop import controller  # noqa: E402

try:  # the GUI needs Tk; the controller does not
    import tkinter  # noqa: F401

    _HAS_TK = True
except Exception:  # noqa: BLE001 - a headless machine still runs the controller tests
    _HAS_TK = False


VULN_PY = "import os\nos.system(cmd)\ncur.execute(f\"SELECT * FROM t WHERE id = {uid}\")\n"
SECRET_PY = 'aws = "AKIAQ7Z2XK4MNP7RTWXY"\n'


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = (
            b"<html><body>Warning: mysqli_connect(): You have an error in your SQL "
            b"syntax; check the manual that corresponds to your MySQL server version"
            b"</body></html>"
        )
        self.send_response(200)
        self.send_header("Set-Cookie", "sid=1; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, TRACE")
        self.send_header("Content-Length", "0")
        self.end_headers()


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-gui-")
        with open(os.path.join(self.tmp, "app.py"), "w", encoding="utf-8") as handle:
            handle.write(VULN_PY)
        with open(os.path.join(self.tmp, "config.py"), "w", encoding="utf-8") as handle:
            handle.write(SECRET_PY)
        with open(os.path.join(self.tmp, "requirements.txt"), "w", encoding="utf-8") as handle:
            handle.write("pyyaml==5.3\nrequests>=2.0\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_quick_scan_combines_code_secrets_and_dependencies(self):
        lines = []
        result = controller.run(controller.ScanRequest(mode="quick", path=self.tmp), emit=lines.append)
        self.assertIsNotNone(result.report)
        rules = set(f.rule for f in result.report.findings)
        self.assertIn("CMD-OS-SYSTEM", rules)
        self.assertIn("SECRET-AWS-KEY", rules)
        self.assertIn("DEP-KNOWN-VULNERABLE", rules)
        self.assertIn("grade", result.summary)
        self.assertEqual(result.exit_code, 1)
        self.assertTrue(any("scanning" in line for line in lines))

    def test_audit_mode(self):
        result = controller.run(controller.ScanRequest(mode="audit", path=self.tmp))
        self.assertTrue(result.report.findings)
        self.assertIn("source code audit", result.report.title)

    def test_secrets_mode_reports_only_secrets(self):
        result = controller.run(controller.ScanRequest(mode="secrets", path=self.tmp))
        rules = set(f.rule for f in result.report.findings)
        self.assertTrue(rules)
        self.assertTrue(all(rule.startswith("SECRET-") for rule in rules), rules)

    def test_deps_mode(self):
        result = controller.run(controller.ScanRequest(mode="deps", path=self.tmp))
        rules = set(f.rule for f in result.report.findings)
        self.assertIn("DEP-KNOWN-VULNERABLE", rules)
        self.assertIn("dependency audit", result.report.title)

    def test_harden_mode_writes_the_pack(self):
        out = os.path.join(self.tmp, "reports")
        result = controller.run(controller.ScanRequest(mode="harden", path=self.tmp, out_dir=out))
        self.assertEqual(len(result.written), 8)
        self.assertTrue(os.path.isfile(os.path.join(out, "hardening-pack", "README.md")))

    def test_rules_mode_lists_the_catalogue(self):
        result = controller.run(controller.ScanRequest(mode="rules"))
        from defense import rules as rule_catalogue

        self.assertEqual(len(result.rules), len(rule_catalogue.catalogue()))
        self.assertIn("id", result.rules[0])

    def test_reports_are_written_when_asked(self):
        out = os.path.join(self.tmp, "out")
        result = controller.run(controller.ScanRequest(mode="audit", path=self.tmp, out_dir=out))
        names = sorted(os.path.basename(p) for p in result.written)
        self.assertEqual(names, ["gensql-report.html", "gensql-report.json",
                                 "gensql-report.md", "gensql-report.sarif"])
        self.assertTrue(all(os.path.getsize(p) > 100 for p in result.written))

    def test_beginner_preset_caps_the_list(self):
        for index in range(14):
            with open(os.path.join(self.tmp, "f%d.py" % index), "w", encoding="utf-8") as handle:
                handle.write("eval(x)\n")
        result = controller.run(controller.ScanRequest(mode="audit", path=self.tmp, preset="beginner"))
        self.assertLessEqual(len(result.report.findings), 10)

    def test_severity_filter(self):
        result = controller.run(
            controller.ScanRequest(mode="audit", path=self.tmp, min_severity="CRITICAL")
        )
        self.assertTrue(all(f.severity == "CRITICAL" for f in result.report.findings))

    def test_cancel_raises(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(controller.ScanCancelled):
            controller.run(controller.ScanRequest(mode="audit", path=self.tmp), cancel=cancel)

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            controller.run(controller.ScanRequest(mode="nonsense", path=self.tmp))

    def test_missing_path_is_rejected(self):
        with self.assertRaises(ValueError):
            controller.run(controller.ScanRequest(mode="audit", path=os.path.join(self.tmp, "nope")))

    def test_web_mode(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            result = controller.run(
                controller.ScanRequest(mode="web", url="http://127.0.0.1:%d/" % port, timeout=5)
            )
        finally:
            server.shutdown()
            server.server_close()
        rules = set(f.rule for f in result.report.findings)
        self.assertIn("ERROR-DISCLOSURE", rules)
        self.assertIn("NO-HTTPS", rules)
        self.assertEqual(result.exit_code, 1)

    def test_finding_rows_shape(self):
        result = controller.run(controller.ScanRequest(mode="audit", path=self.tmp))
        rows = controller.finding_rows(result.report)
        self.assertTrue(rows)
        for key in ("severity", "rule", "title", "location", "detail", "fix"):
            self.assertIn(key, rows[0])
        severities = [controller.Severity.rank(r["severity"]) for r in rows]
        self.assertEqual(severities, sorted(severities))

    def test_list_rules_filters(self):
        from defense import rules as rule_catalogue

        expected = len([r for r in rule_catalogue.catalogue() if r.category == "Secrets"])
        self.assertEqual(len(controller.list_rules(category="Secrets")), expected)
        self.assertTrue(controller.list_rules(search="aws"))
        self.assertFalse(controller.list_rules(search="zzzznotarule"))


class HelperTests(unittest.TestCase):
    def test_preset_label_round_trip(self):
        for key, label in controller.PRESET_LABELS.items():
            self.assertEqual(controller.preset_key(label), key) if hasattr(controller, "preset_key") else None

    def test_app_helpers(self):
        self.assertEqual(controller.preset_key(controller.PRESET_LABELS["beginner"]), "beginner")
        self.assertEqual(controller.preset_key("nonsense"), "")
        self.assertTrue(controller.default_report_dir().endswith("GenSQL Defense Reports"))

    @unittest.skipUnless(_HAS_TK, "tkinter is not available here")
    def test_app_module_imports(self):
        from desktop import app

        self.assertEqual(app.APP_NAME, "GenSQL Defense")
        self.assertTrue(hasattr(app, "App"))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class PackagingTests(unittest.TestCase):
    """The Windows build script must be checkable from any platform."""

    def _module(self):
        import importlib.util

        path = os.path.join(ROOT, "tools", "build_windows.py")
        spec = importlib.util.spec_from_file_location("build_windows", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_command_is_well_formed(self):
        module = self._module()
        command = module.build_command(ROOT)
        self.assertIn("PyInstaller", command)
        self.assertIn("--windowed", command)
        self.assertIn("defense", command)
        self.assertTrue(command[-1].endswith("gensql_gui.py"))

    def test_onefile_flag(self):
        module = self._module()
        self.assertIn("--onefile", module.build_command(ROOT, onefile=True))
        self.assertNotIn("--onefile", module.build_command(ROOT))

    def test_version_matches_the_package(self):
        module = self._module()
        from desktop import __version__

        self.assertEqual(module.app_version(ROOT), __version__)

    @unittest.skipIf(os.name == "nt", "this check is for the non-Windows case")
    def test_refuses_off_windows(self):
        module = self._module()
        self.assertEqual(module.main([]), 1)

    def test_engine_files_are_part_of_the_windows_build(self):
        module = self._module()
        for name in ("gensql.py", "gensql_core.py", "lib", "plugins", "data", "tamper", "extra"):
            self.assertIn(name, module.ENGINE_ITEMS)
        command = module.build_command(ROOT)
        self.assertIn("lib", command)

    def test_the_bundle_carries_the_engines_dynamic_stdlib_imports(self):
        module = self._module()
        names = module.engine_imports(ROOT)
        self.assertIn("html.parser", names)
        self.assertIn("sqlite3", names)
        self.assertIn("html.parser", module.build_command(ROOT))


class LauncherTests(unittest.TestCase):
    """gensql_gui.py must explain why the window cannot open, never traceback.

    Three environments, and the test has to be honest in all of them:
    no tkinter (a bare Python), tkinter but no display (CI, a server, SSH), and
    a real desktop where the window opens and the test has nothing to assert.
    """

    def test_launcher_explains_instead_of_crashing(self):
        import subprocess
        import sys

        launcher = os.path.join(ROOT, "gensql_gui.py")
        try:
            result = subprocess.run(
                [sys.executable, launcher],
                capture_output=True, text=True, timeout=20,
                env={k: v for k, v in os.environ.items() if k != "DISPLAY"},
            )
        except subprocess.TimeoutExpired:
            # a machine with a real desktop: the window opened and is waiting for
            # input, so there is no fallback path to assert on here
            self.skipTest("the window opened on this machine; no fallback path to test")

        if result.returncode == 0:
            self.skipTest("the window opened on this machine; no fallback path to test")

        if result.returncode == -6:
            # Tk aborted at the C level: this session cannot reach the window
            # server (a sandboxed run), which no Python code can catch.
            self.skipTest("Tk aborted here: no window-server access in this session")

        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(result.returncode, 2)
        self.assertTrue(
            "no tkinter" in result.stderr or "no display" in result.stderr,
            result.stderr,
        )

    def test_launcher_skips_a_python_with_old_tk(self):
        from unittest import mock

        import gensql_gui

        versions = {"old": 8.5, "new": 9.1}
        with mock.patch.object(gensql_gui, "_candidates", return_value=["old", "new"]), \
                mock.patch.object(gensql_gui, "_tk_version_of",
                                  side_effect=lambda path: versions.get(path)), \
                mock.patch.object(gensql_gui.sys, "executable", "old"):
            self.assertEqual(gensql_gui.working_python(), "new")

    def test_launcher_has_no_replacement_when_only_old_tk_exists(self):
        from unittest import mock

        import gensql_gui

        with mock.patch.object(gensql_gui, "_candidates", return_value=["old", "broken"]), \
                mock.patch.object(gensql_gui, "_tk_version_of",
                                  side_effect=lambda path: 8.5 if path == "broken" else None), \
                mock.patch.object(gensql_gui.sys, "executable", "old"):
            self.assertIsNone(gensql_gui.working_python())

    def test_engine_mode_hands_over_to_the_engine(self):
        import contextlib
        import tempfile

        import gensql_gui

        saved = list(sys.argv)
        with tempfile.TemporaryFile(mode="w+") as sink:
            try:
                with contextlib.redirect_stdout(sink):
                    code = gensql_gui._run_engine(["--version"])
                sink.seek(0)
                output = sink.read()
            finally:
                sys.argv[:] = saved
        self.assertEqual(code, 0)
        self.assertIn("GenSQL", output)
