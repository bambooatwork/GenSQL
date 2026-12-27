"""Tests for the attack runner and for the window that drives both sections."""

import os
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from desktop import attack  # noqa: E402
from desktop.attack import AttackRequest  # noqa: E402

ENGINE = os.path.join(ROOT, "gensql.py")

SAMPLE = [
    "\x1b[36m[10:00:00] [INFO] testing connection to the target URL\x1b[0m",
    "[10:00:00] [INFO] GET parameter 'name' appears to be 'AND boolean-based blind' injectable",
    "[10:00:00] [INFO] GET parameter 'name' is vulnerable",
    "GENSQL identified the following injection point(s) with a total of 42 HTTP(s) requests:",
    "---",
    "Parameter: name (GET)",
    "    Type: boolean-based blind",
    "    Title: AND boolean-based blind - WHERE or HAVING clause",
    "    Payload: name=1' AND 2372=2372 AND 'kjjS'='kjjS",
    "    Type: error-based",
    "---",
    "[10:00:00] [INFO] the back-end DBMS is MySQL",
    "web application technology: Apache 2.4",
    "back-end DBMS: MySQL >= 5.6",
    "banner: '8.0.35'",
    "[10:00:00] [ERROR] unable to retrieve the database names",
]


def _fake_engine(folder, body, name="fake_engine.py"):
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    return path


class CommandTests(unittest.TestCase):
    def request(self, **values):
        base = dict(goal="quick", url="127.0.0.1:8080/page?id=1", authorised=True)
        base.update(values)
        return AttackRequest(**base)

    def test_quick_command_shape(self):
        command = attack.build_command(self.request(), python="python3", engine=ENGINE)
        self.assertEqual(command[0], "python3")
        self.assertEqual(command[1], ENGINE)
        self.assertIn("http://127.0.0.1:8080/page?id=1", command)
        self.assertIn("--batch", command)

    def test_permission_is_required(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(authorised=False), engine=ENGINE)

    def test_address_is_required(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(url="   "), engine=ENGINE)

    def test_https_is_kept(self):
        command = attack.build_command(self.request(url="https://example.test/a?id=1"), engine=ENGINE)
        self.assertIn("https://example.test/a?id=1", command)
        self.assertNotIn("http://https://example.test/a?id=1", command)

    def test_post_needs_a_body(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(method="POST"), engine=ENGINE)

    def test_post_body_is_sent(self):
        command = attack.build_command(
            self.request(method="POST", data="user=a&pass=b"), engine=ENGINE
        )
        self.assertEqual(command[command.index("-f") + 1], "user=a&pass=b")

    def test_table_needs_a_name(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(goal="table"), engine=ENGINE)

    def test_table_arguments(self):
        command = attack.build_command(
            self.request(goal="table", database="shop", table="users"), engine=ENGINE
        )
        self.assertIn("--dump", command)
        self.assertEqual(command[command.index("-D") + 1], "shop")
        self.assertEqual(command[command.index("-T") + 1], "users")

    def test_own_options_are_used(self):
        command = attack.build_command(
            self.request(goal="own", extra="--dbs --threads 4"), engine=ENGINE
        )
        self.assertIn("--dbs", command)
        self.assertEqual(command[command.index("--threads") + 1], "4")

    def test_own_options_preserve_repeated_values(self):
        command = attack.build_command(
            self.request(goal="own", extra="-H 'X-One: a' -H 'X-Two: b' --threads 4"), engine=ENGINE
        )
        self.assertEqual(command.count("-H"), 2)
        self.assertEqual(command[-2:], ["--threads", "4"])

    def test_frozen_build_runs_companion_executable_directly(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as folder:
            engine = _fake_engine(folder, "", name="gensql-cli.exe")
            with mock.patch.object(attack.sys, "frozen", True, create=True):
                command = attack.build_command(self.request(), engine=engine)
            self.assertEqual(command[:2], [engine, "-u"])

    def test_frozen_build_runs_a_python_engine_through_its_own_binary(self):
        from unittest import mock
        with mock.patch.object(attack.sys, "frozen", True, create=True):
            command = attack.build_command(self.request(), engine=ENGINE)
        self.assertEqual(command[:3], [attack.sys.executable, "--engine", "-u"])
        self.assertEqual(command.count("-u"), 1)
        self.assertIn("http://127.0.0.1:8080/page?id=1", command)

    def test_own_options_need_text(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(goal="own"), engine=ENGINE)

    def test_own_options_reject_the_wizard(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(goal="own", extra="--wizard"), engine=ENGINE)

    def test_own_options_reject_broken_quotes(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(goal="own", extra="--cookie 'abc"), engine=ENGINE)

    def test_chosen_level_overrides_the_goal_default(self):
        command = attack.build_command(
            self.request(goal="standard", level="3"), engine=ENGINE
        )
        self.assertEqual(command[command.index("--level") + 1], "3")
        self.assertEqual(command.count("--level"), 1)

    def test_optional_fields_are_added(self):
        command = attack.build_command(
            self.request(cookie="sid=1", param="id", technique="b", tamper="randomcase",
                         proxy="http://127.0.0.1:8080", dbms="MySQL", level="2", risk="1"),
            engine=ENGINE,
        )
        self.assertEqual(command[command.index("--cookie") + 1], "sid=1")
        self.assertEqual(command[command.index("-p") + 1], "id")
        self.assertEqual(command[command.index("--technique") + 1], "B")
        self.assertEqual(command[command.index("--tamper") + 1], "randomcase")
        self.assertEqual(command[command.index("--proxy") + 1], "http://127.0.0.1:8080")
        self.assertEqual(command[command.index("--dbms") + 1], "MySQL")

    def test_missing_engine_is_reported(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(), engine=os.path.join(ROOT, "nope.py"))

    def test_unknown_goal_is_rejected(self):
        with self.assertRaises(ValueError):
            attack.build_command(self.request(goal="nonsense"), engine=ENGINE)

    def test_command_text_is_quoted(self):
        text = attack.command_text(["python3", "gensql.py", "-f", "a=1&b=2"])
        self.assertEqual(text, "python3 gensql.py -f 'a=1&b=2'")

    def test_engine_path_points_at_the_script(self):
        self.assertTrue(os.path.isfile(attack.engine_path()))
        self.assertTrue(attack.engine_available())


class OutputTests(unittest.TestCase):
    def test_strip_ansi(self):
        self.assertEqual(attack.strip_ansi("\x1b[32mok\x1b[0m"), "ok")

    def test_summary_reads_the_output(self):
        summary = attack.summarise(SAMPLE)
        self.assertEqual(summary["parameter"], "name")
        self.assertIn("boolean-based blind", summary["types"])
        self.assertIn("error-based", summary["types"])
        self.assertTrue(summary["vulnerable"])
        self.assertEqual(summary["dbms"], "MySQL >= 5.6")
        self.assertEqual(summary["banner"], "8.0.35")
        self.assertEqual(summary["requests"], 42)
        self.assertIn("unable to retrieve the database names", summary["errors"])
        self.assertTrue(summary["technology"].startswith("Apache"))

    def test_finding_rows(self):
        rows = attack.finding_rows(attack.summarise(SAMPLE))
        labels = [label for label, _ in rows]
        self.assertIn("Parameter", labels)
        self.assertIn("Payload", labels)
        self.assertIn("Database", labels)
        self.assertIn("Problem", labels)

    def test_verdict(self):
        summary = attack.summarise(SAMPLE)
        self.assertTrue(attack.verdict(summary).startswith("SQL injection found"))
        self.assertEqual(attack.verdict(summary, cancelled=True), "Stopped.")
        quiet = attack.summarise(["[10:00:00] [INFO] all tested parameters appear to be not injectable"])
        self.assertEqual(attack.verdict(quiet), "No SQL injection found.")
        broken = attack.summarise(["[10:00:00] [ERROR] connection timed out"])
        self.assertTrue(attack.verdict(broken).startswith("Finished with a problem"))

    def test_stored_session_counts_as_found(self):
        summary = attack.summarise([
            "[10:00:00] [CRITICAL] previous heuristics detected that the target is protected "
            "by some kind of WAF/IPS",
            "GENSQL resumed the following injection point(s) from stored session:",
            "Parameter: id (GET)",
            "    Type: boolean-based blind",
        ])
        self.assertTrue(summary["vulnerable"])
        self.assertEqual(summary["errors"], [])
        self.assertTrue(attack.verdict(summary).startswith("SQL injection found"))


class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-attack-")

    def request(self, **values):
        base = dict(goal="own", url="http://127.0.0.1/", authorised=True, extra="--batch")
        base.update(values)
        return AttackRequest(**base)

    def test_streams_lines_and_exits_clean(self):
        script = _fake_engine(
            self.tmp,
            "print('\\x1b[32m[10:00:00] [INFO] GET parameter \\'id\\' is vulnerable\\x1b[0m')\n"
            "print('Parameter: id (GET)')\n"
            "print('    Type: boolean-based blind')\n"
            "print('back-end DBMS: MySQL >= 5.6')\n",
        )
        lines = []
        result = attack.run(self.request(), emit=lines.append, engine=script, cwd=self.tmp)
        self.assertEqual(result.exit_code, 0)
        self.assertFalse(result.cancelled)
        self.assertIn("Parameter: id (GET)", result.lines)
        self.assertEqual(lines[0], "[10:00:00] [INFO] GET parameter 'id' is vulnerable")
        self.assertEqual(result.summary["parameter"], "id")
        self.assertTrue(result.summary["vulnerable"])

    def test_non_zero_exit_is_reported(self):
        script = _fake_engine(self.tmp, "import sys\nprint('boom')\nsys.exit(3)\n")
        result = attack.run(self.request(), engine=script, cwd=self.tmp)
        self.assertEqual(result.exit_code, 3)
        self.assertIn("boom", result.lines)

    def test_cancel_stops_the_engine(self):
        script = _fake_engine(
            self.tmp,
            "import time\nprint('working', flush=True)\ntime.sleep(60)\nprint('never')\n",
        )
        cancel = threading.Event()

        def stop_soon():
            time.sleep(1.0)
            cancel.set()

        threading.Thread(target=stop_soon, daemon=True).start()
        started = time.time()
        result = attack.run(self.request(), cancel=cancel, engine=script, cwd=self.tmp)
        elapsed = time.time() - started
        self.assertTrue(result.cancelled)
        self.assertIn("working", result.lines)
        self.assertLess(elapsed, 20)


class WindowTests(unittest.TestCase):
    """One window for the whole class.

    Apple's Tk 8.5 crashes when a second window root is created in one process,
    so the window is built once and reset between tests.
    """

    @classmethod
    def setUpClass(cls):
        try:
            from desktop.app import App

            cls.app = App()
            cls.app.withdraw()
            cls.app.update()
        except Exception as error:  # noqa: BLE001 - headless CI has no display
            raise unittest.SkipTest("Tk cannot open a window here: %s" % error)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.app.destroy()
        except Exception:  # noqa: BLE001 - already gone
            pass

    def setUp(self):
        app = self.app
        app.show_section("defense")
        app.mode.set("audit")
        app._on_mode_change()
        app.tree.delete(*app.tree.get_children())
        app.grade_label.configure(text="")
        app.result = None
        app._reset_ui("Ready.")
        app.save_button.state(["disabled"])
        app.open_button.state(["disabled"])
        app.show_section("attack")
        app.attack_goal.set("quick")
        app._on_attack_goal_change()
        app.clear_attack()
        app.attack_result = None
        app.target_url.set("")
        app.authorised.set(False)
        app.update()

    def pump(self, seconds=10.0):
        deadline = time.time() + seconds
        while time.time() < deadline:
            self.app.update()
            idle = not (self.app.attack_worker and self.app.attack_worker.is_alive())
            if (self.app.attack_result is not None and idle
                    and self.app.attack_run_button.instate(["!disabled"])):
                self.app.update()
                return
            time.sleep(0.02)
        self.fail("the window did not finish the run in time")

    def test_both_sections_are_built(self):
        self.assertEqual(len(self.app.mode_nav.rows), 7)
        self.assertEqual(len(self.app.goal_nav.rows), len(attack.GOALS))
        self.app.show_section("attack")
        self.assertEqual(self.app.section, "attack")
        self.app.show_section("defense")
        self.assertEqual(self.app.section, "defense")

    def test_section_colour_changes(self):
        self.app.show_section("attack")
        deadline = time.time() + 3
        while time.time() < deadline and self.app.accent != self.app.accents["attack"]:
            self.app.update()
            time.sleep(0.01)
        self.assertEqual(self.app.accent, self.app.accents["attack"])
        self.assertEqual(self.app.brand.cget("fg"), self.app.accents["attack"])
        self.assertEqual(str(self.app._style.lookup("Run.TButton", "background")),
                         self.app.accents["attack"])

        self.app.show_section("defense")
        deadline = time.time() + 3
        while time.time() < deadline and self.app.accent != self.app.accents["defense"]:
            self.app.update()
            time.sleep(0.01)
        self.assertEqual(self.app.accent, self.app.accents["defense"])
        self.assertEqual(self.app.brand.cget("fg"), self.app.accents["defense"])

    def test_attack_needs_the_permission_box(self):
        from unittest import mock

        self.app.target_url.set("http://127.0.0.1:9/x?id=1")
        self.app.authorised.set(False)
        with mock.patch("desktop.app.messagebox.showwarning") as warning:
            self.app.attack_start()
        warning.assert_called_once()
        self.assertIn("permission", warning.call_args[0][1].lower())

    def test_attack_run_fills_the_window(self):
        from unittest import mock

        result = attack.AttackResult(
            lines=["Parameter: id (GET)", "back-end DBMS: MySQL"],
            summary=dict(attack.summarise(SAMPLE), verdict="SQL injection found (boolean-based blind)."),
            exit_code=0,
        )
        self.app.show_section("attack")
        self.app.target_url.set("http://127.0.0.1:9/x?id=1")
        self.app.authorised.set(True)
        with mock.patch("desktop.attack.run", return_value=result):
            self.app.attack_start()
            self.pump()

        rows = self.app.attack_tree.get_children()
        self.assertTrue(rows)
        labels = [self.app.attack_tree.item(row, "values")[0] for row in rows]
        self.assertIn("Parameter", labels)
        self.assertEqual(self.app.chip_parameter.get(), "name")
        self.assertEqual(self.app.chip_requests.get(), "42")
        self.assertIn("SQL injection found", self.app.attack_status.get())
        self.assertTrue(self.app.attack_run_button.instate(["!disabled"]))
        self.assertTrue(self.app.attack_stop_button.instate(["disabled"]))

    def test_defense_run_fills_the_table(self):
        folder = tempfile.mkdtemp(prefix="gensql-window-")
        with open(os.path.join(folder, "app.py"), "w", encoding="utf-8") as handle:
            handle.write("import os\nos.system(cmd)\n")
        self.app.mode.set("audit")
        self.app._on_mode_change()
        self.app.path.set(folder)
        self.app.out_dir.set(os.path.join(folder, "reports"))
        self.app.start()
        deadline = time.time() + 60
        while time.time() < deadline:
            self.app.update()
            if self.app.result is not None and not (
                self.app.worker and self.app.worker.is_alive()
            ):
                break
            time.sleep(0.02)
        self.assertIsNotNone(self.app.result)
        self.assertTrue(self.app.tree.get_children())
        self.assertTrue(self.app.save_button.instate(["!disabled"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
