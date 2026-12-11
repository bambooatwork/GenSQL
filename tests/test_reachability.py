"""Tests for the reachability analysis and the verified autofix."""

import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from defense import autofix, scanner, taint  # noqa: E402


DIRECT = '''from flask import request


def get_user(conn):
    uid = request.args["id"]
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
    return cur.fetchone()
'''

CONSTANT = '''def admin_query(conn):
    table = "users"
    cur = conn.cursor()
    cur.execute("SELECT * FROM " + table)
    return cur.fetchall()
'''

CROSS_FUNCTION = '''from flask import request


def run_query(cur, value):
    cur.execute("SELECT * FROM t WHERE a = " + value)


def handler(conn):
    run_query(conn.cursor(), request.form["a"])
'''

SPLIT_LINES = '''from flask import request


def get_user(conn):
    uid = request.args.get("id")
    q = "SELECT * FROM users WHERE id = " + uid
    cur = conn.cursor()
    return cur.execute(q)
'''

CLEAN = '''def get_user(conn, uid):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return cur.fetchone()
'''

RETURN_FLOW = '''from flask import request


def get_uid():
    return request.args["id"]


def handler(conn):
    uid = get_uid()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
'''

TWO_HOP_INLINE = '''from flask import request


def run_query(value):
    q = "SELECT * FROM t WHERE a = " + value
    return q


def execute_query(cur, q):
    cur.execute(q)


def handler(conn):
    execute_query(conn.cursor(), run_query(request.args["x"]))
'''

TWO_HOP_ASSIGNED = '''from flask import request


def run_query(value):
    q = "SELECT * FROM t WHERE a = " + value
    return q


def execute_query(cur, q):
    cur.execute(q)


def handler(conn):
    built = run_query(request.args["x"])
    execute_query(conn.cursor(), built)
'''

THREE_HOP = '''from flask import request


def dao(q):
    cur.execute(q)


def middle(value):
    q = "SELECT * FROM t WHERE a = " + value
    dao(q)


def handler():
    middle(request.args["x"])
'''

HELPER_CHAIN = '''from flask import request


def inner():
    return request.args["id"]


def outer():
    return inner()


def handler(conn):
    uid = outer()
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")
'''

GET_JSON = '''from flask import request


def handler(conn):
    payload = request.get_json()
    cur = conn.cursor()
    cur.execute("SELECT * FROM t WHERE a = " + payload["id"])
'''

CONSTANT_RETURN = '''def get_table():
    return "users"


def handler(conn):
    table = get_table()
    cur = conn.cursor()
    cur.execute("SELECT * FROM " + table)
'''


class TaintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-taint-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_direct_source_is_reachable(self):
        self._write("dao.py", DIRECT)
        index = taint.analyse(self.tmp)
        hit = index.reachable("dao.py", 7)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["source"], "request.args")
        self.assertEqual(hit["source_line"], 5)
        self.assertIn("get_user", hit["chain"])

    def test_constant_is_not_reachable(self):
        self._write("dao.py", CONSTANT)
        index = taint.analyse(self.tmp)
        self.assertIsNone(index.reachable("dao.py", 6))

    def test_reach_through_another_function(self):
        self._write("dao.py", CROSS_FUNCTION)
        index = taint.analyse(self.tmp)
        hit = index.reachable("dao.py", 5)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["source"], "request.form")
        self.assertIn("run_query", hit["chain"])

    def test_query_built_on_an_earlier_line_is_reachable(self):
        # the finding sits on the line that builds the query, not on execute()
        self._write("dao.py", SPLIT_LINES)
        findings, _stats = scanner.audit_path(self.tmp)
        hits = [f for f in findings if f.rule == "SQLI-STRING-BUILD"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].line, 6)
        self.assertIs(hits[0].extra.get("reachable"), True)
        self.assertEqual(hits[0].extra["taint"]["source"], "request.args")

    def test_inline_suppression_silences_a_raw_api_finding(self):
        # the raw-API pass is a separate pass from the engine's rule catalogue;
        # a documented ignore comment has to cover both
        self._write(
            "dao.py",
            'qs = Model.objects.raw("SELECT * FROM t")' "  # gensql-defense: ignore-line SQLI-DJANGO-RAW\n"
            'other = Model.objects.raw("SELECT * FROM t WHERE a = 1")\n',
        )
        findings, _stats = scanner.audit_path(self.tmp)
        lines = [f.line for f in findings if f.rule == "SQLI-DJANGO-RAW"]
        self.assertEqual(lines, [2])

    def test_parameterised_query_is_not_flagged_at_all(self):
        self._write("dao.py", CLEAN)
        findings, _stats = scanner.audit_path(self.tmp)
        self.assertEqual(findings, [])

    def test_annotate_marks_both_ways(self):
        self._write("tainted.py", DIRECT)
        self._write("constant.py", CONSTANT)
        findings, stats = scanner.audit_path(self.tmp)
        verdicts = dict((f.file, f.extra.get("reachable")) for f in findings)
        self.assertIs(verdicts.get("tainted.py"), True)
        self.assertIs(verdicts.get("constant.py"), False)
        self.assertEqual(stats.get("taint_reachable"), 1)

    def test_summary_line_text(self):
        self._write("dao.py", DIRECT)
        findings, _stats = scanner.audit_path(self.tmp)
        line = taint.summary_line(findings[0])
        self.assertIn("reachable:", line)
        self.assertIn("request.args", line)

    def test_broken_file_does_not_stop_the_index(self):
        self._write("good.py", DIRECT)
        self._write("broken.py", "def nope(:\n")
        index = taint.analyse(self.tmp)
        self.assertEqual(index.parsed, 1)
        self.assertTrue(index.errors)

    def test_no_taint_flag_skips_the_analysis(self):
        self._write("dao.py", DIRECT)
        findings, stats = scanner.audit_path(self.tmp, taint=False)
        self.assertNotIn("reachable", findings[0].extra)
        self.assertNotIn("taint_files", stats)

    def test_reachable_only_filter_keeps_other_categories(self):
        self._write("dao.py", DIRECT + "\n" + CONSTANT)
        self._write("config.py", "DEBUG = True\n")
        findings, _stats = scanner.audit_path(self.tmp)
        kept = [f for f in findings if f.extra.get("reachable") is not False]
        self.assertTrue(any(f.rule == "CONFIG-DEBUG-TRUE" for f in kept))
        self.assertFalse(any(f.extra.get("reachable") is False for f in kept))

    def _tainted_lines(self):
        findings, _stats = scanner.audit_path(self.tmp)
        return [f for f in findings if f.rule == "SQLI-STRING-BUILD"]

    def test_helper_returning_user_input_taints_the_caller(self):
        # get_uid() returns request.args["id"]: the caller's variable is tainted
        self._write("dao.py", RETURN_FLOW)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        self.assertIs(hits[0].extra.get("reachable"), True)
        hit = hits[0].extra["taint"]
        self.assertEqual(hit["source"], "request.args")
        self.assertIn("get_uid()", hit["chain"])
        self.assertIn("handler()", hit["chain"])

    def test_two_hops_through_a_helper_used_in_place(self):
        self._write("dao.py", TWO_HOP_INLINE)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        self.assertIs(hits[0].extra.get("reachable"), True)
        chain = hits[0].extra["taint"]["chain"]
        self.assertIn("run_query()", chain)
        self.assertIn("execute_query()", chain)
        self.assertIn("handler()", chain)

    def test_two_hops_through_a_helper_kept_in_a_variable(self):
        self._write("dao.py", TWO_HOP_ASSIGNED)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        self.assertIs(hits[0].extra.get("reachable"), True)
        self.assertEqual(hits[0].extra["taint"]["source"], "request.args")

    def test_three_hops_through_two_helpers(self):
        self._write("dao.py", THREE_HOP)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        self.assertIs(hits[0].extra.get("reachable"), True)
        chain = hits[0].extra["taint"]["chain"]
        for hop in ("handler()", "middle()", "dao()"):
            self.assertIn(hop, chain)

    def test_chained_helper_returns_follow_to_the_original_source(self):
        self._write("dao.py", HELPER_CHAIN)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        hit = hits[0].extra["taint"]
        self.assertEqual(hit["source"], "request.args")
        self.assertIn("inner()", hit["chain"])
        self.assertIn("outer()", hit["chain"])

    def test_get_json_is_a_source(self):
        self._write("dao.py", GET_JSON)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        hit = hits[0].extra["taint"]
        self.assertEqual(hit["source"], "request.get_json")

    def test_helper_returning_a_constant_is_not_reachable(self):
        self._write("dao.py", CONSTANT_RETURN)
        hits = self._tainted_lines()
        self.assertEqual(len(hits), 1)
        self.assertIs(hits[0].extra.get("reachable"), False)


class AutofixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gensql-fix-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, text, name="app.py"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def _fix(self, path, **kwargs):
        findings, _stats = scanner.audit_path(path, taint=False)
        return autofix.apply_fixes(path, findings, root=self.tmp, **kwargs)

    def test_yaml_load_is_rewritten_and_verified(self):
        path = self._write("import yaml\n\ndef load(s):\n    return yaml.load(s)\n")
        result = self._fix(path)
        self.assertTrue(result.applied)
        self.assertTrue(result.verified)
        self.assertIn("yaml.safe_load", result.diff)
        self.assertFalse(result.written)  # dry run by default

    def test_apply_writes_and_the_finding_is_gone(self):
        path = self._write("import yaml\n\ndef load(s):\n    return yaml.load(s)\n")
        result = self._fix(path, dry_run=False)
        self.assertTrue(result.written)
        with open(path, encoding="utf-8") as handle:
            self.assertIn("safe_load", handle.read())
        findings, _stats = scanner.audit_path(path)
        self.assertFalse(any(f.rule == "DESERIALIZE-YAML" for f in findings))

    def test_verify_false_is_flipped(self):
        path = self._write("import requests\n\ndef f(url):\n    return requests.get(url, verify=False)\n")
        result = self._fix(path, dry_run=False)
        self.assertTrue(result.applied)
        with open(path, encoding="utf-8") as handle:
            self.assertIn("verify=True", handle.read())

    def test_md5_becomes_sha256(self):
        path = self._write("import hashlib\n\ndef d(v):\n    return hashlib.md5(v).hexdigest()\n")
        result = self._fix(path, dry_run=False)
        with open(path, encoding="utf-8") as handle:
            self.assertIn("sha256", handle.read())
        self.assertTrue(result.verified)

    def test_review_fixes_need_the_flag(self):
        path = self._write("DEBUG = True\n")
        skipped = self._fix(path)
        self.assertFalse(skipped.applied)
        self.assertTrue(any("include-review" in reason for _rule, _line, reason in skipped.skipped))

        applied = self._fix(path, include_review=True, dry_run=False)
        self.assertTrue(applied.applied)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("os.environ", text)
        self.assertIn("import os", text)

    def test_broken_file_is_left_alone(self):
        path = self._write("import yaml\ndef broken(:\n    return yaml.load(s)\n")
        result = self._fix(path, dry_run=False)
        self.assertFalse(result.written)
        with open(path, encoding="utf-8") as handle:
            self.assertIn("yaml.load", handle.read())

    def test_unknown_rule_is_reported_as_skipped(self):
        path = self._write("import os\nos.system(cmd)\n")
        result = self._fix(path)
        self.assertFalse(result.applied)
        self.assertTrue(any("no automatic fix" in reason for _rule, _line, reason in result.skipped))

    def test_fixable_rules_are_listed(self):
        rules = autofix.fixable_rules()
        self.assertIn("DESERIALIZE-YAML", rules)
        self.assertEqual(rules["DESERIALIZE-YAML"], autofix.SAFE)
        self.assertEqual(rules["CONFIG-DEBUG-TRUE"], autofix.REVIEW)

    def test_samesite_none_becomes_lax(self):
        path = self._write("SESSION_COOKIE_SAMESITE = None\n")
        result = self._fix(path, dry_run=False)
        self.assertIn("'Lax'", result.diff)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("'Lax'", text)
        findings, _stats = scanner.audit_path(path, taint=False)
        self.assertFalse(any(f.rule == "CONFIG-SAMESITE-NONE" for f in findings))

    def test_csrf_disabled_needs_review_then_flips(self):
        path = self._write("import flask_wtf\n\nWTF_CSRF_ENABLED = False\n")
        skipped = self._fix(path)
        self.assertFalse(skipped.applied)
        self.assertTrue(any("include-review" in reason for _rule, _line, reason in skipped.skipped))

        applied = self._fix(path, include_review=True, dry_run=False)
        self.assertTrue(applied.applied)
        with open(path, encoding="utf-8") as handle:
            self.assertIn("WTF_CSRF_ENABLED = True", handle.read())
        findings, _stats = scanner.audit_path(path, taint=False)
        self.assertFalse(any(f.rule == "CONFIG-CSRF-DISABLED" for f in findings))

    def test_csrf_exempt_is_declined_with_a_reason(self):
        path = self._write("@csrf_exempt\ndef view():\n    pass\n")
        result = self._fix(path, include_review=True)
        self.assertFalse(result.applied)
        self.assertTrue(any("csrf_exempt" in reason for _rule, _line, reason in result.skipped))

    def test_docker_latest_is_pinned(self):
        path = self._write("FROM python:latest\nRUN pip install -r requirements.txt\n", "Dockerfile")
        result = self._fix(path, include_review=True, dry_run=False)
        self.assertTrue(result.applied)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("FROM python:3.12-slim", text)
        findings, _stats = scanner.audit_path(path, taint=False)
        self.assertFalse(any(f.rule == "CI-DOCKER-LATEST" for f in findings))

    def test_docker_unknown_base_is_declined(self):
        path = self._write("FROM registry.internal/team/app:latest\n", "Dockerfile")
        result = self._fix(path, include_review=True)
        self.assertFalse(result.applied)
        self.assertTrue(any("pin it by hand" in reason for _rule, _line, reason in result.skipped))

    def test_new_fixers_are_listed_with_their_risk(self):
        rules = autofix.fixable_rules()
        self.assertEqual(rules["CONFIG-SAMESITE-NONE"], autofix.SAFE)
        self.assertEqual(rules["CONFIG-CSRF-DISABLED"], autofix.REVIEW)
        self.assertEqual(rules["CI-DOCKER-LATEST"], autofix.REVIEW)


if __name__ == "__main__":
    unittest.main(verbosity=2)
