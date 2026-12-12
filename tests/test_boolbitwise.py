#!/usr/bin/env python
"""Deterministic tests for the boolbitwise tamper.

These replace the doctests that used to live in the module. Those read whatever
``conf.forceDbms`` / ``kb.forcedDbms`` earlier modules happened to leave behind
during ``--smoke-test``, so they passed or failed depending on module iteration
order - green on Linux, red on Windows, same code.
"""

import importlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _testutils import bootstrap, ROOT

bootstrap()

from lib.core.data import conf, kb

TAMPER = importlib.import_module("tamper.boolbitwise")


class ForcedDbms:
    """Set a forced backend for the duration of a test, then put it back."""

    def __init__(self, value):
        self.value = value

    def __enter__(self):
        self.saved = (conf.get("forceDbms"), kb.get("forcedDbms"))
        conf.forceDbms = self.value
        kb.forcedDbms = self.value
        return self

    def __exit__(self, *exc):
        conf.forceDbms, kb.forcedDbms = self.saved
        return False


class BoolBitwiseTests(unittest.TestCase):
    def test_and_becomes_bitwise(self):
        with ForcedDbms(None):
            self.assertEqual(TAMPER.tamper("1 AND 6049=6049"), "1 & 6049=6049")

    def test_or_becomes_bitwise(self):
        with ForcedDbms(None):
            self.assertEqual(TAMPER.tamper("1 OR 6049=6049"), "1 | 6049=6049")

    def test_quoted_context_is_rewritten(self):
        with ForcedDbms(None):
            self.assertEqual(TAMPER.tamper("1' AND '1'='1"), "1' & '1'='1")

    def test_whole_words_only(self):
        with ForcedDbms(None):
            for payload in ("android", "order by 1", "granderoor", "ANDROID_ORDER"):
                self.assertEqual(TAMPER.tamper(payload), payload, payload)

    def test_case_insensitive(self):
        with ForcedDbms(None):
            self.assertEqual(TAMPER.tamper("1 and 2=2"), "1 & 2=2")

    def test_empty_payload_is_returned_unchanged(self):
        with ForcedDbms(None):
            self.assertFalse(TAMPER.tamper(""))

    def test_backs_off_for_an_incompatible_forced_backend(self):
        for dbms in ("PostgreSQL", "Oracle", "Microsoft SQL Server"):
            with ForcedDbms(dbms):
                self.assertEqual(
                    TAMPER.tamper("1 AND 6049=6049"), "1 AND 6049=6049", dbms
                )

    def test_still_runs_for_a_compatible_forced_backend(self):
        for dbms in ("MySQL", "SQLite"):
            with ForcedDbms(dbms):
                self.assertEqual(
                    TAMPER.tamper("1 AND 6049=6049"), "1 & 6049=6049", dbms
                )

    def test_no_comment_sequence_is_introduced(self):
        with ForcedDbms(None):
            out = TAMPER.tamper("1 AND 6049=6049 OR 1=1")
            for marker in ("/*", "--", "#"):
                self.assertNotIn(marker, out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
