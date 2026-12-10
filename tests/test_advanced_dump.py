"""Tests for the advanced dump engine: boundary, DBMS mapping and row parsing."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lib.techniques.dump.advanced_dump import (  # noqa: E402
    AdvancedDumpEngine,
    END_MARKER,
    ROW_FIELD_SEP,
    ROW_SEP,
    START_MARKER,
)


class WrappingTest(unittest.TestCase):
    def test_template_quote_and_comment_are_replaced(self):
        engine = AdvancedDumpEngine(dbms="sqlite", prefix="1'", suffix="-- -")
        self.assertEqual(
            engine._wrap("' UNION SELECT 1-- -"),
            "1' UNION SELECT 1 -- -",
        )

    def test_numeric_boundary_is_empty(self):
        engine = AdvancedDumpEngine(dbms="sqlite", prefix="", suffix="")
        self.assertEqual(engine._wrap("1 UNION SELECT 1"), "1 UNION SELECT 1")

    def test_unclosed_quote_is_not_reused(self):
        engine = AdvancedDumpEngine(dbms="mysql", prefix=")", suffix="#")
        self.assertEqual(engine._wrap("' UNION SELECT 1"), ") UNION SELECT 1 #")


class FakeTarget:
    """Answers UNION probes the way a three-column page would."""

    def __init__(self, rows):
        self.rows = rows
        self.payloads = []

    def __call__(self, payload):
        self.payloads.append(payload)
        if "UNION SELECT" not in payload:
            return 200, "page"
        select = payload.split("UNION SELECT", 1)[1]
        body = select.split(" FROM ", 1)[0]
        if body.count("NULL") != 3 and "GENSQL_START" not in body:
            return 500, ""
        joined = ROW_SEP.join(
            ROW_FIELD_SEP.join(str(value) for value in row) for row in self.rows
        )
        return 200, "<tr><td>%s%s%s</td></tr>" % (START_MARKER, joined, END_MARKER)


class QuotedTarget(FakeTarget):
    """Only a quoted boundary is valid here; anything else is a SQL error."""

    def __call__(self, payload):
        if "UNION SELECT" in payload and "NULL" in payload and not payload.startswith(("1' ", "' ")):
            self.payloads.append(payload)
            return 500, ""
        return FakeTarget.__call__(self, payload)


class ExtractionTest(unittest.TestCase):
    def test_quoted_boundary_is_found_when_the_first_candidate_fails(self):
        target = QuotedTarget([[1, "luther", "blisset"]])
        engine = AdvancedDumpEngine(dbms="sqlite", requester=target)
        self.assertEqual(engine.discover_columns(), 3)
        self.assertTrue(engine.prefix.endswith("' "))
        rows = engine.union_dump("users", ["id", "name", "surname"])
        self.assertEqual(rows, [{"id": "1", "name": "luther", "surname": "blisset"}])
    def test_union_dump_returns_every_row_in_order(self):
        target = FakeTarget([[1, "luther", "blisset"], [2, "fluffy", "bunny"]])
        engine = AdvancedDumpEngine(dbms="sqlite", requester=target, prefix="", suffix="")
        rows = engine.union_dump("users", ["id", "name", "surname"])
        self.assertEqual(
            rows,
            [
                {"id": "1", "name": "luther", "surname": "blisset"},
                {"id": "2", "name": "fluffy", "surname": "bunny"},
            ],
        )

    def test_column_count_is_probed_once(self):
        target = FakeTarget([[1, "a", "b"]])
        engine = AdvancedDumpEngine(dbms="sqlite", requester=target, prefix="", suffix="")
        self.assertEqual(engine.discover_columns(), 3)
        sent = len(target.payloads)
        engine.union_dump("users", ["id", "name", "surname"])
        self.assertEqual(engine.column_count, 3)
        self.assertLess(len(target.payloads) - sent, 3)

    def test_wildcard_is_not_used_as_a_column_name(self):
        target = FakeTarget([[1, "a", "b"]])
        engine = AdvancedDumpEngine(dbms="sqlite", requester=target, prefix="", suffix="")
        self.assertEqual(engine.union_dump("users", ["*"]), [])


class BudgetTest(unittest.TestCase):
    def test_request_budget_stops_a_runaway(self):
        target = FakeTarget([[1, "a", "b"]])
        engine = AdvancedDumpEngine(dbms="sqlite", requester=target, prefix="", suffix="")
        engine.request_budget = 3
        for _ in range(10):
            engine._inject("1 UNION SELECT NULL,NULL,NULL")
        self.assertEqual(len(target.payloads), 3)


if __name__ == "__main__":
    unittest.main()
