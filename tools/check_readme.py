#!/usr/bin/env python
"""Checks that the README matches the code. Run in CI, or by hand."""

import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from defense import autofix, rules  # noqa: E402

TESTS = (
    "tests.test_defense",
    "tests.test_defense_advanced",
    "tests.test_desktop_controller",
    "tests.test_reachability",
    "tests.test_advanced_dump",
    "tests.test_boolbitwise",
)


def defense_help():
    text = ""
    for command in ("", "audit", "secrets", "deps", "web", "harden", "all", "fix", "quick", "rules", "init"):
        args = [sys.executable, "-m", "defense"] + ([command] if command else []) + ["--help"]
        text += subprocess.run(args, cwd=str(ROOT), capture_output=True, text=True).stdout
    return text


def test_count():
    result = subprocess.run(
        [sys.executable, "-m", "unittest"] + list(TESTS),
        cwd=str(ROOT), capture_output=True, text=True,
    )
    match = re.search(r"Ran (\d+) tests", result.stderr)
    return int(match.group(1)) if match else -1


def main():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    counts = Counter(rule.category for rule in rules.catalogue())
    problems = []

    match = re.search(r"\*\*(\d+) rules in (\d+) categories\*\*", readme)
    if not match:
        problems.append("no 'N rules in M categories' sentence")
    else:
        if int(match.group(1)) != len(rules.catalogue()):
            problems.append("says %s rules, code has %d" % (match.group(1), len(rules.catalogue())))
        if int(match.group(2)) != len(rules.CATEGORIES):
            problems.append("says %s categories, code has %d" % (match.group(2), len(rules.CATEGORIES)))

    for name, claimed in re.findall(r"^\| (\w[\w ]*) \| (\d+) \|", readme, re.M):
        if name in counts and counts[name] != int(claimed):
            problems.append("table says %s=%s, code has %d" % (name, claimed, counts[name]))

    help_text = defense_help()
    for command in sorted(set(re.findall(r"^python -m defense ([a-z]+)", readme, re.M))):
        if command not in help_text:
            problems.append("documents 'defense %s', which the CLI does not have" % command)

    defense_part = readme.split("## Attack")[0]
    for option in sorted(set(re.findall(r"`(--[a-z0-9\-]+)", defense_part))):
        if option not in help_text:
            problems.append("documents option %s, which is not in --help" % option)

    match = re.search(r"(\d+) tests: the rule engine", readme)
    if match:
        actual = test_count()
        if actual != int(match.group(1)):
            problems.append("says %s defense tests, there are %d" % (match.group(1), actual))

    words = {"seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11}
    match = re.search(r"(\w+) rules have a fixer", readme)
    if match and words.get(match.group(1).lower()) != len(autofix.fixable_rules()):
        problems.append("says %s fixers, code has %d" % (match.group(1), len(autofix.fixable_rules())))

    if problems:
        print("README does not match the code:")
        for problem in problems:
            print("  - %s" % problem)
        return 1

    print("README matches the code: %d rules, %d categories, %d fixers"
          % (len(rules.catalogue()), len(rules.CATEGORIES), len(autofix.fixable_rules())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
