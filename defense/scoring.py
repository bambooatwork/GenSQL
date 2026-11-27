"""Turn a pile of findings into a grade and a short list of what to fix first.

A grade is a communication tool, not a measurement: it exists so a business
owner can see "this is bad" and a developer can see the trend after a fix.  The
action list is the part that actually changes anything.
"""

from typing import Dict, List, Optional

from defense.models import Finding, Severity

WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 10,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

GRADES = (
    (95, "A+"),
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
    (40, "E"),
    (0, "F"),
)

VERDICTS = {
    "A+": "Nothing urgent. Keep dependencies and headers current.",
    "A": "Strong. A few small items to tidy up.",
    "B": "Reasonable, but there are real issues to schedule.",
    "C": "Several issues a reviewer would raise before launch.",
    "D": "Significant problems. Fix the top items this sprint.",
    "E": "Serious exposure. Treat the top items as incidents.",
    "F": "Critical exposure. Stop and fix before anything ships.",
}


def grade_for(score):
    # type: (int) -> str
    for threshold, name in GRADES:
        if score >= threshold:
            return name
    return "F"


def score_findings(findings):
    # type: (List[Finding]) -> int
    """0-100, where 100 is clean. Criticals dominate by design."""
    penalty = 0
    for finding in findings:
        penalty += WEIGHTS.get(finding.severity, 0)
    return max(0, 100 - penalty)


def summarise(findings):
    # type: (List[Finding]) -> Dict[str, object]
    """Score, grade, verdict, category breakdown and the top actions."""
    score = score_findings(findings)
    grade = grade_for(score)

    counts = dict((level, 0) for level in Severity.ALL)
    categories = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        category = finding.extra.get("category") or _category_from_rule(finding.rule)
        bucket = categories.setdefault(category, {"total": 0})
        bucket["total"] += 1
        bucket[finding.severity] = bucket.get(finding.severity, 0) + 1

    grouped = {}  # type: Dict[str, Dict[str, object]]
    for finding in findings:
        key = "%s|%s" % (finding.rule, finding.title)
        entry = grouped.setdefault(
            key,
            {
                "rule": finding.rule,
                "title": finding.title,
                "severity": finding.severity,
                "fix": finding.fix,
                "count": 0,
                "locations": [],
            },
        )
        entry["count"] += 1
        if len(entry["locations"]) < 3:
            entry["locations"].append(finding.location)

    actions = sorted(
        grouped.values(),
        key=lambda item: (Severity.rank(item["severity"]), -item["count"], item["rule"]),
    )[:5]

    return {
        "score": score,
        "grade": grade,
        "verdict": VERDICTS.get(grade, ""),
        "counts": counts,
        "categories": categories,
        "actions": actions,
        "total": len(findings),
    }


def _category_from_rule(rule_id):
    # type: (str) -> str
    if rule_id.startswith("SQLI-"):
        return "Injection"
    if rule_id.startswith("SECRET-"):
        return "Secrets"
    return "Other"


def action_plan(summary, limit=5):
    # type: (Dict[str, object], int) -> List[str]
    """Plain sentences, ordered, for a beginner to work through."""
    lines = []
    for index, action in enumerate(summary.get("actions", [])[:limit], 1):
        where = ", ".join(action["locations"])
        suffix = "" if action["count"] <= len(action["locations"]) else " (+%d more)" % (
            action["count"] - len(action["locations"])
        )
        first_sentence = (action["fix"] or "").split(". ")[0].strip()
        if first_sentence and not first_sentence.endswith("."):
            first_sentence += "."
        lines.append(
            "%d. %s (%s x%d, e.g. %s%s). %s"
            % (index, action["title"], action["severity"], action["count"], where, suffix, first_sentence)
        )
    return lines
