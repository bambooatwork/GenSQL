"""Report writers: SARIF, JUnit XML, Markdown, CSV and plain text.

SARIF is what GitHub code scanning and most enterprise pipelines read; JUnit is
what a build server shows as test results; Markdown is what goes in a pull
request or a ticket.  All of them come from the same :class:`Report`.
"""

import csv
import io
import json
import xml.sax.saxutils as saxutils
from typing import Dict, List

from defense import scoring
from defense.models import Report, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}

FORMATS = ("text", "json", "html", "sarif", "junit", "markdown", "csv")

EXTENSIONS = {
    "text": ".txt",
    "json": ".json",
    "html": ".html",
    "sarif": ".sarif",
    "junit": ".xml",
    "markdown": ".md",
    "csv": ".csv",
}


def to_sarif(report):
    # type: (Report) -> str
    """SARIF 2.1.0, ready for GitHub code scanning or a SIEM."""
    rules = []
    rule_index = {}
    for finding in report.sorted_findings():
        if finding.rule in rule_index:
            continue
        rule_index[finding.rule] = len(rules)
        rules.append(
            {
                "id": finding.rule,
                "name": _sarif_name(finding.rule),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.detail},
                "help": {"text": finding.fix or finding.detail, "markdown": finding.fix or finding.detail},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(finding.severity, "warning")},
                "properties": {
                    "security-severity": SECURITY_SEVERITY.get(finding.severity, "5.0"),
                    "tags": ["security", finding.extra.get("category", "security").lower()],
                    "precision": "medium",
                },
            }
        )

    results = []
    for finding in report.sorted_findings():
        result = {
            "ruleId": finding.rule,
            "ruleIndex": rule_index[finding.rule],
            "level": SARIF_LEVEL.get(finding.severity, "warning"),
            "message": {
                "text": "%s: %s" % (finding.title, finding.detail)
                + (" Fix: %s" % finding.fix if finding.fix else "")
            },
            "properties": {
                "severity": finding.severity,
                "cwe": finding.cwe,
                "owasp": finding.extra.get("owasp", ""),
                "category": finding.extra.get("category", ""),
            },
            "partialFingerprints": {"primaryLocationLineHash": _fingerprint(finding)},
        }
        if finding.file:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.file.replace("\\", "/")},
                        "region": {"startLine": max(1, finding.line or 1), "snippet": {"text": finding.evidence}},
                    }
                }
            ]
        elif finding.target:
            result["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.target},
                    }
                }
            ]
        results.append(result)

    payload = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "GenSQL Defense",
                        "informationUri": "https://github.com/bambooatwork/GenSQL",
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": report.meta,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def _sarif_name(rule_id):
    # type: (str) -> str
    return "".join(part.capitalize() for part in rule_id.replace("_", "-").split("-"))


def _fingerprint(finding):
    # type: (object) -> str
    import hashlib

    seed = "%s|%s|%s" % (finding.rule, finding.file or finding.target, finding.evidence)
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:16]


def to_junit(report):
    # type: (Report) -> str
    """JUnit XML: one failing testcase per finding, so CI shows them as failures."""
    findings = report.sorted_findings()
    summary = scoring.summarise(findings)
    failures = len([f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)])
    cases = []
    for finding in findings:
        message = "%s (%s) at %s" % (finding.title, finding.severity, finding.location)
        body = "\n".join(
            part
            for part in (
                finding.detail,
                "Fix: %s" % finding.fix if finding.fix else "",
                "Evidence: %s" % finding.evidence if finding.evidence else "",
                "CWE: %s" % finding.cwe if finding.cwe else "",
            )
            if part
        )
        cases.append(
            '    <testcase classname="%s" name="%s" time="0">\n'
            "      <failure type=\"%s\" message=\"%s\">%s</failure>\n"
            "    </testcase>"
            % (
                saxutils.escape(finding.rule),
                saxutils.escape(finding.location),
                saxutils.escape(finding.severity),
                saxutils.escape(message, {'"': "&quot;"}),
                saxutils.escape(body),
            )
        )
    if not cases:
        cases.append(
            '    <testcase classname="defense" name="no-findings" time="0"/>'
        )

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<testsuites name="GenSQL Defense" tests="%d" failures="%d">\n'
        '  <testsuite name="%s" tests="%d" failures="%d" errors="0" skipped="0">\n'
        "%s\n"
        "  </testsuite>\n"
        "</testsuites>\n"
        % (
            len(cases),
            failures,
            saxutils.escape(report.title),
            len(cases),
            failures,
            "\n".join(cases),
        )
    )


def to_markdown(report):
    # type: (Report) -> str
    findings = report.sorted_findings()
    summary = scoring.summarise(findings)
    lines = [
        "# %s" % report.title,
        "",
        "**Grade %s** (score %d/100) &mdash; %s"
        % (summary["grade"], summary["score"], summary["verdict"]),
        "",
    ]
    for key in ("target", "scope", "generated"):
        if report.meta.get(key):
            lines.append("- **%s:** %s" % (key.capitalize(), report.meta[key]))
    lines.append("")

    counts = summary["counts"]
    lines.append(
        "| Critical | High | Medium | Low | Info | Total |"
    )
    lines.append("|---|---|---|---|---|---|")
    lines.append(
        "| %d | %d | %d | %d | %d | %d |"
        % (
            counts.get(Severity.CRITICAL, 0),
            counts.get(Severity.HIGH, 0),
            counts.get(Severity.MEDIUM, 0),
            counts.get(Severity.LOW, 0),
            counts.get(Severity.INFO, 0),
            len(findings),
        )
    )
    lines.append("")

    if summary["actions"]:
        lines.append("## Fix these first")
        lines.append("")
        for index, action in enumerate(summary["actions"], 1):
            lines.append(
                "%d. **%s** &mdash; %d finding(s) &mdash; %s"
                % (index, action["title"], action["count"], action["severity"])
            )
            if action["fix"]:
                lines.append("   %s" % action["fix"])
        lines.append("")

    if findings:
        lines.append("## All findings")
        lines.append("")
        lines.append("| Severity | Rule | Where | Issue |")
        lines.append("|---|---|---|---|")
        for finding in findings:
            lines.append(
                "| %s | `%s` | `%s` | %s |"
                % (
                    finding.severity,
                    finding.rule,
                    _cell(finding.location),
                    _cell(finding.title),
                )
            )
        lines.append("")

    lines.append(
        "_Generated by GenSQL Defense. Static and passive checks only &mdash; "
        "review each finding before acting._"
    )
    return "\n".join(lines) + "\n"


def _cell(text):
    # type: (str) -> str
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_csv(report):
    # type: (Report) -> str
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["severity", "rule", "category", "cwe", "owasp", "location", "line", "title", "detail", "fix", "evidence"]
    )
    for finding in report.sorted_findings():
        writer.writerow(
            [
                finding.severity,
                finding.rule,
                finding.extra.get("category", ""),
                finding.cwe,
                finding.extra.get("owasp", ""),
                finding.location,
                finding.line or "",
                finding.title,
                finding.detail,
                finding.fix,
                finding.evidence,
            ]
        )
    return buffer.getvalue()


def render(report, fmt, text_renderer=None, html_renderer=None):
    # type: (Report, str, object, object) -> str
    """One entry point for every output format."""
    fmt = (fmt or "text").lower()
    if fmt == "json":
        return json.dumps(report.to_dict(), indent=2)
    if fmt == "sarif":
        return to_sarif(report)
    if fmt == "junit":
        return to_junit(report)
    if fmt == "markdown":
        return to_markdown(report)
    if fmt == "csv":
        return to_csv(report)
    if fmt == "html":
        if html_renderer is None:
            from defense.report import render_html

            return render_html(report)
        return html_renderer(report)
    if text_renderer is not None:
        return text_renderer(report)
    from defense.report import render_text

    return render_text(report)


def write(path, content):
    # type: (str, str) -> str
    import os

    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content if content.endswith("\n") else content + "\n")
    return path
