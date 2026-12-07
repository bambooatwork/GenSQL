"""Render a :class:`Report` as console text, JSON or a standalone HTML page."""

import datetime
import html
import json
import os
from typing import Optional

from defense import scoring
from defense.models import Report, Severity

_COLORS = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[1;34m",
    Severity.INFO: "\033[1;30m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"

_HTML_COLORS = {
    Severity.CRITICAL: "#c026d3",
    Severity.HIGH: "#dc2626",
    Severity.MEDIUM: "#d97706",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
}

GRADE_COLORS = {
    "A+": "#0f9d58", "A": "#1a9e4b", "B": "#7cb342",
    "C": "#f9a825", "D": "#ef6c00", "E": "#d84315", "F": "#c62828",
}


def _paint(text, color, enabled):
    # type: (str, str, bool) -> str
    if not enabled:
        return text
    return "%s%s%s" % (color, text, _RESET)


def render_text(report, color=True, show_fix=True, limit=None):
    # type: (Report, bool, bool, Optional[int]) -> str
    findings = report.sorted_findings()
    summary = scoring.summarise(findings)
    shown = findings[: int(limit)] if (limit and int(limit) > 0) else findings

    out = []
    out.append(_paint("=" * 74, _DIM, color))
    out.append(_paint(report.title, _BOLD, color))
    for key in ("target", "scope", "generated"):
        if report.meta.get(key):
            out.append("  %-10s %s" % (key + ":", report.meta[key]))
    out.append(_paint("=" * 74, _DIM, color))

    grade_line = "  Grade %s  (%d/100)  %s" % (
        summary["grade"],
        summary["score"],
        summary["verdict"],
    )
    out.append(_paint(grade_line, _BOLD, color))
    out.append("")

    if not findings:
        out.append("No findings. Nothing to fix in what was checked.")
        return "\n".join(out)

    counts = summary["counts"]
    out.append("  " + "  ".join(
        "%s: %d" % (level, counts.get(level, 0)) for level in Severity.ALL
    ))
    if summary["categories"]:
        out.append("")
        out.append(_paint("  By category", _DIM, color))
        for category, bucket in sorted(
            summary["categories"].items(), key=lambda item: -item[1]["total"]
        ):
            out.append("    %-16s %d" % (category, bucket["total"]))

    if summary["actions"]:
        out.append("")
        out.append(_paint("  Fix these first", _BOLD, color))
        for line in scoring.action_plan(summary):
            for index, piece in enumerate(_wrap(line, 70)):
                out.append(("  " if index == 0 else "     ") + piece)

    out.append("")
    out.append(_paint("-" * 74, _DIM, color))

    for finding in shown:
        label = "[%s] %s" % (finding.severity, finding.rule)
        out.append("")
        out.append(_paint(label, _COLORS.get(finding.severity, ""), color))
        out.append("  %s" % finding.title)
        out.append("  %s %s" % (_paint("at:", _DIM, color), finding.location))
        meta = " | ".join(
            part for part in (finding.cwe, finding.extra.get("owasp", "")) if part
        )
        if meta:
            out.append("  %s %s" % (_paint("ref:", _DIM, color), meta))
        if finding.evidence:
            label = "code:" if finding.file else "seen:"
            out.append("  %s %s" % (_paint(label, _DIM, color), finding.evidence))
        reachable = finding.extra.get("reachable")
        if reachable is True:
            chain = (finding.extra.get("taint") or {}).get("chain", "user input")
            out.append("  %s %s" % (_paint("path:", _DIM, color), chain))
        elif reachable is False:
            out.append(
                "  %s no path from user input found in this project - still review it"
                % _paint("path:", _DIM, color)
            )
        if finding.detail:
            for line in _wrap(finding.detail, 68):
                out.append("  %s" % line)
        if show_fix and finding.fix:
            out.append("  %s" % _paint("fix:", _DIM, color))
            for line in _wrap(finding.fix, 68):
                out.append("    %s" % line)

    out.append("")
    out.append(_paint("-" * 74, _DIM, color))
    if limit and len(findings) > len(shown):
        out.append(
            "Showing the %d most urgent of %d findings (--top 0 shows all)."
            % (len(shown), len(findings))
        )
    out.append(report.summary_line())
    return "\n".join(out)


def _wrap(text, width):
    # type: (str, int) -> list
    words = str(text).split()
    lines, current = [], ""
    for word in words:
        if not current:
            current = word
        elif len(current) + 1 + len(word) <= width:
            current += " " + word
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def render_json(report, indent=2):
    # type: (Report, int) -> str
    return json.dumps(report.to_dict(), indent=indent, sort_keys=False)


def render_html(report):
    # type: (Report) -> str
    findings = report.sorted_findings()
    summary = scoring.summarise(findings)
    counts = summary["counts"]
    grade = summary["grade"]
    grade_color = GRADE_COLORS.get(grade, "#6b7280")

    rows = []
    for finding in findings:
        color = _HTML_COLORS.get(finding.severity, "#6b7280")
        rows.append(
            """
      <tr>
        <td><span class="badge" style="background:%s">%s</span></td>
        <td><code>%s</code></td>
        <td><strong>%s</strong><div class="detail">%s</div>%s<div class="refs">%s</div></td>
        <td><code>%s</code></td>
        <td><code>%s</code></td>
      </tr>"""
            % (
                color,
                html.escape(finding.severity),
                html.escape(finding.rule),
                html.escape(finding.title),
                html.escape(finding.detail),
                (
                    '<div class="fix"><b>Fix:</b> %s</div>' % html.escape(finding.fix)
                    if finding.fix
                    else ""
                ),
                html.escape(
                    " | ".join(
                        part
                        for part in (
                            finding.cwe,
                            finding.extra.get("owasp", ""),
                            (
                                "reachable: %s" % (finding.extra.get("taint") or {}).get("chain", "")
                                if finding.extra.get("reachable") is True
                                else ("no path from user input found" if finding.extra.get("reachable") is False else "")
                            ),
                        )
                        if part
                    )
                ),
                html.escape(finding.location),
                html.escape(finding.evidence),
            )
        )
    if not rows:
        rows.append(
            '<tr><td colspan="5" class="clean">No findings in what was checked.</td></tr>'
        )

    meta_rows = "".join(
        "<li><b>%s:</b> %s</li>" % (html.escape(k), html.escape(str(v)))
        for k, v in report.meta.items()
        if v
    )
    chips = "".join(
        '<span class="chip" style="border-color:%s;color:%s">%s %d</span>'
        % (_HTML_COLORS[level], _HTML_COLORS[level], level, counts.get(level, 0))
        for level in Severity.ALL
    )
    actions = "".join(
        "<li><b>%s</b> <span class=\"sev\">%s &middot; %d finding(s)</span><br>%s</li>"
        % (
            html.escape(action["title"]),
            html.escape(action["severity"]),
            action["count"],
            html.escape(action["fix"] or ""),
        )
        for action in summary["actions"]
    )
    category_rows = "".join(
        "<tr><td>%s</td><td>%d</td></tr>" % (html.escape(name), bucket["total"])
        for name, bucket in sorted(
            summary["categories"].items(), key=lambda item: -item[1]["total"]
        )
    )

    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 20px; background: #f7f8fa; color: #1b2430;
         font: 15px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  .wrap { max-width: 1120px; margin: 0 auto; }
  h1 { font-size: 24px; margin: 0 0 6px; }
  h2 { font-size: 17px; margin: 28px 0 10px; }
  .sub { color: #5b6674; font-size: 13px; margin-bottom: 18px; }
  .hero { display: flex; gap: 18px; align-items: center; background: #fff; border-radius: 12px;
          padding: 18px 20px; box-shadow: 0 1px 3px rgba(16,24,40,.08); margin-bottom: 18px; }
  .grade { width: 74px; height: 74px; border-radius: 50%%; display: flex; align-items: center;
           justify-content: center; color: #fff; font-size: 30px; font-weight: 800; flex: 0 0 auto; }
  .hero p { margin: 0; }
  .hero .verdict { color: #5b6674; font-size: 13px; }
  .hero .score { font-size: 13px; color: #5b6674; }
  ul.meta { list-style: none; padding: 0; margin: 0 0 18px; color: #5b6674; font-size: 13px; }
  ul.meta li { margin-bottom: 2px; }
  .chips { margin-bottom: 8px; }
  .chip { display: inline-block; padding: 3px 10px; margin-right: 6px; border-radius: 999px;
          border: 1px solid; font-size: 12px; font-weight: 600; background: #fff; }
  ol.actions { background: #fff; border-radius: 12px; padding: 16px 16px 16px 34px;
               box-shadow: 0 1px 3px rgba(16,24,40,.08); margin: 0 0 8px; }
  ol.actions li { margin-bottom: 12px; font-size: 13.5px; }
  ol.actions .sev { color: #5b6674; font-weight: 400; font-size: 12px; }
  table { width: 100%%; border-collapse: collapse; background: #fff; border-radius: 10px;
          overflow: hidden; box-shadow: 0 1px 3px rgba(16,24,40,.08); }
  th, td { text-align: left; padding: 12px 14px; border-bottom: 1px solid #e6e9ee;
           vertical-align: top; font-size: 13.5px; }
  th { background: #eef1f6; font-size: 12px; letter-spacing: .04em; text-transform: uppercase;
       color: #48525f; }
  tr:last-child td { border-bottom: 0; }
  .badge { color: #fff; padding: 2px 8px; border-radius: 5px; font-size: 11px; font-weight: 700; }
  .detail { color: #4b5663; margin-top: 4px; }
  .refs { color: #8a93a0; font-size: 11.5px; margin-top: 4px; }
  .fix { color: #0f5132; background: #eefaf2; border-left: 3px solid #34a853;
         padding: 6px 10px; margin-top: 8px; border-radius: 4px; font-size: 12.5px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
         font-size: 12.5px; background: #f1f3f7; padding: 1px 5px; border-radius: 4px;
         word-break: break-word; }
  .clean { text-align: center; color: #12805c; padding: 28px; }
  .two { display: flex; gap: 18px; flex-wrap: wrap; }
  .two > div { flex: 1 1 280px; }
  footer { margin-top: 22px; color: #7b8593; font-size: 12px; }
  @media print { body { background: #fff; } .hero, table, ol.actions { box-shadow: none; } }
</style>
</head>
<body>
<div class="wrap">
  <h1>%s</h1>
  <div class="sub">%s</div>

  <div class="hero">
    <div class="grade" style="background:%s">%s</div>
    <div>
      <p><b>%s</b></p>
      <p class="verdict">%s</p>
      <p class="score">Score %d/100 &middot; %d finding(s)</p>
    </div>
  </div>

  <ul class="meta">%s</ul>
  <div class="chips">%s</div>

  <div class="two">
    <div>
      <h2>Fix these first</h2>
      <ol class="actions">%s</ol>
    </div>
    <div>
      <h2>By category</h2>
      <table><thead><tr><th>Category</th><th>Findings</th></tr></thead><tbody>%s</tbody></table>
    </div>
  </div>

  <h2>All findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Issue</th><th>Location</th><th>Evidence</th></tr></thead>
    <tbody>%s</tbody>
  </table>
  <footer>Generated by GenSQL Defense on %s. Static and passive checks only &mdash; review every finding before acting.</footer>
</div>
</body>
</html>
""" % (
        html.escape(report.title),
        html.escape(report.title),
        html.escape(report.summary_line()),
        grade_color,
        html.escape(grade),
        html.escape(summary["verdict"]),
        html.escape(summary["verdict"]),
        summary["score"],
        len(findings),
        meta_rows,
        chips,
        actions or "<li>Nothing to do.</li>",
        category_rows or "<tr><td>None</td><td>0</td></tr>",
        "".join(rows),
        datetime.datetime.now().strftime("%d/%m/%Y %H:%M"),
    )


def write_text(path, text):
    # type: (str, str) -> str
    _ensure_parent(path)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text if text.endswith("\n") else text + "\n")
    return path


def write_json(report, path):
    # type: (Report, str) -> str
    return write_text(path, render_json(report))


def write_html(report, path):
    # type: (Report, str) -> str
    return write_text(path, render_html(report))


def _ensure_parent(path):
    # type: (str) -> None
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent)
