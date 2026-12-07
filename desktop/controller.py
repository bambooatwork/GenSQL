"""Headless scan controller behind the desktop app.

Everything the GUI needs, with no tkinter in sight, so it can be tested on a
machine without a display:

    result = run(ScanRequest(mode="quick", path="."), emit=print)
    print(result.summary["grade"], len(result.report.findings))

The GUI (``desktop/app.py``) only draws widgets and calls into here.
"""

import os
import threading
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from defense import deps as deps_module
from defense import hardening, outputs, rules as rules_module, scoring, scanner
from defense.models import Report, Severity
from defense.textutil import DEFAULT_EXCLUDES
from defense.webcheck import check_url

MODES = ("quick", "audit", "secrets", "deps", "web", "harden", "rules")

MODE_LABELS = {
    "quick": "Quick scan",
    "audit": "Source code audit",
    "secrets": "Secrets only",
    "deps": "Dependencies",
    "web": "My website",
    "harden": "Hardening pack",
    "rules": "Rule browser",
}

PRESETS = ("", "beginner", "pro", "ci")
PRESET_LABELS = {
    "": "Standard",
    "beginner": "Beginner (top 10 + fixes)",
    "pro": "Pro (everything, parallel)",
    "ci": "CI (plain, fail on HIGH)",
}

SEVERITIES = ("", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


class ScanCancelled(Exception):
    """Raised when the user presses Cancel mid-scan."""


@dataclass
class ScanRequest:
    mode: str = "quick"
    path: str = ""
    url: str = ""
    preset: str = ""
    min_severity: str = ""
    online: bool = False
    jobs: int = 0
    timeout: float = 10.0
    insecure: bool = False
    out_dir: str = ""
    exclude: str = ""


@dataclass
class ScanResult:
    report: Optional[Report] = None
    summary: Dict[str, object] = field(default_factory=dict)
    written: List[str] = field(default_factory=list)
    message: str = ""
    exit_code: int = 0
    rules: List[Dict[str, object]] = field(default_factory=list)


def _emit(emit, line):
    # type: (Optional[Callable[[str], None]], str) -> None
    if emit:
        emit(line)


def _check_cancel(cancel):
    # type: (Optional[threading.Event]) -> None
    if cancel is not None and cancel.is_set():
        raise ScanCancelled()


def _apply_preset(request, findings):
    # type: (ScanRequest, List) -> List
    """The same three presets the CLI offers."""
    findings = list(findings)
    if request.min_severity:
        findings = [f for f in findings if Severity.at_least(f.severity, request.min_severity)]
    if request.preset == "beginner":
        if not request.min_severity:
            findings = [f for f in findings if Severity.at_least(f.severity, Severity.LOW)]
        findings = findings[:10]
    elif request.preset in ("pro", "ci"):
        findings = [f for f in findings if Severity.at_least(f.severity, Severity.INFO)]
    return findings


def _excludes(request):
    # type: (ScanRequest) -> tuple
    names = list(DEFAULT_EXCLUDES)
    if request.exclude:
        names.extend(p.strip() for p in request.exclude.replace(",", " ").split() if p.strip())
    return tuple(names)


def _finish(report, request, emit, cancel):
    # type: (Report, ScanRequest, Optional[Callable[[str], None]], Optional[threading.Event]) -> ScanResult
    findings = _apply_preset(request, report.findings)
    report.findings = findings
    summary = scoring.summarise(findings)
    written = []
    if request.out_dir:
        os.makedirs(request.out_dir, exist_ok=True)
        for fmt, suffix in (("html", ".html"), ("json", ".json"), ("sarif", ".sarif"), ("markdown", ".md")):
            _check_cancel(cancel)
            path = os.path.join(request.out_dir, "gensql-report" + suffix)
            outputs.write(path, outputs.render(report, fmt))
            written.append(path)
            _emit(emit, "wrote %s" % path)

    fail_on = Severity.MEDIUM if request.preset == "pro" else Severity.HIGH
    code = 1 if any(Severity.at_least(f.severity, fail_on) for f in findings) else 0
    _emit(
        emit,
        "grade %s (%d/100) - %s"
        % (summary["grade"], summary["score"], report.summary_line()),
    )
    return ScanResult(report=report, summary=summary, written=written, exit_code=code)


def run(request, emit=None, cancel=None):
    # type: (ScanRequest, Optional[Callable[[str], None]], Optional[threading.Event]) -> ScanResult
    """Run one scan and return the report, or a message for the pack/browser modes."""
    if request.mode not in MODES:
        raise ValueError("unknown mode %r" % request.mode)

    _emit(emit, "%s - starting" % MODE_LABELS.get(request.mode, request.mode))

    if request.mode == "harden":
        target = request.path or "."
        if not os.path.isdir(target):
            raise ValueError("folder does not exist: %s" % target)
        out = os.path.join(request.out_dir or target, "hardening-pack")
        _check_cancel(cancel)
        written = hardening.write_bundle(out)
        _emit(emit, "hardening pack: %d files in %s" % (len(written), out))
        return ScanResult(
            written=written,
            message="Wrote %d files to %s" % (len(written), out),
            exit_code=0,
        )

    if request.mode == "rules":
        return ScanResult(rules=list_rules(), message="%d rules" % len(rules_module.catalogue()), exit_code=0)

    if request.mode == "web":
        if not request.url:
            raise ValueError("enter a website address first")
        _emit(emit, "checking %s" % request.url)
        findings, info = check_url(
            request.url, timeout=float(request.timeout or 10.0), insecure=bool(request.insecure)
        )
        _check_cancel(cancel)
        meta = {
            "target": info.get("url", request.url),
            "final url": info.get("final_url"),
            "http status": info.get("status"),
            "server": info.get("server") or "(not advertised)",
        }
        tls = info.get("tls") or {}
        if tls.get("version"):
            meta["tls"] = "%s, %s" % (tls.get("version"), tls.get("cipher") or "")
        if isinstance(tls.get("expires_in_days"), int):
            meta["certificate"] = "expires in %d day(s)" % tls["expires_in_days"]
        report = Report(title="GenSQL Defense - passive website check", findings=findings, meta=meta)
        _emit(emit, "%d finding(s)" % len(findings))
        return _finish(report, request, emit, cancel)

    path = request.path or "."
    if not os.path.exists(path):
        raise ValueError("path does not exist: %s" % path)

    if request.mode == "deps":
        findings, stats = deps_module.audit(
            path, excludes=_excludes(request), online=bool(request.online), timeout=float(request.timeout or 8.0)
        )
        _check_cancel(cancel)
        scope = "%d manifest(s), %d dependency entr(ies)" % (stats["manifests"], stats["dependencies"])
        if stats["online"]:
            scope += "; versions checked online"
        report = Report(
            title="GenSQL Defense - dependency audit",
            findings=findings,
            meta={"target": os.path.abspath(path), "scope": scope},
        )
        _emit(emit, "%d finding(s)" % len(findings))
        return _finish(report, request, emit, cancel)

    if request.mode == "quick":
        def progress(name):
            _check_cancel(cancel)
            _emit(emit, "scanning %s" % name)

        findings, stats = scanner.audit_path(
            path,
            excludes=_excludes(request),
            jobs=max(1, int(request.jobs or 1)),
            progress=progress,
        )
        dep_findings, dep_stats = deps_module.audit(
            path, excludes=_excludes(request), online=bool(request.online)
        )
        _check_cancel(cancel)
        findings = findings + dep_findings
        scope = "%d file(s), %d manifest(s), %d dependenc(ies)" % (
            stats["files_scanned"],
            dep_stats["manifests"],
            dep_stats["dependencies"],
        )
        report = Report(
            title="GenSQL Defense - quick scan",
            findings=findings,
            meta={"target": os.path.abspath(path), "scope": scope},
        )
        _emit(emit, "%d finding(s)" % len(findings))
        return _finish(report, request, emit, cancel)

    # audit / secrets
    def progress(name):
        _check_cancel(cancel)
        _emit(emit, "scanning %s" % name)

    secrets_only = request.mode == "secrets"
    findings, stats = scanner.audit_path(
        path,
        excludes=_excludes(request),
        jobs=max(1, int(request.jobs or 1)),
        progress=progress,
        categories=["Secrets"] if secrets_only else None,
        rules_only=secrets_only,
    )
    _check_cancel(cancel)
    report = Report(
        title="GenSQL Defense - secret scan" if secrets_only else "GenSQL Defense - source code audit",
        findings=findings,
        meta={
            "target": os.path.abspath(path),
            "scope": "%d file(s) scanned" % stats["files_scanned"],
        },
    )
    _emit(emit, "%d finding(s)" % len(findings))
    return _finish(report, request, emit, cancel)


def preset_key(label):
    # type: (str) -> str
    """Map the label shown in the dropdown back to its key."""
    for key, text in PRESET_LABELS.items():
        if text == label:
            return key
    return ""


def default_report_dir():
    # type: () -> str
    """Where reports go unless the user picks somewhere else."""
    documents = os.path.expanduser("~/Documents")
    base = documents if os.path.isdir(documents) else os.path.expanduser("~")
    return os.path.join(base, "GenSQL Defense Reports")


def list_rules(category=None, search=None):
    # type: (Optional[str], Optional[str]) -> List[Dict[str, object]]
    """The catalogue, filtered, in the shape the table wants."""
    rows = []
    term = (search or "").strip().lower()
    wanted = (category or "").strip().lower()
    for rule in sorted(
        rules_module.catalogue(), key=lambda r: (Severity.rank(r.severity), r.category, r.id)
    ):
        if wanted and rule.category.lower() != wanted:
            continue
        if term:
            haystack = " ".join((rule.id, rule.title, rule.detail, rule.category, rule.cwe)).lower()
            if term not in haystack:
                continue
        rows.append(
            {
                "id": rule.id,
                "severity": rule.severity,
                "category": rule.category,
                "title": rule.title,
                "detail": rule.detail,
                "fix": rule.fix,
                "cwe": rule.cwe,
                "owasp": rule.owasp,
            }
        )
    return rows


def finding_rows(report):
    # type: (Report) -> List[Dict[str, object]]
    """Flatten findings for the table, most urgent first."""
    rows = []
    for finding in report.sorted_findings():
        rows.append(
            {
                "severity": finding.severity,
                "rule": finding.rule,
                "title": finding.title,
                "location": finding.location,
                "detail": finding.detail,
                "fix": finding.fix,
                "evidence": finding.evidence,
                "cwe": finding.cwe,
                "owasp": finding.extra.get("owasp", ""),
                "category": finding.extra.get("category", ""),
                "reachable": finding.extra.get("reachable"),
                "chain": (finding.extra.get("taint") or {}).get("chain", ""),
            }
        )
    return rows
