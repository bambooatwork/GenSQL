"""Command line entry point."""

import argparse
import datetime
import os
import subprocess
import sys
from typing import List, Optional

from defense import config as config_module
from defense import deps as deps_module
from defense import autofix, hardening, outputs, rules as rules_module, sbom, scoring
from defense.models import Finding, Report, Severity
from defense.report import render_text
from defense.scanner import DEFAULT_EXCLUDES, LANGUAGE_BY_EXT, audit_path
from defense.webcheck import check_url

def _program_name():
    # type: () -> str
    """Show the command the user actually typed, not always ``python -m``."""
    name = os.path.basename(sys.argv[0] or "")
    if name in ("", "-c", "__main__.py", "python", "python3"):
        return "python -m defense"
    return name


PROG = _program_name()
__version__ = "1.1.0"

REPORT_FORMATS = outputs.FORMATS


# ── helpers ─────────────────────────────────────────────────────────────────

def _defaults(**overrides):
    # type: (**object) -> argparse.Namespace
    base = {
        "config": None,
        "format": None,
        "output": None,
        "out": None,
        "json": None,
        "html": None,
        "sarif": None,
        "markdown": None,
        "junit": None,
        "csv": None,
        "min_severity": None,
        "fail_on": None,
        "baseline": None,
        "write_baseline": None,
        "quiet": False,
        "no_color": False,
        "no_fix": False,
        "progress": False,
        "exclude": None,
        "ext": None,
        "category": None,
        "timeout": 10.0,
        "insecure": False,
        "online": False,
        "path": None,
        "url": None,
        "explain": None,
        "search": None,
        "directory": None,
        "no_workflow": False,
        "changed": None,
        "jobs": 1,
        "top": None,
        "preset": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def _stamp():
    # type: () -> str
    return datetime.datetime.now().strftime("%d/%m/%Y %H:%M")


def _want_color(args):
    # type: (argparse.Namespace) -> bool
    if getattr(args, "no_color", False):
        return False
    if not sys.stdout.isatty():
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return True


def _progress_printer(args):
    # type: (argparse.Namespace) -> object
    """A callback that shows each file as it is scanned, when asked for."""
    if not getattr(args, "progress", False):
        return None

    def show(name):
        sys.stderr.write("\r  scanning %-58s" % str(name)[:58])
        sys.stderr.flush()

    return show


def _changed_files(root, ref):
    # type: (str, str) -> Optional[List[str]]
    """Files changed since ``ref`` (plus untracked ones), or None if not a repo."""
    abs_root = os.path.realpath(root)
    directory = abs_root if os.path.isdir(abs_root) else os.path.dirname(abs_root)
    try:
        top_res = subprocess.run(
            ["git", "-C", directory, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if top_res.returncode != 0 or not top_res.stdout.strip():
        return None
    repo_root = os.path.realpath(top_res.stdout.strip())

    commands = (
        ["git", "-C", repo_root, "diff", "--name-only", "--diff-filter=ACMRTUXB", ref],
        ["git", "-C", repo_root, "ls-files", "--others", "--exclude-standard"],
    )
    found = []
    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        for line in result.stdout.splitlines():
            line = line.strip()
            if line:
                candidate = os.path.realpath(os.path.join(repo_root, line))
                if os.path.isdir(abs_root):
                    if candidate == abs_root or candidate.startswith(abs_root + os.sep):
                        found.append(candidate)
                elif candidate == abs_root:
                    found.append(candidate)
    return sorted(set(found))


def _apply_preset(args):
    # type: (argparse.Namespace) -> None
    """Resolve optional --preset ('beginner', 'pro', 'ci') without overriding explicit flags."""
    preset = (getattr(args, "preset", None) or "").strip().lower()
    workers = max(2, min(8, os.cpu_count() or 4))

    if preset == "beginner":
        if getattr(args, "top", None) is None:
            args.top = 10
        if getattr(args, "min_severity", None) is None:
            args.min_severity = Severity.LOW
    elif preset == "pro":
        if getattr(args, "min_severity", None) is None:
            args.min_severity = Severity.INFO
        if getattr(args, "fail_on", None) is None:
            args.fail_on = Severity.MEDIUM
        if getattr(args, "jobs", None) is None:
            args.jobs = workers
        if getattr(args, "top", None) is None:
            args.top = 0
    elif preset == "ci":
        if getattr(args, "fail_on", None) is None:
            args.fail_on = Severity.HIGH
        if getattr(args, "jobs", None) is None:
            args.jobs = workers
        args.no_color = True

    if getattr(args, "jobs", None) is None:
        args.jobs = 1


def _load_config(args, start="."):
    # type: (argparse.Namespace, str) -> dict
    try:
        return config_module.load(getattr(args, "config", None), start)
    except config_module.ConfigError as error:
        print("error: %s" % error, file=sys.stderr)
        raise SystemExit(2)


def _excludes(args, config):
    # type: (argparse.Namespace, dict) -> tuple
    names = list(DEFAULT_EXCLUDES)
    names.extend(str(item) for item in (config.get("exclude") or []))
    extra = getattr(args, "exclude", None)
    if extra:
        names.extend(part.strip() for part in extra.replace(",", " ").split() if part.strip())
    return tuple(dict.fromkeys(names))


def _extensions(args):
    # type: (argparse.Namespace) -> Optional[tuple]
    extra = getattr(args, "ext", None)
    if not extra:
        return None
    wanted = []
    for name in extra.replace(",", " ").split():
        name = name.strip().lower()
        if not name:
            continue
        if not name.startswith("."):
            name = "." + name
        wanted.append(name)
    unknown = [name for name in wanted if name not in LANGUAGE_BY_EXT]
    if unknown:
        raise SystemExit(
            "error: unsupported extension(s): %s (supported: %s)"
            % (", ".join(unknown), ", ".join(sorted(LANGUAGE_BY_EXT)))
        )
    return tuple(wanted)


def _categories(args, config):
    # type: (argparse.Namespace, dict) -> Optional[List[str]]
    chosen = list(getattr(args, "category", None) or [])
    if not chosen:
        chosen = list(config.get("categories") or [])
    return chosen or None


def _fail_on(args, config):
    # type: (argparse.Namespace, dict) -> str
    value = getattr(args, "fail_on", None) or config.get("fail_on") or Severity.HIGH
    try:
        return Severity.normalize(value)
    except ValueError:
        print("warning: unknown fail-on level %r, using HIGH" % value, file=sys.stderr)
        return Severity.HIGH


def _exit_code(findings, args, config):
    # type: (List[Finding], argparse.Namespace, dict) -> int
    threshold = _fail_on(args, config)
    return 1 if any(Severity.at_least(f.severity, threshold) for f in findings) else 0


def _write_outputs(report, args, config, prefix):
    # type: (Report, argparse.Namespace, dict, str) -> List[str]
    written = []  # type: List[str]
    outdir = getattr(args, "out", None)
    if outdir and not os.path.isdir(outdir):
        os.makedirs(outdir)

    def emit(fmt, path):
        if path in written:
            return
        content = outputs.render(report, fmt, text_renderer=lambda r: render_text(r, color=False))
        written.append(outputs.write(path, content))

    fmt = getattr(args, "format", None)
    if fmt:
        target = getattr(args, "output", None)
        if not target:
            name = "%s%s" % (prefix, outputs.EXTENSIONS.get(fmt, ".txt"))
            target = os.path.join(outdir, name) if outdir else name
        emit(fmt, target)

    for name in ("json", "html", "sarif", "markdown", "junit", "csv"):
        path = getattr(args, name, None)
        if path:
            emit(name, path)

    if outdir:
        for name in ("html", "json", "sarif", "markdown"):
            emit(name, os.path.join(outdir, "%s%s" % (prefix, outputs.EXTENSIONS[name])))

    for name, path in (config.get("outputs") or {}).items():
        if name in REPORT_FORMATS and path:
            emit(name, str(path))

    return written


def _finish(report, args, config, prefix):
    # type: (Report, argparse.Namespace, dict, str) -> int
    findings = report.findings
    if not getattr(args, "quiet", False):
        print(
            render_text(
                report,
                color=_want_color(args),
                show_fix=not getattr(args, "no_fix", False),
                limit=getattr(args, "top", None),
            )
        )
        if getattr(args, "preset", None) == "beginner" and findings:
            print(
                "Tip: start with 'Fix these first' above, or run '%s rules --explain RULE-ID' for details."
                % PROG
            )
    else:
        summary = scoring.summarise(findings)
        print(
            "%s - grade %s (%d/100) - %s"
            % (report.title, summary["grade"], summary["score"], report.summary_line())
        )

    try:
        written = _write_outputs(report, args, config, prefix)
    except OSError as error:
        print("error: could not write the report (%s)" % error, file=sys.stderr)
        return 2
    for path in written:
        print("report: %s" % path)

    return _exit_code(findings, args, config)


def _apply_filters(findings, args, config, write_baseline=None):
    # type: (List[Finding], argparse.Namespace, dict, Optional[str]) -> tuple
    """Ignore rules, baseline and severity floor, in that order."""
    findings, ignored = config_module.filter_findings(config, findings)

    baseline_path = write_baseline or getattr(args, "baseline", None) or config.get("baseline")
    known = 0
    if write_baseline:
        count = config_module.write_baseline(write_baseline, findings)
        print("baseline: %d finding(s) recorded in %s" % (count, write_baseline))
    elif baseline_path:
        baseline = config_module.load_baseline(str(baseline_path))
        findings, known = config_module.apply_baseline(findings, baseline)

    min_severity = getattr(args, "min_severity", None) or config.get("min_severity")
    if min_severity:
        try:
            floor = Severity.normalize(min_severity)
        except ValueError:
            floor = None
            print("warning: unknown min-severity %r, ignored" % min_severity, file=sys.stderr)
        if floor:
            findings = [f for f in findings if Severity.at_least(f.severity, floor)]

    if ignored:
        print("note: %d finding(s) ignored by the config" % ignored, file=sys.stderr)
    if known:
        print("note: %d finding(s) already in the baseline" % known, file=sys.stderr)
    return findings, ignored, known


# ── commands ────────────────────────────────────────────────────────────────

def run_audit(path, args=None, categories=None, rules_only=False):
    # type: (str, Optional[argparse.Namespace], Optional[List[str]], bool) -> int
    """Audit source code and print the report.  Returns the exit code."""
    args = _clone(args) if args else _defaults()
    _apply_preset(args)
    start = path if os.path.isdir(path) else (os.path.dirname(path) or ".")
    config = _load_config(args, start)
    chosen = categories or _categories(args, config)

    files = None
    changed = getattr(args, "changed", None)
    if changed is not None:
        files = _changed_files(path, changed)
        if files is None:
            print(
                "error: --changed needs a git working tree (and git on PATH): %s" % path,
                file=sys.stderr,
            )
            return 2
        if not files:
            print("No changed files since %s - nothing to scan." % changed)
            return 0

    progress = _progress_printer(args)
    try:
        findings, stats = audit_path(
            path,
            excludes=_excludes(args, config),
            include_ext=_extensions(args),
            categories=chosen,
            rules_only=rules_only,
            files=files,
            jobs=int(getattr(args, "jobs", 1) or 1),
            progress=progress,
            taint=not bool(getattr(args, "no_taint", False)),
        )
    except IOError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    finally:
        if progress:
            sys.stderr.write("\r" + " " * 70 + "\r")

    findings, ignored, known = _apply_filters(
        findings, args, config, write_baseline=getattr(args, "write_baseline", None)
    )
    if getattr(args, "reachable_only", False):
        findings = [f for f in findings if f.extra.get("reachable") is not False]

    scope = "%d file(s) scanned" % stats["files_scanned"]
    if stats["languages"]:
        scope += " (" + ", ".join(
            "%s %d" % (name, count) for name, count in sorted(stats["languages"].items())
        ) + ")"
    if stats["files_skipped"]:
        scope += ", %d skipped" % stats["files_skipped"]

    title = "GenSQL Defense - source code audit"
    if categories == ["Secrets"]:
        title = "GenSQL Defense - secret scan"

    report = Report(
        title=title,
        findings=findings,
        meta={
            "target": os.path.abspath(path),
            "scope": scope,
            "generated": _stamp(),
            "config": config.get("_path") or "(defaults)",
            "baseline": ("%d known" % known) if known else "",
        },
    )
    return _finish(report, args, config, "defense-secrets" if categories == ["Secrets"] else "audit-report")


def run_secrets(path, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    return run_audit(path, args, categories=["Secrets"], rules_only=True)


def run_deps(path, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Check dependency manifests for known-vulnerable and unpinned versions."""
    args = _clone(args) if args else _defaults()
    _apply_preset(args)
    config = _load_config(args, path if os.path.isdir(path) else (os.path.dirname(path) or "."))
    try:
        findings, stats = deps_module.audit(
            path,
            excludes=_excludes(args, config),
            online=bool(getattr(args, "online", False)),
            timeout=float(getattr(args, "timeout", 8.0) or 8.0),
        )
    except IOError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    findings, ignored, known = _apply_filters(findings, args, config)

    scope = "%d manifest(s), %d dependency entr(ies)" % (
        stats["manifests"], stats["dependencies"]
    )
    if stats["online"]:
        scope += "; versions checked against %s" % (stats["online_source"] or "the registry")
    else:
        scope += "; offline - curated vulnerability list only"

    report = Report(
        title="GenSQL Defense - dependency audit",
        findings=findings,
        meta={"target": os.path.abspath(path), "scope": scope, "generated": _stamp()},
    )
    return _finish(report, args, config, "deps-report")


def run_web(url, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Run the passive web checks.  Returns the exit code."""
    args = _clone(args) if args else _defaults()
    _apply_preset(args)
    config = _load_config(args, ".")
    web_config = config.get("web") or {}
    timeout = float(
        getattr(args, "timeout", None) or web_config.get("timeout") or 10.0
    )
    insecure = bool(getattr(args, "insecure", False) or web_config.get("insecure"))

    try:
        findings, info = check_url(url, timeout=timeout, insecure=insecure)
    except ValueError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 - network failures are reported, not raised
        print(
            "error: could not reach %s (%s: %s)" % (url, type(error).__name__, error),
            file=sys.stderr,
        )
        print(
            "hint: check the URL, that the site is up, and whether it needs "
            "--insecure for a self-signed certificate.",
            file=sys.stderr,
        )
        return 2

    findings, ignored, known = _apply_filters(findings, args, config)

    meta = {
        "target": info["url"],
        "final url": info.get("final_url"),
        "http status": info.get("status"),
        "server": info.get("server") or "(not advertised)",
        "generated": _stamp(),
    }
    tls = info.get("tls") or {}
    if tls.get("version"):
        meta["tls"] = "%s, %s" % (tls.get("version"), tls.get("cipher") or "")
    if isinstance(tls.get("expires_in_days"), int):
        meta["certificate"] = "expires in %d day(s)" % tls["expires_in_days"]
    if info.get("allow"):
        meta["methods"] = info["allow"]
    if info.get("redirects"):
        meta["redirects"] = " -> ".join(str(code) for code, _ in info["redirects"])

    report = Report(
        title="GenSQL Defense - passive website check",
        findings=findings,
        meta=meta,
    )
    code = _finish(report, args, config, "web-report")
    if not getattr(args, "quiet", False):
        print(
            "Note: this check sent three ordinary requests (page, OPTIONS, "
            "security.txt) and one TLS handshake, with no injection payloads. It "
            "reports configuration, not whether the app is injectable - run the "
            "code audit for that."
        )
    return code


def run_harden(outdir, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Write the hardening pack.  Returns the exit code."""
    try:
        written = hardening.write_bundle(outdir)
    except OSError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    if not getattr(args, "quiet", False):
        print("Hardening pack written to %s:" % os.path.abspath(outdir))
        for path in written:
            print("  %s" % os.path.basename(path))
        print("")
        print("Start with hardening_checklist.md, then adapt the server and WAF files")
        print("to your own paths and domain names before deploying them.")
    else:
        print("hardening pack: %d file(s) in %s" % (len(written), os.path.abspath(outdir)))
    return 0


def run_quick(path, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """One command for a first look: code, secrets and dependencies together."""
    args = _clone(args) if args else _defaults()
    _apply_preset(args)
    start = path if os.path.isdir(path) else (os.path.dirname(path) or ".")
    config = _load_config(args, start)

    files = None
    changed = getattr(args, "changed", None)
    if changed is not None:
        files = _changed_files(path, changed)
        if files is None:
            print(
                "error: --changed needs a git working tree (and git on PATH): %s" % path,
                file=sys.stderr,
            )
            return 2
        if not files:
            print("No changed files since %s - nothing to scan." % changed)
            return 0

    progress = _progress_printer(args)
    try:
        findings, stats = audit_path(
            path,
            excludes=_excludes(args, config),
            include_ext=_extensions(args),
            categories=_categories(args, config),
            jobs=int(getattr(args, "jobs", 1) or 1),
            progress=progress,
            files=files,
        )
        dep_findings, dep_stats = deps_module.audit(
            path,
            excludes=_excludes(args, config),
            online=bool(getattr(args, "online", False)),
            timeout=float(getattr(args, "timeout", 8.0) or 8.0),
        )
    except IOError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    finally:
        if progress:
            sys.stderr.write("\r" + " " * 70 + "\r")

    findings = findings + dep_findings
    findings, ignored, known = _apply_filters(findings, args, config)

    scope = "%d file(s) scanned, %d manifest(s), %d dependency entr(ies)" % (
        stats["files_scanned"], dep_stats["manifests"], dep_stats["dependencies"]
    )
    if dep_stats["online"]:
        scope += "; dependency versions checked online"

    report = Report(
        title="GenSQL Defense - quick scan",
        findings=findings,
        meta={"target": os.path.abspath(path), "scope": scope, "generated": _stamp()},
    )
    return _finish(report, args, config, "quick-report")


def run_fix(path, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Apply the fixes that can be verified, or show what they would change."""
    args = args or _defaults()
    config = _load_config(args, path if os.path.isdir(path) else (os.path.dirname(path) or "."))
    try:
        findings, _stats = audit_path(path, excludes=_excludes(args, config), taint=False)
    except IOError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    findings, _ignored, _known = _apply_filters(findings, args, config)
    base = os.path.abspath(path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path)))

    by_file = {}  # type: Dict[str, List]
    for finding in findings:
        if not finding.file:
            continue
        target = os.path.join(base, finding.file)
        if os.path.isfile(target):
            by_file.setdefault(target, []).append(finding)

    dry_run = not bool(getattr(args, "apply", False))
    include_review = bool(getattr(args, "include_review", False))
    show_diff = not bool(getattr(args, "no_diff", False))

    fixed = skipped = 0
    pending = []
    for target in sorted(by_file):
        result = autofix.apply_fixes(
            target, by_file[target], dry_run=dry_run, include_review=include_review, root=base
        )
        if not result.applied and not result.skipped:
            continue
        print("")
        print(result.path)
        for rule, line, note in result.applied:
            print("  %-8s %-28s line %-4s %s" % ("fixed" if result.written else "would fix", rule, line, note))
        for rule, line, reason in result.skipped:
            print("  %-8s %-28s line %-4s %s" % ("skipped", rule, line, reason))
        skipped += len(result.skipped)
        if result.applied:
            fixed += len(result.applied)
            pending.append(result.path)
            if show_diff and result.diff:
                print("")
                for line in result.diff.splitlines():
                    print("  " + line)

    print("")
    if not fixed:
        print("Nothing to fix automatically.")
        print(
            "Rules with a fixer: %s"
            % ", ".join(sorted(autofix.fixable_rules()))
        )
        return 0

    if dry_run:
        print(
            "%d fix(es) ready in %d file(s), %d skipped. Nothing was written - rerun with --apply."
            % (fixed, len(pending), skipped)
        )
    else:
        print(
            "%d fix(es) written to %d file(s), %d skipped. Re-run 'audit' and your tests."
            % (fixed, len(pending), skipped)
        )
    return 1


def run_sbom(path, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Write a CycloneDX SBOM for the project's dependencies."""
    args = args or _defaults()
    config = _load_config(args, path if os.path.isdir(path) else (os.path.dirname(path) or "."))
    try:
        document = sbom.build(path, excludes=_excludes(args, config))
    except IOError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    components = document["components"]
    output = getattr(args, "output", None) or "sbom.cdx.json"
    try:
        sbom.write(path, output, excludes=_excludes(args, config))
    except OSError as error:
        print("error: could not write %s (%s)" % (output, error), file=sys.stderr)
        return 2

    if not getattr(args, "quiet", False):
        print("")
        print("SBOM written to %s" % output)
        print("  %d component(s) across %d ecosystem(s)"
              % (len(components), len(set(c["properties"][0]["value"] for c in components))))
        by_kind = {}
        for component in components:
            kind = component["properties"][0]["value"]
            by_kind[kind] = by_kind.get(kind, 0) + 1
        for kind in sorted(by_kind):
            print("  %-12s %d" % (kind, by_kind[kind]))
    return 0


def run_all(args):
    # type: (argparse.Namespace) -> int
    """Audit code, check dependencies and a site, and write the pack."""
    outdir = getattr(args, "out", None) or "defense-report"
    if not os.path.isdir(outdir):
        os.makedirs(outdir)

    worst = 0
    if getattr(args, "path", None):
        print("")
        print("### 1/4  Source code audit")
        worst = max(worst, run_audit(args.path, _clone(args, out=outdir)))

        print("")
        print("### 2/4  Dependencies")
        worst = max(worst, run_deps(args.path, _clone(args, out=outdir)))
    if getattr(args, "url", None):
        print("")
        print("### 3/4  Passive website check")
        worst = max(worst, run_web(args.url, _clone(args, out=outdir)))
    print("")
    print("### 4/4  Hardening pack")
    worst = max(worst, run_harden(os.path.join(outdir, "hardening"), args))
    print("")
    print("All output is in %s" % os.path.abspath(outdir))
    return worst


def _clone(args, **overrides):
    # type: (argparse.Namespace, **object) -> argparse.Namespace
    clone = argparse.Namespace(**vars(args))
    for key, value in overrides.items():
        setattr(clone, key, value)
    return clone


def run_rules(args):
    # type: (argparse.Namespace) -> int
    """List the catalogue, filter/search it, or explain one rule."""
    explain = getattr(args, "explain", None)
    if explain:
        rule = rules_module.explain_rule(explain)
        if not rule:
            print("error: no rule called %r" % explain, file=sys.stderr)
            print("hint: run '%s rules' to see the list" % PROG, file=sys.stderr)
            return 2
        print("")
        print("%s  [%s]" % (rule.id, rule.severity))
        print(rule.title)
        print("")
        print("Category : %s" % rule.category)
        print("Languages: %s" % (", ".join(rule.languages) if rule.languages else "any"))
        if rule.cwe:
            print("CWE      : %s" % rule.cwe)
        if rule.owasp:
            print("OWASP    : %s" % rule.owasp)
        print("")
        print("What it means")
        for line in rule.detail.split("\n"):
            print("  " + line)
        print("")
        print("How to fix it")
        for line in rule.fix.split("\n"):
            print("  " + line)
        print("")
        print("Pattern  : %s" % rule.pattern)
        if rule.negative:
            print("Excluded : %s" % rule.negative)
        return 0

    cat_filter = set(
        str(c).strip().lower()
        for c in (getattr(args, "category", None) or [])
        if str(c).strip()
    )
    search_term = (getattr(args, "search", None) or "").strip().lower()

    catalogue = rules_module.catalogue()
    matched = []
    for rule in sorted(catalogue, key=lambda r: (Severity.rank(r.severity), r.category, r.id)):
        if cat_filter and rule.category.lower() not in cat_filter:
            continue
        if search_term:
            haystack = " ".join((rule.id, rule.title, rule.detail, rule.category, rule.cwe)).lower()
            if search_term not in haystack:
                continue
        matched.append(rule)

    print("")
    print("%-30s %-9s %-15s %s" % ("RULE", "SEVERITY", "CATEGORY", "TITLE"))
    print("-" * 100)
    for rule in matched:
        print("%-30s %-9s %-15s %s" % (rule.id, rule.severity, rule.category, rule.title))
    print("")
    print(
        "%d of %d rule(s) shown. Explain one with: %s rules --explain RULE-ID"
        % (len(matched), len(catalogue), PROG)
    )
    return 0


def run_init(args):
    # type: (argparse.Namespace) -> int
    """Write a config, an empty baseline and a CI workflow."""
    target = getattr(args, "directory", None) or "."
    if not os.path.isdir(target):
        os.makedirs(target)

    config_path = os.path.join(target, config_module.CONFIG_NAME)
    if os.path.exists(config_path):
        print("kept existing %s" % config_path)
    else:
        config_module.write_default(config_path)
        print("wrote %s" % config_path)

    baseline_path = os.path.join(target, ".gensql-defense-baseline.json")
    if not os.path.exists(baseline_path):
        config_module.write_baseline(baseline_path, [])
        print("wrote %s (empty - fill it with --write-baseline once you accept "
              "the current findings)" % baseline_path)

    if not getattr(args, "no_workflow", False):
        workflow = os.path.join(target, ".github", "workflows", "gensql-defense.yml")
        if not os.path.exists(workflow):
            directory = os.path.dirname(workflow)
            if not os.path.isdir(directory):
                os.makedirs(directory)
            with open(workflow, "w", encoding="utf-8") as handle:
                handle.write(hardening.GITHUB_ACTION)
            print("wrote %s" % workflow)

    print("")
    print("Next:")
    print("  %s audit %s --html defense-report.html" % (PROG, target))
    print("  %s web https://your-site.example" % PROG)
    print("  %s audit %s --write-baseline %s   # accept today's findings"
          % (PROG, target, baseline_path))
    return 0


def run_version(args=None):
    # type: (Optional[argparse.Namespace]) -> int
    print(
        "GenSQL Defense %s - %d rules, %d categories"
        % (__version__, len(rules_module.catalogue()), len(rules_module.CATEGORIES))
    )
    print("Built by Jeevraj")
    print("Python %s on %s" % (sys.version.split()[0], sys.platform))
    print("Reports: %s" % ", ".join(REPORT_FORMATS))
    return 0


# ── argument parsing ────────────────────────────────────────────────────────

def build_parser():
    # type: () -> argparse.ArgumentParser
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Defense checks for your own code and your own website: "
                    "a source audit (SQL injection, secrets, risky patterns), a "
                    "dependency audit, passive configuration checks and a "
                    "hardening pack.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  %s quick .                       # first look: code + secrets + deps\n"
               "  %s quick . --preset beginner     # top 10 urgent fixes with guidance\n"
               "  %s audit . --preset pro          # all severities, multi-core, fail on MEDIUM\n"
               "  %s audit . --changed             # only files changed since HEAD\n"
               "  %s audit .\n"
               "  %s audit ./src --format sarif --output defense.sarif\n"
               "  %s secrets .\n"
               "  %s deps . --online\n"
               "  %s web https://example.com --html web.html\n"
               "  %s harden ./hardening\n"
               "  %s all --path . --url https://example.com --out ./report\n"
               "  %s rules --explain SQLI-STRING-BUILD\n"
               "  %s init .\n"
               % ((PROG,) * 13),
    )
    parser.add_argument("--version", action="version", version="GenSQL Defense " + __version__)
    sub = parser.add_subparsers(dest="command")

    def common(p, include_out=True):
        p.add_argument("--preset", type=str.lower, choices=["beginner", "pro", "ci"],
                       help="preset mode: beginner (top 10 + fixes), pro (all + parallel + strict), ci (no-color + parallel)")
        p.add_argument("--config", metavar="PATH", help="path to .gensql-defense.json")
        p.add_argument("--format", choices=list(REPORT_FORMATS), help="write a report in this format")
        p.add_argument("--output", metavar="PATH", help="where to write --format")
        if include_out:
            p.add_argument("--out", metavar="DIR", help="write html, json, sarif and markdown here")
        p.add_argument("--html", metavar="PATH", help="write an HTML report here")
        p.add_argument("--json", metavar="PATH", help="write a JSON report here")
        p.add_argument("--sarif", metavar="PATH", help="write a SARIF report here (GitHub code scanning)")
        p.add_argument("--markdown", metavar="PATH", help="write a Markdown report here")
        p.add_argument("--junit", metavar="PATH", help="write a JUnit XML report here (CI)")
        p.add_argument("--csv", metavar="PATH", help="write a CSV report here")
        p.add_argument("--min-severity", type=str.upper, metavar="LEVEL", choices=list(Severity.ALL),
                       help="only report findings at or above this level")
        p.add_argument("--fail-on", type=str.upper, metavar="LEVEL", choices=list(Severity.ALL),
                       help="exit 1 when a finding at or above this level exists (default HIGH)")
        p.add_argument("--baseline", metavar="PATH", help="ignore findings recorded in this baseline")
        p.add_argument("--write-baseline", metavar="PATH", help="record current findings as accepted")
        p.add_argument("--quiet", action="store_true", help="print only the summary")
        p.add_argument("--no-color", action="store_true", help="plain text output")
        p.add_argument("--no-fix", action="store_true", help="omit fix paragraphs in text output (compact)")
        p.add_argument("--progress", action="store_true", help="show each file as it is scanned")
        p.add_argument("--top", type=int, metavar="N",
                       help="show only the N most urgent findings in the text report (0 = all)")

    def scan_options(p):
        p.add_argument("--exclude", metavar="NAMES",
                       help="extra directory names to skip (space or comma separated)")
        p.add_argument("--ext", metavar="EXTS", help="only these extensions, e.g. .py,.php")
        p.add_argument("--category", action="append", metavar="NAME",
                       help="only this rule category (repeatable, case-insensitive)")
        p.add_argument("--changed", nargs="?", const="HEAD", metavar="REF",
                       help="only files changed since REF (default HEAD) - fast in CI")
        p.add_argument("--jobs", type=int, default=None, metavar="N",
                       help="scan N files at once (default 1, or auto with --preset pro/ci)")
        p.add_argument("--no-taint", action="store_true",
                       help="skip the reachability analysis (faster, no path verdicts)")
        p.add_argument("--reachable-only", action="store_true",
                       help="show only injection findings that user input can actually reach")

    audit = sub.add_parser("audit", help="source audit: SQL injection, secrets, risky patterns")
    audit.add_argument("path", help="file or directory to audit")
    scan_options(audit)
    common(audit)

    secrets_cmd = sub.add_parser("secrets", help="look for committed credentials")
    secrets_cmd.add_argument("path", help="file or directory to scan")
    scan_options(secrets_cmd)
    common(secrets_cmd)

    deps = sub.add_parser("deps", help="dependency versions and known vulnerabilities")
    deps.add_argument("path", help="project directory")
    deps.add_argument("--online", action="store_true",
                      help="query OSV vulnerability API and compare against newest release on PyPI/npm")
    deps.add_argument("--timeout", type=float, default=8.0)
    deps.add_argument("--exclude", metavar="NAMES",
                      help="extra directory names to skip")
    common(deps)

    web = sub.add_parser("web", help="passive checks against a live website")
    web.add_argument("url", help="site to check, e.g. https://example.com")
    web.add_argument("--timeout", type=float, default=10.0, help="request timeout in seconds")
    web.add_argument("--insecure", action="store_true",
                     help="do not verify the TLS certificate (self-signed dev sites)")
    common(web)

    harden = sub.add_parser("harden", help="write the hardening pack")
    harden.add_argument("outdir", help="directory to write the pack into")
    harden.add_argument("--quiet", action="store_true")

    everything = sub.add_parser("all", help="audit, dependencies, web check and pack")
    everything.add_argument("--path", help="source tree to audit")
    everything.add_argument("--url", help="site to check")
    everything.add_argument("--out", default="defense-report", help="output directory")
    everything.add_argument("--online", action="store_true")
    everything.add_argument("--timeout", type=float, default=10.0)
    everything.add_argument("--insecure", action="store_true")
    scan_options(everything)
    common(everything, include_out=False)

    sbom_cmd = sub.add_parser("sbom", help="write a CycloneDX SBOM of the dependencies")
    sbom_cmd.add_argument("path", help="project folder")
    sbom_cmd.add_argument("-o", "--output", metavar="PATH", default="sbom.cdx.json")
    sbom_cmd.add_argument("--exclude", metavar="NAMES")
    sbom_cmd.add_argument("--config", metavar="PATH")
    sbom_cmd.add_argument("--quiet", action="store_true")

    fix = sub.add_parser("fix", help="apply verified fixes for the rules that have one")
    fix.add_argument("path", help="file or directory to fix")
    fix.add_argument("--apply", action="store_true", help="write the changes (default: show a diff)")
    fix.add_argument("--include-review", action="store_true",
                     help="also apply fixes that change behaviour, such as DEBUG or wildcard CORS")
    fix.add_argument("--no-diff", action="store_true", help="do not print the diff")
    fix.add_argument("--exclude", metavar="NAMES", help="extra directory names to skip")
    fix.add_argument("--min-severity", type=str.upper, metavar="LEVEL", choices=list(Severity.ALL))
    fix.add_argument("--config", metavar="PATH")
    fix.add_argument("--quiet", action="store_true")
    fix.add_argument("--no-color", action="store_true")

    quick = sub.add_parser("quick", help="one command: code, secrets and dependencies")
    quick.add_argument("path", help="project directory")
    quick.add_argument("--online", action="store_true",
                       help="query OSV vulnerability API and compare dependency versions with the registry")
    quick.add_argument("--timeout", type=float, default=8.0)
    scan_options(quick)
    common(quick)

    rules_cmd = sub.add_parser("rules", help="list the rule catalogue, search it, or explain one rule")
    rules_cmd.add_argument("--explain", metavar="RULE-ID", help="explain one rule in plain language")
    rules_cmd.add_argument("--category", action="append", metavar="NAME",
                           help="filter rules by category (case-insensitive)")
    rules_cmd.add_argument("--search", metavar="TEXT",
                           help="search rules by keyword, ID, or CWE")

    init_cmd = sub.add_parser("init", help="write a config, baseline and CI workflow")
    init_cmd.add_argument("directory", nargs="?", default=".", help="project directory")
    init_cmd.add_argument("--no-workflow", action="store_true",
                          help="do not write .github/workflows/gensql-defense.yml")

    sub.add_parser("version", help="show the version and rule count")
    return parser


def main(argv=None):
    # type: (Optional[List[str]]) -> int
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "audit":
        return run_audit(args.path, args)
    if args.command == "secrets":
        return run_secrets(args.path, args)
    if args.command == "quick":
        return run_quick(args.path, args)
    if args.command == "fix":
        return run_fix(args.path, args)
    if args.command == "sbom":
        return run_sbom(args.path, args)
    if args.command == "deps":
        return run_deps(args.path, args)
    if args.command == "web":
        return run_web(args.url, args)
    if args.command == "harden":
        return run_harden(args.outdir, args)
    if args.command == "all":
        if not args.path and not args.url:
            parser.error("give at least one of --path or --url")
        return run_all(args)
    if args.command == "rules":
        return run_rules(args)
    if args.command == "init":
        return run_init(args)
    if args.command == "version":
        return run_version(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
