"""Command line interface for the GenSQL defense checks.

    python -m defense audit  <path>            static audit of source code
    python -m defense web    <url>             passive checks on a live site
    python -m defense harden <outdir>          hardening pack (checklist + rules)
    python -m defense all    --path P --url U  all of the above

Exit codes: 0 nothing to report, 1 findings at or above the threshold,
2 the check could not run.
"""

import argparse
import datetime
import os
import sys
from typing import List, Optional

from defense import hardening
from defense.models import Finding, Report, Severity
from defense.report import render_text, write_html, write_json
from defense.scanner import DEFAULT_EXCLUDES, LANGUAGE_BY_EXT, audit_path
from defense.webcheck import check_url

PROG = "python -m defense"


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


def _emit(report, args, default_prefix):
    # type: (Report, argparse.Namespace, str) -> None
    if not getattr(args, "quiet", False):
        print(render_text(report, color=_want_color(args)))
    else:
        print(report.summary_line())

    json_path = getattr(args, "json", None)
    html_path = getattr(args, "html", None)
    outdir = getattr(args, "out", None)
    if outdir:
        json_path = json_path or os.path.join(outdir, default_prefix + ".json")
        html_path = html_path or os.path.join(outdir, default_prefix + ".html")
    if json_path:
        write_json(report, json_path)
        print("JSON report: %s" % json_path)
    if html_path:
        write_html(report, html_path)
        print("HTML report: %s" % html_path)


def run_audit(path, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Audit source code and print the report.  Returns the exit code."""
    args = args or argparse.Namespace()
    min_severity = getattr(args, "min_severity", None)
    try:
        findings, stats = audit_path(
            path,
            excludes=_excludes(args),
            include_ext=_extensions(args),
            min_severity=min_severity,
        )
    except IOError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    scope = "%d file(s) scanned" % stats["files_scanned"]
    if stats["languages"]:
        scope += " (" + ", ".join(
            "%s %d" % (name, count) for name, count in sorted(stats["languages"].items())
        ) + ")"
    if stats["files_skipped"]:
        scope += ", %d skipped" % stats["files_skipped"]

    report = Report(
        title="GenSQL Defense - source code audit",
        findings=findings,
        meta={
            "target": os.path.abspath(path),
            "scope": scope,
            "generated": _stamp(),
        },
    )
    _emit(report, args, "audit-report")
    if getattr(args, "quiet", False) and not findings:
        return 0
    return 1 if findings else 0


def run_web(url, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Run the passive web checks.  Returns the exit code."""
    args = args or argparse.Namespace()
    try:
        findings, info = check_url(
            url,
            timeout=float(getattr(args, "timeout", 10.0) or 10.0),
            insecure=bool(getattr(args, "insecure", False)),
        )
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

    min_severity = getattr(args, "min_severity", None)
    if min_severity:
        findings = [f for f in findings if Severity.at_least(f.severity, min_severity)]

    meta = {
        "target": info["url"],
        "final url": info.get("final_url"),
        "http status": info.get("status"),
        "server": info.get("server") or "(not advertised)",
        "generated": _stamp(),
    }
    if info.get("allow"):
        meta["methods"] = info["allow"]
    if info.get("redirects"):
        meta["redirects"] = " -> ".join(str(code) for code, _ in info["redirects"])

    report = Report(
        title="GenSQL Defense - passive website check",
        findings=findings,
        meta=meta,
    )
    _emit(report, args, "web-report")
    print(
        "Note: this check sent one GET and one OPTIONS request and no injection "
        "payloads. It reports configuration, not whether the app is injectable - "
        "run the code audit and review the queries for that."
    )
    return 1 if findings else 0


def run_harden(outdir, args=None):
    # type: (str, Optional[argparse.Namespace]) -> int
    """Write the hardening pack.  Returns the exit code."""
    args = args or argparse.Namespace()
    try:
        written = hardening.write_bundle(outdir)
    except OSError as error:
        print("error: %s" % error, file=sys.stderr)
        return 2
    print("Hardening pack written to %s:" % os.path.abspath(outdir))
    for path in written:
        print("  %s" % os.path.basename(path))
    print("")
    print("Start with hardening_checklist.md, then adapt the server and WAF files")
    print("to your own paths and domain names before deploying them.")
    return 0


def run_all(args):
    # type: (argparse.Namespace) -> int
    """Audit code, check a site and write the pack.  Returns the worst code."""
    outdir = getattr(args, "out", None) or "defense-report"
    if not os.path.isdir(outdir):
        os.makedirs(outdir)
    worst = 0
    if getattr(args, "path", None):
        print("")
        print("### 1/3  Source code audit")
        worst = max(worst, run_audit(args.path, _with_out(args, outdir)))
    if getattr(args, "url", None):
        print("")
        print("### 2/3  Passive website check")
        worst = max(worst, run_web(args.url, _with_out(args, outdir)))
    print("")
    print("### 3/3  Hardening pack")
    pack_dir = os.path.join(outdir, "hardening")
    worst = max(worst, run_harden(pack_dir, args))
    print("")
    print("All output is in %s" % os.path.abspath(outdir))
    return worst


def _with_out(args, outdir):
    # type: (argparse.Namespace, str) -> argparse.Namespace
    clone = argparse.Namespace(**vars(args))
    clone.out = outdir
    return clone


def _excludes(args):
    # type: (argparse.Namespace) -> tuple
    extra = getattr(args, "exclude", None)
    if not extra:
        return DEFAULT_EXCLUDES
    names = [name.strip() for name in extra.replace(",", " ").split() if name.strip()]
    return tuple(DEFAULT_EXCLUDES) + tuple(names)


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


def build_parser():
    # type: () -> argparse.ArgumentParser
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Defense checks for your own code and your own website: "
                    "static SQL injection audit, passive configuration review, "
                    "and a hardening pack.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  %s audit .\n"
               "  %s audit ./src --min-severity HIGH --html audit.html\n"
               "  %s web https://example.com\n"
               "  %s harden ./hardening\n"
               "  %s all --path . --url https://example.com --out ./report\n"
               % ((PROG,) * 5),
    )
    sub = parser.add_subparsers(dest="command")

    def common(p):
        p.add_argument("--json", metavar="PATH", help="write a JSON report here")
        p.add_argument("--html", metavar="PATH", help="write an HTML report here")
        p.add_argument("--out", metavar="DIR", help="write both reports into DIR")
        p.add_argument("--min-severity", metavar="LEVEL",
                       choices=list(Severity.ALL),
                       help="only report findings at or above this level")
        p.add_argument("--quiet", action="store_true", help="print only the summary")
        p.add_argument("--no-color", action="store_true", help="plain text output")

    audit = sub.add_parser("audit", help="static audit of source code for SQL injection")
    audit.add_argument("path", help="file or directory to audit")
    audit.add_argument("--exclude", metavar="NAMES",
                       help="extra directory names to skip (space or comma separated)")
    audit.add_argument("--ext", metavar="EXTS",
                       help="only these extensions, e.g. .py,.php")
    common(audit)

    web = sub.add_parser("web", help="passive checks against a live website")
    web.add_argument("url", help="site to check, e.g. https://example.com")
    web.add_argument("--timeout", type=float, default=10.0, help="request timeout in seconds")
    web.add_argument("--insecure", action="store_true",
                     help="do not verify the TLS certificate (self-signed dev sites)")
    common(web)

    harden = sub.add_parser("harden", help="write the hardening pack")
    harden.add_argument("outdir", help="directory to write the pack into")
    harden.add_argument("--quiet", action="store_true")

    everything = sub.add_parser("all", help="audit, web check and hardening pack")
    everything.add_argument("--path", help="source tree to audit")
    everything.add_argument("--url", help="site to check")
    everything.add_argument("--out", default="defense-report", help="output directory")
    everything.add_argument("--exclude", metavar="NAMES")
    everything.add_argument("--ext", metavar="EXTS")
    everything.add_argument("--timeout", type=float, default=10.0)
    everything.add_argument("--insecure", action="store_true")
    everything.add_argument("--min-severity", metavar="LEVEL", choices=list(Severity.ALL))
    everything.add_argument("--no-color", action="store_true")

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
    if args.command == "web":
        return run_web(args.url, args)
    if args.command == "harden":
        return run_harden(args.outdir, args)
    if args.command == "all":
        if not args.path and not args.url:
            parser.error("give at least one of --path or --url")
        return run_all(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
