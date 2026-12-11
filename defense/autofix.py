"""Applies a fix, then re-parses and re-scans to prove it worked."""

import ast
import difflib
import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

SAFE = "safe"
REVIEW = "review"


@dataclass
class FixResult:
    path: str
    applied: List[Tuple[str, int, str]] = field(default_factory=list)
    skipped: List[Tuple[str, int, str]] = field(default_factory=list)
    verified: bool = False
    written: bool = False
    diff: str = ""


def _line_of(text, line):
    # type: (str, int) -> Optional[str]
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1]
    return None


def _replace_line(text, line, new_line):
    # type: (str, int, str) -> str
    lines = text.splitlines(True)
    if not (1 <= line <= len(lines)):
        return text
    ending = "\n" if lines[line - 1].endswith("\n") else ""
    lines[line - 1] = new_line.rstrip("\n") + ending
    return "".join(lines)


def _ensure_import(text, module):
    # type: (str, str) -> str
    """Add ``import module`` when the file does not already import it."""
    if re.search(r"^\s*(?:import\s+%s\b|from\s+%s\s+import)" % (module, module), text, re.M):
        return text
    lines = text.splitlines(True)
    last_import = 0
    for index, line in enumerate(lines[:80]):
        if re.match(r"^\s*(?:import|from)\s+\S", line):
            last_import = index + 1
    insert_at = last_import or 0
    lines.insert(insert_at, "import %s\n" % module)
    return "".join(lines)


# ── fixers ──────────────────────────────────────────────────────────────────
# Each takes (text, line, language) and returns (new_text, note) or (None, reason).

def _fix_yaml_load(text, line, language):
    if language != "python":
        return None, "only Python yaml.load is rewritten"
    current = _line_of(text, line) or ""
    if "Loader=" in current or "safe_load" in current:
        return None, "a Loader is already specified"
    if "yaml.load(" not in current:
        return None, "pattern not found on that line"
    return _replace_line(text, line, current.replace("yaml.load(", "yaml.safe_load(")), "yaml.load -> yaml.safe_load"


def _fix_weak_hash(text, line, language):
    current = _line_of(text, line) or ""
    original = current
    for old, new in (
        ("hashlib.md5(", "hashlib.sha256("),
        ("hashlib.sha1(", "hashlib.sha256("),
        ("hashlib.new('md5'", "hashlib.new('sha256'"),
        ('hashlib.new("md5"', 'hashlib.new("sha256"'),
        ("createHash('md5')", "createHash('sha256')"),
        ('createHash("md5")', 'createHash("sha256")'),
        ("createHash('sha1')", "createHash('sha256')"),
        ('createHash("sha1")', 'createHash("sha256")'),
    ):
        if old in current:
            current = current.replace(old, new)
    if current == original:
        return None, "no md5/sha1 call on that line"
    return _replace_line(text, line, current), "md5/sha1 -> sha256"


def _fix_tls_verify(text, line, language):
    current = _line_of(text, line) or ""
    original = current
    for old, new in (
        ("verify=False", "verify=True"),
        ("InsecureSkipVerify: true", "InsecureSkipVerify: false"),
        ("InsecureSkipVerify: True", "InsecureSkipVerify: False"),
        ("rejectUnauthorized: false", "rejectUnauthorized: true"),
        ("check_hostname = False", "check_hostname = True"),
        ("check_hostname=False", "check_hostname=True"),
    ):
        if old in current:
            current = current.replace(old, new)
    if current == original:
        return None, "no verification switch on that line"
    return _replace_line(text, line, current), "certificate verification turned back on"


def _fix_debug_true(text, line, language):
    if language != "python":
        return None, "only Python debug flags are rewritten"
    current = _line_of(text, line) or ""
    if not re.match(r"^\s*DEBUG\s*=\s*True\s*$", current):
        return None, "line is not a bare DEBUG = True"
    replacement = current.replace("True", 'os.environ.get("DEBUG") == "1"')
    return _ensure_import(_replace_line(text, line, replacement), "os"), "DEBUG from the environment, off by default"


def _fix_cors_wildcard(text, line, language):
    current = _line_of(text, line) or ""
    original = current
    current = re.sub(r"""allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]""",
                     'allow_origins=["https://your-app.example"]  # TODO: list your real origins',
                     current)
    current = re.sub(r"""Access-Control-Allow-Origin['"]?\s*:\s*['"]\*['"]""",
                     'Access-Control-Allow-Origin: "https://your-app.example"', current)
    current = re.sub(r"""origin\s*:\s*['"]\*['"]""",
                     'origin: "https://your-app.example"', current)
    if current == original:
        return None, "wildcard origin not found on that line"
    return _replace_line(text, line, current), "wildcard origin replaced with a placeholder"


def _fix_allowed_hosts(text, line, language):
    current = _line_of(text, line) or ""
    if not re.search(r"""ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\]""", current):
        return None, "wildcard ALLOWED_HOSTS not found"
    return (
        _replace_line(text, line, "ALLOWED_HOSTS = ['localhost', '127.0.0.1']  # add your real hostnames"),
        "wildcard host list replaced with a local placeholder",
    )


def _fix_cookie_flags(text, line, language):
    current = _line_of(text, line) or ""
    original = current
    for old, new in (
        ("SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True"),
        ("SESSION_COOKIE_HTTPONLY = False", "SESSION_COOKIE_HTTPONLY = True"),
        ("CSRF_COOKIE_SECURE = False", "CSRF_COOKIE_SECURE = True"),
        ("httpOnly: false", "httpOnly: true"),
    ):
        if old in current:
            current = current.replace(old, new)
    if current == original:
        return None, "no cookie flag to flip on that line"
    return _replace_line(text, line, current), "cookie protection flag turned on"


def _fix_innerhtml(text, line, language):
    current = _line_of(text, line) or ""
    if ".innerHTML" not in current:
        return None, "innerHTML not found on that line"
    return (
        _replace_line(text, line, current.replace(".innerHTML", ".textContent")),
        "innerHTML -> textContent (markup no longer parsed)",
    )


def _fix_samesite_none(text, line, language):
    current = _line_of(text, line) or ""
    if not re.search(r"(?i)samesite\s*=\s*none", current):
        return None, "no bare SameSite=None on that line"
    quoted = "'Lax'" if language == "python" else "Lax"
    new_line = re.sub(r"(?i)(samesite\s*=\s*)none", lambda match: match.group(1) + quoted, current, count=1)
    return _replace_line(text, line, new_line), "SameSite=None -> SameSite=Lax"


def _fix_csrf_disabled(text, line, language):
    current = _line_of(text, line) or ""
    original = current
    current = re.sub(r"(?i)(WTF_CSRF_ENABLED\s*=\s*)False", r"\g<1>True", current)
    current = re.sub(r"(?i)(csrf\s*:\s*)false", r"\g<1>true", current)
    if current == original:
        return None, "only WTF_CSRF_ENABLED and csrf: false are rewritten; remove csrf_exempt by hand"
    return _replace_line(text, line, current), "CSRF protection turned back on"


# base images the pinning fixer knows; anything else is left for a human
DOCKER_PINS = {
    "python": "python:3.12-slim", "node": "node:22-slim", "ubuntu": "ubuntu:24.04",
    "debian": "debian:12-slim", "alpine": "alpine:3.20", "nginx": "nginx:1.27-alpine",
    "postgres": "postgres:16-alpine", "redis": "redis:7-alpine", "golang": "golang:1.23",
    "openjdk": "openjdk:21-slim",
}


def _fix_docker_pin(text, line, language):
    current = _line_of(text, line) or ""
    match = re.match(r"^(\s*FROM\s+)(\S+?)(?::\S+)?(\s+AS\s+\S+)?\s*$", current, re.IGNORECASE)
    if not match:
        return None, "not a FROM line"
    image = match.group(2).lower()
    if match.group(3):
        return None, "build-stage alias - pin the image it is based on by hand"
    if image == "scratch":
        return None, "scratch carries no tag to pin"
    pin = DOCKER_PINS.get(image)
    if not pin:
        return None, "unknown base image %r - pin it by hand" % image
    new_line = match.group(1) + pin
    return _replace_line(text, line, new_line), "%s -> %s" % (image, pin)


FIXERS = {
    "DESERIALIZE-YAML": (_fix_yaml_load, SAFE),
    "CRYPTO-WEAK-HASH": (_fix_weak_hash, SAFE),
    "CRYPTO-TLS-VERIFY-OFF": (_fix_tls_verify, SAFE),
    "CONFIG-DEBUG-TRUE": (_fix_debug_true, REVIEW),
    "CONFIG-CORS-WILDCARD": (_fix_cors_wildcard, REVIEW),
    "CONFIG-ALLOWED-HOSTS-WILDCARD": (_fix_allowed_hosts, REVIEW),
    "CONFIG-COOKIE-INSECURE": (_fix_cookie_flags, SAFE),
    "XSS-INNERHTML": (_fix_innerhtml, REVIEW),
    "CONFIG-SAMESITE-NONE": (_fix_samesite_none, SAFE),
    "CONFIG-CSRF-DISABLED": (_fix_csrf_disabled, REVIEW),
    "CI-DOCKER-LATEST": (_fix_docker_pin, REVIEW),
}


def fixable_rules():
    # type: () -> Dict[str, str]
    """Rule id -> risk level, for the help text and the report."""
    return dict((rule, risk) for rule, (_fixer, risk) in FIXERS.items())


def _language_of(path):
    # type: (str) -> str
    ext = os.path.splitext(path)[1].lower()
    return {
        ".py": "python", ".pyw": "python", ".js": "javascript", ".jsx": "javascript",
        ".mjs": "javascript", ".ts": "javascript", ".tsx": "javascript",
        ".php": "php", ".rb": "ruby",
    }.get(ext, "text")


def _scan_again(text, language, path):
    # type: (str, str, str) -> List[str]
    """Rule ids the scanner still reports for this text."""
    from defense import engine, scanner

    rules = set(f.rule for f in scanner.scan_text(text, language, path))
    rules |= set(f.rule for f in engine.scan_text(text, language, path))
    return sorted(rules)


def apply_fixes(path, findings, dry_run=True, include_review=False, root=""):
    # type: (str, Sequence, bool, bool, str) -> FixResult
    """Fix the findings for one file and prove the result."""
    display = os.path.relpath(path, root) if root else path
    result = FixResult(path=display)

    try:
        with open(path, "r", encoding="utf-8") as handle:
            original = handle.read()
    except OSError as error:
        result.skipped.append(("-", 0, "could not read the file: %s" % error))
        return result

    language = _language_of(path)
    text = original
    targets = sorted(findings, key=lambda f: (f.line or 0), reverse=True)

    for finding in targets:
        fixer_risk = FIXERS.get(finding.rule)
        if not fixer_risk:
            result.skipped.append((finding.rule, finding.line or 0, "no automatic fix for this rule"))
            continue
        fixer, risk = fixer_risk
        if risk == REVIEW and not include_review:
            result.skipped.append((finding.rule, finding.line or 0, "needs review - rerun with --include-review"))
            continue
        new_text, note = fixer(text, finding.line or 0, language)
        if new_text is None:
            result.skipped.append((finding.rule, finding.line or 0, note))
            continue
        text = new_text
        result.applied.append((finding.rule, finding.line or 0, note))

    if not result.applied or text == original:
        return result

    # verification: the file must still parse, and the rule must be gone
    if language == "python":
        try:
            ast.parse(text)
        except SyntaxError as error:
            result.skipped.append(("-", 0, "fix would break the file (%s) - left unchanged" % error))
            result.applied = []
            return result

    still_there = set(_scan_again(text, language, path))
    fixed_rules = set(rule for rule, _line, _note in result.applied)
    regressed = sorted(fixed_rules & still_there)
    if regressed:
        result.skipped.append(
            ("-", 0, "fix did not clear %s - left unchanged" % ", ".join(regressed))
        )
        result.applied = [item for item in result.applied if item[0] not in regressed]
        if not result.applied:
            return result
        # keep only the fixes that worked: re-derive the text from scratch
        text = original
        kept = []
        for rule, line, note in sorted(result.applied, key=lambda item: item[1], reverse=True):
            new_text, _ = FIXERS[rule][0](text, line, language)
            if new_text is not None:
                text = new_text
                kept.append((rule, line, note))
        result.applied = kept

    result.verified = True
    result.diff = "".join(
        difflib.unified_diff(
            original.splitlines(True),
            text.splitlines(True),
            fromfile="a/%s" % display,
            tofile="b/%s" % display,
        )
    )

    if not dry_run:
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            result.written = True
        except OSError as error:
            result.skipped.append(("-", 0, "could not write the file: %s" % error))

    return result
