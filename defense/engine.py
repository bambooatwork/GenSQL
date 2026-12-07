"""The generic matcher: runs the rule catalogue over source text.

Two things make it usable on a real codebase rather than a demo:

* a line can be suppressed from the source itself
  (``# gensql-defense: ignore`` or ``# gensql-defense: ignore RULE-ID``);
* a rule can be skipped cheaply by a substring ``hint`` before its regex runs,
  which keeps a 60-rule catalogue fast over thousands of files.
"""

import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from defense import secrets as secret_rules
from defense.models import Finding, Severity
from defense.rules import RULES, RULES_BY_ID, rules_for
from defense.textutil import (
    COMMENT_PREFIXES,
    MAX_LINE_CHARS,
    is_comment,
    snippet,
    window,
)

SUPPRESS_RE = re.compile(
    r"gensql-defense:\s*(ignore-line|ignore|disable-file)\s*([A-Za-z0-9_,\-\t ]{0,120})",
    re.IGNORECASE,
)

_COMPILED = None  # type: Optional[list]
BROKEN_RULES = []  # type: list


def _compiled():
    # type: () -> list
    """Compile every rule once per process."""
    global _COMPILED
    if _COMPILED is None:
        compiled = []
        for rule in RULES:
            try:
                compiled.append(
                    (
                        rule,
                        re.compile(rule.pattern, re.IGNORECASE),
                        re.compile(rule.negative, re.IGNORECASE) if rule.negative else None,
                        rule.hint.lower(),
                        tuple(h.lower() for h in getattr(rule, "hints", ()) or () if h),
                    )
                )
            except re.error as error:
                # one broken pattern must not take the whole audit down
                BROKEN_RULES.append("%s: %s" % (rule.id, error))
        _COMPILED = compiled
    return _COMPILED


def parse_suppressions(lines):
    # type: (Sequence[str]) -> Tuple[bool, Dict[int, Optional[Set[str]]]]
    """Read the ignore directives in a file.

    Returns ``(file_disabled, {line_number: None | set(rule ids)})`` where
    ``None`` means "every rule".
    """
    mapping = {}  # type: Dict[int, Optional[Set[str]]]
    disabled = False

    for index, raw in enumerate(lines):
        match = SUPPRESS_RE.search(raw)
        if not match:
            continue
        action = match.group(1).lower()
        ids = set(
            part.strip().upper()
            for part in re.split(r"[,\s]+", match.group(2) or "")
            if part.strip().upper() in RULES_BY_ID
        )
        targets = ids or None  # type: Optional[Set[str]]

        if action == "disable-file":
            disabled = True
        elif action == "ignore-line":
            mapping[index + 1] = targets
        else:
            cursor = index + 1
            while cursor < len(lines) and not lines[cursor].strip():
                cursor += 1
            if cursor < len(lines):
                mapping[cursor + 1] = targets

    return disabled, mapping


def _suppressed(mapping, line_number, rule_id):
    # type: (Dict[int, Optional[Set[str]]], int, str) -> bool
    if line_number not in mapping:
        return False
    targets = mapping[line_number]
    return targets is None or rule_id in targets


def scan_text(text, language, path, categories=None, min_severity=None):
    # type: (str, str, str, Optional[Sequence[str]], Optional[str]) -> List[Finding]
    """Run the catalogue (and the secret scanner) over one file."""
    lines = text.splitlines()
    disabled, suppressions = parse_suppressions(lines)
    if disabled:
        return []

    prefixes = COMMENT_PREFIXES.get(language, ())
    applicable = rules_for(language, categories)
    chosen = set(applicable) if applicable else set()
    compiled = [item for item in _compiled() if item[0] in chosen]

    findings = []  # type: List[Finding]
    seen = set()  # type: Set[Tuple[int, str]]

    for index, raw in enumerate(lines):
        line = raw[:MAX_LINE_CHARS]
        stripped = line.strip()
        if not stripped:
            continue

        commented = is_comment(stripped, prefixes)
        window_text = None
        window_lower = None
        line_lower = line.lower()

        for rule, pattern, negative, hint, hints in compiled:
            # Code rules skip comments (a commented-out example is not a bug);
            # the rules that look *for* comments opt in with in_comments.
            if commented and not rule.in_comments:
                continue
            if rule.scope == "window":
                if window_text is None:
                    window_text = window(lines, index, prefixes)
                    window_lower = window_text.lower()
                haystack = window_text
                haystack_lower = window_lower
            else:
                haystack = line
                haystack_lower = line_lower

            if hint and hint not in haystack_lower:
                continue
            if hints and not any(h in haystack_lower for h in hints):
                continue
            match = pattern.search(haystack)
            if not match:
                continue
            if negative and negative.search(haystack):
                continue
            if _suppressed(suppressions, index + 1, rule.id):
                continue
            key = (index + 1, rule.id)
            if key in seen:
                continue
            seen.add(key)

            findings.append(
                Finding(
                    rule=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    detail=rule.detail,
                    fix=rule.fix,
                    file=path,
                    line=index + 1,
                    evidence=snippet(line),
                    cwe=rule.cwe,
                    extra={
                        "category": rule.category,
                        "owasp": rule.owasp,
                        "refs": list(rule.refs),
                        "tags": list(rule.tags),
                        "in_comment": commented,
                    },
                )
            )

    findings.extend(secret_rules.scan_text(text, path, min_severity=None))

    if categories:
        wanted = set(str(c).strip().lower() for c in categories if str(c).strip())
        findings = [
            f for f in findings
            if str(f.extra.get("category", "")).strip().lower() in wanted
        ]
    if min_severity:
        findings = [f for f in findings if Severity.at_least(f.severity, min_severity)]

    findings.sort(key=lambda f: (f.line or 0, f.rule))
    return findings


def scan_for_secrets(text, path, min_severity=None):
    # type: (str, str, Optional[str]) -> List[Finding]
    """Secrets only - used by the ``secrets`` command."""
    return secret_rules.scan_text(text, path, min_severity=min_severity)
