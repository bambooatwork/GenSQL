"""Shared data types used across the GenSQL defense modules.

Everything the defense side reports is a :class:`Finding`, grouped into a
:class:`Report`.  Keeping one shape means the text, JSON and HTML writers
never disagree about what a result looks like.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Severity(object):
    """Severity levels, ordered from most to least urgent."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    ALL = (CRITICAL, HIGH, MEDIUM, LOW, INFO)

    _RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}

    @classmethod
    def rank(cls, severity):
        # type: (str) -> int
        return cls._RANK.get(str(severity).strip().upper(), len(cls.ALL))

    @classmethod
    def at_least(cls, severity, threshold):
        # type: (str, str) -> bool
        """True when ``severity`` is at least as urgent as ``threshold``."""
        return cls.rank(severity) <= cls.rank(threshold)

    @classmethod
    def normalize(cls, value):
        # type: (str) -> str
        name = str(value).strip().upper()
        if name not in cls.ALL:
            raise ValueError(
                "unknown severity %r (choose one of: %s)" % (value, ", ".join(cls.ALL))
            )
        return name


@dataclass
class Finding:
    """One problem found in code or on a live endpoint."""

    rule: str
    title: str
    severity: str
    detail: str
    fix: str = ""
    target: str = ""
    file: Optional[str] = None
    line: Optional[int] = None
    evidence: str = ""
    cwe: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def location(self):
        # type: () -> str
        if self.file and self.line:
            return "%s:%d" % (self.file, self.line)
        if self.file:
            return self.file
        return self.target or "-"

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "detail": self.detail,
            "fix": self.fix,
            "location": self.location,
            "file": self.file,
            "line": self.line,
            "target": self.target,
            "evidence": self.evidence,
            "extra": self.extra,
        }


@dataclass
class Report:
    """A named collection of findings plus context about the run."""

    title: str
    findings: List[Finding] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    def add(self, finding):
        # type: (Finding) -> None
        self.findings.append(finding)

    def extend(self, findings):
        # type: (List[Finding]) -> None
        self.findings.extend(findings)

    def counts(self):
        # type: () -> Dict[str, int]
        counts = dict((level, 0) for level in Severity.ALL)
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def sorted_findings(self, threshold=None):
        # type: (Optional[str]) -> List[Finding]
        items = self.findings
        if threshold:
            items = [f for f in items if Severity.at_least(f.severity, threshold)]
        return sorted(
            items,
            key=lambda f: (Severity.rank(f.severity), f.file or "", f.line or 0, f.rule),
        )

    def summary_line(self):
        # type: () -> str
        counts = self.counts()
        parts = [
            "%s %d" % (level.lower(), counts[level])
            for level in Severity.ALL
            if counts.get(level)
        ]
        if not parts:
            return "no findings"
        return "%d finding(s): %s" % (len(self.findings), ", ".join(parts))

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "title": self.title,
            "meta": self.meta,
            "counts": self.counts(),
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
