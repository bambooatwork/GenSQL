"""Project configuration, ignore rules and baselines.

A JSON file (``.gensql-defense.json``) keeps this dependency-free.  A baseline
records the findings you have already accepted, so a CI run only fails on new
ones - which is what makes the tool usable on a codebase that already has
issues.
"""

import fnmatch
import hashlib
import json
import os
import re
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from defense.models import Finding

CONFIG_NAME = ".gensql-defense.json"

DEFAULTS = {
    "exclude": [],
    "ignore": [],
    "categories": [],
    "min_severity": None,
    "fail_on": "HIGH",
    "baseline": None,
    "outputs": {},
    "web": {"timeout": 10.0, "insecure": False},
}


class ConfigError(Exception):
    pass


def find_config(start="."):
    # type: (str) -> Optional[str]
    """Look for the config file in ``start`` and then in its parents."""
    current = os.path.abspath(start)
    if os.path.isfile(current):
        current = os.path.dirname(current)
    while True:
        candidate = os.path.join(current, CONFIG_NAME)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def _merge(base, override):
    # type: (Dict, Dict) -> Dict
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _merge(result[key], value)
        else:
            result[key] = value
    return result


def load(path=None, start="."):
    # type: (Optional[str], str) -> Dict
    """Load the configuration, falling back to the built-in defaults."""
    config = dict(DEFAULTS)
    config["web"] = dict(DEFAULTS["web"])
    config["outputs"] = dict(DEFAULTS["outputs"])

    resolved = path or find_config(start)
    if not resolved:
        config["_path"] = None
        return config
    if not os.path.isfile(resolved):
        raise ConfigError("config file not found: %s" % resolved)
    try:
        with open(resolved, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except ValueError as error:
        raise ConfigError("%s is not valid JSON: %s" % (resolved, error))
    if not isinstance(data, dict):
        raise ConfigError("%s must contain a JSON object" % resolved)

    config = _merge(config, data)
    config["_path"] = resolved
    return _resolve_paths(config, os.path.dirname(os.path.abspath(resolved)))


def _resolve_paths(config, base):
    # type: (Dict, str) -> Dict
    """Make every path in the config relative to the config file, not the cwd."""
    baseline = config.get("baseline")
    if baseline and not os.path.isabs(str(baseline)):
        config["baseline"] = os.path.join(base, str(baseline))
    outputs = config.get("outputs")
    if isinstance(outputs, dict):
        resolved = {}
        for name, path in outputs.items():
            if path and not os.path.isabs(str(path)):
                resolved[name] = os.path.join(base, str(path))
            else:
                resolved[name] = path
        config["outputs"] = resolved
    return config


def write_default(path):
    # type: (str) -> str
    """Write a commented-by-example starter config."""
    payload = {
        "exclude": ["migrations", "static/vendor"],
        "ignore": ["CONFIG-BIND-ALL", "TRANSPORT-HTTP-URL:docs/*"],
        "categories": [],
        "min_severity": "LOW",
        "fail_on": "HIGH",
        "baseline": ".gensql-defense-baseline.json",
        "outputs": {"html": "defense-report.html", "sarif": "defense.sarif"},
        "web": {"timeout": 10.0, "insecure": False},
    }
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    return path


def is_ignored(config, finding):
    # type: (Dict, Finding) -> bool
    """``ignore`` entries: ``RULE``, ``RULE:path/glob`` or just a path glob."""
    patterns = config.get("ignore") or []
    rule = finding.rule
    path = (finding.file or finding.target or "").replace("\\", "/")

    for pattern in patterns:
        pattern = str(pattern).strip()
        if not pattern or pattern.startswith("#"):
            continue
        if ":" in pattern and not pattern.startswith(("/", "*")):
            rule_part, _, path_part = pattern.partition(":")
            if not fnmatch.fnmatch(rule, rule_part.strip()):
                continue
            if fnmatch.fnmatch(path, path_part.strip()):
                return True
            continue
        if fnmatch.fnmatch(rule, pattern):
            return True
        if path and fnmatch.fnmatch(path, pattern):
            return True
    return False


def filter_findings(config, findings):
    # type: (Dict, List[Finding]) -> Tuple[List[Finding], int]
    """Drop ignored findings.  Returns ``(kept, ignored_count)``."""
    if not config.get("ignore"):
        return list(findings), 0
    kept = []
    ignored = 0
    for finding in findings:
        if is_ignored(config, finding):
            ignored += 1
        else:
            kept.append(finding)
    return kept, ignored


# ── baseline ────────────────────────────────────────────────────────────────

def fingerprint(finding):
    # type: (Finding) -> str
    """Stable across line moves: rule + path + evidence with digits removed."""
    evidence = re.sub(r"\d+", "N", finding.evidence or "")
    evidence = re.sub(r"\s+", " ", evidence).strip()
    seed = "%s|%s|%s" % (finding.rule, finding.file or finding.target or "", evidence)
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()


def load_baseline(path):
    # type: (str) -> Set[str]
    if not path or not os.path.isfile(path):
        return set()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except ValueError:
        return set()
    entries = data.get("fingerprints") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        return set()
    return set(str(item) for item in entries)


def write_baseline(path, findings):
    # type: (str, List[Finding]) -> int
    entries = sorted(set(fingerprint(finding) for finding in findings))
    payload = {
        "tool": "GenSQL Defense",
        "note": "Accepted findings. Delete an entry to make it report again.",
        "count": len(entries),
        "fingerprints": entries,
    }
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    return len(entries)


def apply_baseline(findings, baseline):
    # type: (List[Finding], Set[str]) -> Tuple[List[Finding], int]
    """Keep only findings that are not in the baseline."""
    if not baseline:
        return list(findings), 0
    kept = []
    suppressed = 0
    for finding in findings:
        if fingerprint(finding) in baseline:
            suppressed += 1
        else:
            kept.append(finding)
    return kept, suppressed
