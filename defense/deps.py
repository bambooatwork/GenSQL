"""Dependency audit: what the project depends on, and what is known-bad in it.

Three checks, in order of certainty:

1. a curated list of widely exploited library versions (Log4Shell and friends);
2. unpinned or wildcard version ranges, which make every install a lottery;
3. with ``--online``, the newest release on PyPI/npm, so a stale dependency
   shows up.  The OSV vulnerability API is tried first when reachable; when it
   is not, the curated list is all you get and the report says so.
"""

import json
import os
import re
from typing import Dict, List, Optional, Sequence, Tuple

from defense.models import Finding, Severity

MANIFESTS = (
    "requirements.txt", "requirements-dev.txt", "requirements/base.txt",
    "pyproject.toml", "Pipfile", "package.json", "go.mod", "composer.json",
    "Gemfile", "pom.xml",
)

# Curated: (ecosystem, package, first fixed version, severity, cve, note)
KNOWN_VULNERABLE = (
    ("maven", "log4j-core", "2.17.1", Severity.CRITICAL, "CVE-2021-44228",
     "Log4Shell: a logged string can execute code. Fixed in 2.17.1 (2.3.2 for the 2.3 line)."),
    ("maven", "spring-core", "5.3.18", Severity.CRITICAL, "CVE-2022-22965",
     "Spring4Shell: remote code execution through data binding on JDK 9+."),
    ("maven", "commons-text", "1.10.0", Severity.CRITICAL, "CVE-2022-42889",
     "Text4Shell: string interpolation in StringSubstitutor runs code."),
    ("maven", "snakeyaml", "2.0", Severity.HIGH, "CVE-2022-1471",
     "Unsafe deserialisation in the default constructor."),
    ("npm", "lodash", "4.17.21", Severity.HIGH, "CVE-2021-23337",
     "Command injection through template, and prototype pollution in older lines."),
    ("npm", "minimist", "1.2.6", Severity.HIGH, "CVE-2021-44906",
     "Prototype pollution lets an attacker change object behaviour."),
    ("npm", "node-fetch", "2.6.7", Severity.HIGH, "CVE-2022-0235",
     "Cookies and auth headers leak to a third-party host on redirect."),
    ("npm", "jsonwebtoken", "9.0.0", Severity.HIGH, "CVE-2022-23529",
     "verify() can be tricked into accepting a forged token."),
    ("npm", "express", "4.17.3", Severity.HIGH, "CVE-2022-24999",
     "Query parser allows prototype pollution through crafted parameters."),
    ("npm", "axios", "0.21.2", Severity.MEDIUM, "CVE-2021-3749",
     "Regular expression denial of service while trimming a URL."),
    ("npm", "jquery", "3.5.0", Severity.MEDIUM, "CVE-2020-11022",
     "HTML passed to DOM methods can execute script."),
    ("pypi", "pyyaml", "5.4", Severity.CRITICAL, "CVE-2020-14343",
     "yaml.load can execute code from a crafted document."),
    ("pypi", "requests", "2.31.0", Severity.MEDIUM, "CVE-2023-32681",
     "Proxy-Authorization header is forwarded to a redirect target."),
    ("pypi", "urllib3", "2.0.7", Severity.MEDIUM, "CVE-2023-45803",
     "Request body is not stripped on a cross-origin redirect."),
    ("pypi", "jinja2", "3.1.3", Severity.MEDIUM, "CVE-2024-22195",
     "The xmlattr filter allows attribute injection."),
    ("pypi", "flask", "2.2.5", Severity.HIGH, "CVE-2023-30861",
     "A cached response can leak another user's session cookie."),
    ("pypi", "werkzeug", "2.2.3", Severity.HIGH, "CVE-2023-25577",
     "Multipart form parsing allows a denial of service."),
    ("pypi", "cryptography", "41.0.6", Severity.MEDIUM, "CVE-2023-49083",
     "NULL pointer dereference when loading a PKCS7 certificate."),
    ("pypi", "setuptools", "65.5.1", Severity.HIGH, "CVE-2022-40897",
     "Crafted package metadata causes a denial of service."),
    ("pypi", "certifi", "2023.7.22", Severity.HIGH, "CVE-2023-37920",
     "A removed root certificate is still trusted."),
    ("pypi", "gitpython", "3.1.37", Severity.HIGH, "CVE-2023-40590",
     "Cloning an untrusted repository can execute code."),
    ("pypi", "tornado", "6.3.3", Severity.MEDIUM, "CVE-2023-28370",
     "Open redirect in the static file handler."),
    ("pypi", "paramiko", "3.4.0", Severity.MEDIUM, "CVE-2023-48795",
     "Terrapin: prefix truncation weakens the SSH handshake."),
)

UNPINNED = re.compile(r"^[\^~><*]|^\s*$|\bx\b|\*")

MAX_ONLINE_LOOKUPS = 50
_ONLINE_CACHE = {}  # type: Dict[Tuple[str, str], Optional[str]]

ECOSYSTEM_LABEL = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "go": "Go", "packagist": "Packagist", "rubygems": "RubyGems"}


def _version_tuple(value):
    # type: (str) -> Tuple[int, ...]
    """'1.2.3-rc1' -> (1, 2, 3).  Good enough for a 'below this version' test."""
    cleaned = re.sub(r"[^0-9.].*$", "", str(value or ""))
    parts = []
    for piece in cleaned.split("."):
        try:
            parts.append(int(piece))
        except ValueError:
            break
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _below(version, fixed):
    # type: (str, str) -> bool
    return _version_tuple(version) < _version_tuple(fixed)


def _read(path):
    # type: (str) -> str
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def parse_requirements(text, ecosystem="pypi"):
    # type: (str, str) -> List[Tuple[str, str, int]]
    """Return ``(name, version spec, line number)``."""
    found = []
    for index, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*([=<>!~^].*)?$", line)
        if not match:
            continue
        name, spec = match.group(1), (match.group(2) or "").strip()
        found.append((name, spec, index))
    return found


def parse_package_json(text):
    # type: (str) -> List[Tuple[str, str, int]]
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for name, spec in (data.get(section) or {}).items():
            found.append((name, str(spec), 0))
    return found


PYPROJECT_METADATA = frozenset((
    "python", "name", "version", "description", "readme", "license", "authors",
    "maintainers", "keywords", "classifiers", "homepage", "repository",
    "documentation", "requires-python", "requires_python", "build-backend",
    "requires", "package-dir", "include", "exclude", "dynamic", "type",
))


def parse_pyproject(text):
    # type: (str) -> List[Tuple[str, str, int]]
    """Project metadata, PEP 621 dependencies and poetry-style pins."""
    found = []
    seen = set()
    for match in re.finditer(
        r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*["\']([^"\']+)["\']', text, re.MULTILINE
    ):
        name, spec = match.group(1), match.group(2).split(";", 1)[0].strip()
        if name.lower() in PYPROJECT_METADATA:
            continue
        if not re.match(r"^[\^~=<>!\d]", spec):
            continue  # a description, a path, a backend name
        key = (name.lower(), spec)
        if key not in seen:
            seen.add(key)
            found.append((name, spec, 0))
    for match in re.finditer(
        r'["\']([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*([=<>!~^][^"\']*)["\']', text
    ):
        name = match.group(1)
        spec = match.group(2).split(";", 1)[0].strip()
        if name.lower() in PYPROJECT_METADATA:
            continue
        key = (name.lower(), spec)
        if key not in seen:
            seen.add(key)
            found.append((name, spec, 0))
    return found


def parse_go_mod(text):
    # type: (str) -> List[Tuple[str, str, int]]
    found = []
    for index, raw in enumerate(text.splitlines(), 1):
        match = re.match(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\d.]+)", raw)
        if match:
            found.append((match.group(1), match.group(2), index))
    return found


def parse_composer(text):
    # type: (str) -> List[Tuple[str, str, int]]
    try:
        data = json.loads(text)
    except ValueError:
        return []
    found = []
    for section in ("require", "require-dev"):
        for name, spec in (data.get(section) or {}).items():
            if name == "php":
                continue
            found.append((name, str(spec), 0))
    return found


def parse_gemfile(text):
    # type: (str) -> List[Tuple[str, str, int]]
    found = []
    for index, raw in enumerate(text.splitlines(), 1):
        match = re.match(r"""^\s*gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?""", raw)
        if match:
            found.append((match.group(1), match.group(2) or "", index))
    return found


def parse_pom(text):
    # type: (str) -> List[Tuple[str, str, int]]
    found = []
    for match in re.finditer(
        r"<dependency>.*?<artifactId>\s*([^<\s]+)\s*</artifactId>.*?<version>\s*([^<\s]+)\s*</version>.*?</dependency>",
        text,
        re.DOTALL,
    ):
        found.append((match.group(1), match.group(2), 0))
    return found


PARSERS = {
    "requirements.txt": (parse_requirements, "pypi"),
    "requirements-dev.txt": (parse_requirements, "pypi"),
    "pyproject.toml": (parse_pyproject, "pypi"),
    "Pipfile": (parse_pyproject, "pypi"),
    "package.json": (parse_package_json, "npm"),
    "go.mod": (parse_go_mod, "go"),
    "composer.json": (parse_composer, "packagist"),
    "Gemfile": (parse_gemfile, "rubygems"),
    "pom.xml": (parse_pom, "maven"),
}


def _manifest_paths(root, excludes=()):
    # type: (str, Sequence[str]) -> List[str]
    if os.path.isfile(root):
        return [root]
    skip = set(name.lower() for name in excludes) | {"node_modules", ".git", "venv", ".venv", "vendor"}
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in skip)
        for name in sorted(filenames):
            if name in PARSERS or (name.startswith("requirements") and name.endswith(".txt")):
                found.append(os.path.join(dirpath, name))
    return found


def audit(root, excludes=(), online=False, timeout=8.0):
    # type: (str, Sequence[str], bool, float) -> Tuple[List[Finding], Dict[str, object]]
    """Audit every manifest under ``root``.  Returns ``(findings, stats)``."""
    if not os.path.exists(root):
        raise IOError("path does not exist: %s" % root)

    base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    findings = []  # type: List[Finding]
    stats = {"manifests": 0, "dependencies": 0, "online": False, "online_source": None,
             "unpinned": 0, "lookups": 0}
    lookups = 0

    for path in _manifest_paths(root, excludes):
        name = os.path.basename(path)
        parser, ecosystem = PARSERS.get(name, (parse_requirements, "pypi"))
        text = _read(path)
        if not text:
            continue
        stats["manifests"] += 1
        display = os.path.relpath(path, base) if os.path.isdir(base) else name

        for dep_name, spec, line in parser(text):
            stats["dependencies"] += 1
            version = _clean_version(spec)

            if UNPINNED.search(spec) or not version:
                stats["unpinned"] += 1
                findings.append(
                    Finding(
                        rule="DEP-UNPINNED",
                        title="Dependency '%s' is not pinned to a version" % dep_name,
                        severity=Severity.LOW,
                        detail="The manifest allows a range ('%s'), so two installs of the "
                               "same commit can pull different code, and a compromised "
                               "release reaches you automatically." % (spec or "no version"),
                        fix="Pin exact versions (== or an exact number) in the application, "
                            "and let an update tool raise them through a pull request you "
                            "review. Commit the lock file.",
                        file=display,
                        line=line or None,
                        evidence="%s%s" % (dep_name, spec),
                        cwe="CWE-1104",
                        extra={"category": "Dependencies", "owasp": "A06:2021 Vulnerable and Outdated Components"},
                    )
                )

            reported_cves = set()
            for vuln_ecosystem, package, fixed, severity, cve, note in KNOWN_VULNERABLE:
                if vuln_ecosystem != ecosystem or package.lower() != dep_name.lower():
                    continue
                if not version or not _below(version, fixed):
                    continue
                reported_cves.add(cve.upper())
                findings.append(
                    Finding(
                        rule="DEP-KNOWN-VULNERABLE",
                        title="%s %s has a known vulnerability (%s)" % (dep_name, version, cve),
                        severity=severity,
                        detail="%s You are on %s; the fix is in %s."
                        % (note, version, fixed),
                        fix="Upgrade %s to %s or later, rebuild, and deploy. If you cannot "
                            "upgrade yet, check whether the vulnerable feature is reachable "
                            "and block it." % (dep_name, fixed),
                        file=display,
                        line=line or None,
                        evidence="%s%s" % (dep_name, spec),
                        cwe="CWE-1104",
                        extra={
                            "category": "Dependencies",
                            "owasp": "A06:2021 Vulnerable and Outdated Components",
                            "cve": cve,
                            "fixed_in": fixed,
                        },
                    )
                )

            if online and lookups < MAX_ONLINE_LOOKUPS:
                lookups += 1
                if version:
                    for vuln in osv_lookup(ecosystem, dep_name, version, timeout=timeout):
                        aliases = [str(a).upper() for a in (vuln.get("aliases") or [])]
                        vid = str(vuln.get("id") or "")
                        cve = next((a for a in aliases if a.startswith("CVE-")), vid)
                        if cve.upper() in reported_cves or any(a in reported_cves for a in aliases):
                            continue
                        reported_cves.add(cve.upper())
                        stats["online"] = True
                        stats["online_source"] = "OSV + " + ECOSYSTEM_LABEL.get(ecosystem, ecosystem)
                        summary_txt = str(vuln.get("summary") or "Known vulnerability reported by OSV.")
                        fixed_ver = _osv_fixed_version(vuln)
                        findings.append(
                            Finding(
                                rule="DEP-KNOWN-VULNERABLE",
                                title="%s %s has a known vulnerability (%s)" % (dep_name, version, cve or vid),
                                severity=Severity.HIGH,
                                detail=summary_txt + (" Fixed in %s." % fixed_ver if fixed_ver else ""),
                                fix=("Upgrade %s to %s or later." % (dep_name, fixed_ver))
                                if fixed_ver
                                else ("Upgrade %s to a non-vulnerable version." % dep_name),
                                file=display,
                                line=line or None,
                                evidence="%s%s" % (dep_name, spec),
                                cwe="CWE-1104",
                                extra={
                                    "category": "Dependencies",
                                    "owasp": "A06:2021 Vulnerable and Outdated Components",
                                    "cve": cve or vid,
                                    "fixed_in": fixed_ver or "",
                                },
                            )
                        )
                latest = _latest_version(ecosystem, dep_name, timeout)
                if latest:
                    stats["online"] = True
                    if not stats["online_source"]:
                        stats["online_source"] = ECOSYSTEM_LABEL.get(ecosystem, ecosystem)
                    if version and _below(version, latest):
                        findings.append(
                            Finding(
                                rule="DEP-OUTDATED",
                                title="%s %s is behind the current release (%s)"
                                % (dep_name, version, latest),
                                severity=Severity.INFO,
                                detail="Newer releases usually contain security fixes as well "
                                       "as features. Being several majors behind makes the "
                                       "eventual upgrade harder.",
                                fix="Review the changelog and move to %s, or at least to the "
                                    "newest patch of your current major version."
                                    % latest,
                                file=display,
                                line=line or None,
                                evidence="%s %s -> %s" % (dep_name, version, latest),
                                cwe="CWE-1104",
                                extra={"category": "Dependencies", "owasp": "A06:2021 Vulnerable and Outdated Components"},
                            )
                        )

    stats["lookups"] = lookups
    findings.sort(key=lambda f: (f.file or "", f.line or 0, f.rule))
    return findings, stats


def _clean_version(spec):
    # type: (str) -> str
    match = re.search(r"(\d+(?:\.\d+)*)", spec or "")
    if not match:
        return ""
    # A range (>=, ^, ~) is not a version we can compare safely.
    if re.match(r"^\s*[\^~]", spec or "") or ">=" in (spec or "") or ">" in (spec or ""):
        return ""
    return match.group(1)


def _latest_version(ecosystem, name, timeout):
    # type: (str, str, float) -> Optional[str]
    """Newest release from the public registry.  Silent on any failure."""
    import urllib.error
    import urllib.request

    urls = {
        "pypi": "https://pypi.org/pypi/%s/json" % name,
        "npm": "https://registry.npmjs.org/%s/latest" % name,
    }
    url = urls.get(ecosystem)
    if not url:
        return None
    key = (ecosystem, name)
    if key in _ONLINE_CACHE:
        return _ONLINE_CACHE[key]
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "GenSQL-Defense/1.0"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - offline or blocked is not an error here
        _ONLINE_CACHE[key] = None
        return None
    version = (
        (data.get("info") or {}).get("version")
        if ecosystem == "pypi"
        else data.get("version")
    )
    _ONLINE_CACHE[key] = version
    return version


_OSV_CACHE = {}  # type: Dict[Tuple[str, str, str], List[Dict[str, object]]]


def _osv_fixed_version(vuln):
    # type: (Dict[str, object]) -> Optional[str]
    for affected in vuln.get("affected") or []:
        for rng in affected.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    return str(ev["fixed"])
    return None


def osv_lookup(ecosystem, name, version, timeout=8.0):
    # type: (str, str, str, float) -> List[Dict[str, object]]
    """Ask OSV for known vulnerabilities.  Empty when the API is unreachable."""
    import urllib.request

    cache_key = (ecosystem, name.lower(), version)
    if cache_key in _OSV_CACHE:
        return _OSV_CACHE[cache_key]

    ecosystems = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "go": "Go",
                  "packagist": "Packagist", "rubygems": "RubyGems"}
    payload = json.dumps(
        {"package": {"name": name, "ecosystem": ecosystems.get(ecosystem, ecosystem)},
         "version": version}
    ).encode("utf-8")
    try:
        request = urllib.request.Request(
            "https://api.osv.dev/v1/query",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "GenSQL-Defense/1.0"},
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        _OSV_CACHE[cache_key] = []
        return []
    vulns = data.get("vulns") or []
    _OSV_CACHE[cache_key] = vulns
    return vulns
