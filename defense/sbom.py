"""CycloneDX SBOM from the project's dependency manifests."""

import json
import os
import uuid
from typing import Dict, List, Optional, Sequence

from defense import deps

SPEC_VERSION = "1.5"

PURL_TYPE = {
    "pypi": "pypi",
    "npm": "npm",
    "go": "golang",
    "packagist": "composer",
    "rubygems": "gem",
    "maven": "maven",
}


def _version_of(spec):
    # type: (str) -> str
    """The concrete version in a spec, or an empty string for a range."""
    text = (spec or "").strip()
    for prefix in ("==", "===", "="):
        if text.startswith(prefix):
            return text[len(prefix):].strip()
    if text and text[0].isdigit() and not any(c in text for c in "<>~^*|,"):
        return text
    return ""


def _purl(ecosystem, name, version):
    # type: (str, str, str) -> str
    kind = PURL_TYPE.get(ecosystem, ecosystem)
    base = "pkg:%s/%s" % (kind, name.replace(" ", "-"))
    return "%s@%s" % (base, version) if version else base


def components(root, excludes=()):
    # type: (str, Sequence[str]) -> List[Dict[str, str]]
    """Every dependency found in the project's manifests."""
    found = []
    seen = set()
    for path in deps._manifest_paths(root, excludes):
        parser, ecosystem = deps.PARSERS.get(os.path.basename(path), (deps.parse_requirements, "pypi"))
        text = deps._read(path)
        if not text:
            continue
        for name, spec, _line in parser(text):
            version = _version_of(spec)
            key = (ecosystem, name.lower(), version)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                {
                    "type": "library",
                    "name": name,
                    "version": version,
                    "purl": _purl(ecosystem, name, version),
                    "ecosystem": ecosystem,
                    "spec": spec,
                    "manifest": os.path.relpath(path, root if os.path.isdir(root) else os.path.dirname(path)),
                }
            )
    return sorted(found, key=lambda c: (c["ecosystem"], c["name"].lower()))


def build(root, excludes=(), name=None):
    # type: (str, Sequence[str], Optional[str]) -> Dict[str, object]
    """A CycloneDX 1.5 document for the project at ``root``."""
    if not os.path.exists(root):
        raise IOError("path does not exist: %s" % root)

    items = components(root, excludes)
    project = name or os.path.basename(os.path.abspath(root)) or "project"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "GenSQL", "name": "gensql-defense", "version": "1.1.0"}],
            "component": {"type": "application", "name": project, "version": "0.0.0"},
        },
        "components": [
            {
                "type": "library",
                "bom-ref": item["purl"],
                "name": item["name"],
                "version": item["version"] or "unpinned",
                "purl": item["purl"],
                "properties": [
                    {"name": "gensql:ecosystem", "value": item["ecosystem"]},
                    {"name": "gensql:manifest", "value": item["manifest"]},
                    {"name": "gensql:spec", "value": item["spec"] or "unpinned"},
                ],
            }
            for item in items
        ],
    }


def write(root, path, excludes=(), name=None):
    # type: (str, str, Sequence[str], Optional[str]) -> str
    """Write the SBOM and return the path."""
    document = build(root, excludes=excludes, name=name)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    return path
