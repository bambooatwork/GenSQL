"""Shared helpers: which files to read, how a statement continues, how to snip.

Kept in one place so the SQL audit, the rule engine and the secret scanner all
agree on what a comment is, what a file is, and how much evidence to show.
"""

import os
from typing import List, Optional, Sequence

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_CHARS = 4000
CONTEXT_LINES = 3
EVIDENCE_CHARS = 220

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "venv", ".venv", "env", "ENV", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".tox", "dist", "build", "target", "out",
    "site-packages", ".idea", ".vscode", "thirdparty", "extra",
    "coverage", ".next", ".nuxt", ".cache", "Pods",
)

LANGUAGE_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".php": "php", ".phtml": "php", ".inc": "php",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "javascript", ".tsx": "javascript",
    ".java": "java", ".kt": "java", ".scala": "java", ".groovy": "java",
    ".cs": "csharp",
    ".rb": "ruby",
    ".go": "go",
    ".pl": "perl", ".pm": "perl",
    ".env": "text",
    ".yaml": "text", ".yml": "text", ".toml": "text", ".ini": "text",
    ".conf": "text", ".properties": "text", ".tf": "text", ".tfvars": "text",
}

# Extension-less files that carry real configuration.
CONFIG_FILENAMES = (
    "dockerfile", "containerfile", "jenkinsfile", "makefile", "procfile",
    "vagrantfile", "gemfile", "brewfile",
)

# Files whose name alone says "there may be a credential in here".
SENSITIVE_FILENAMES = (
    ".env", ".env.local", ".env.production", ".env.development", ".env.backup",
    ".npmrc", ".pypirc", ".pgpass", ".htpasswd", ".netrc", "id_rsa", "id_dsa",
    "id_ecdsa", "id_ed25519", "credentials", "credentials.json", ".s3cfg",
    "wp-config.php", "local_settings.py", "secrets.yml", "secrets.yaml",
)

COMMENT_PREFIXES = {
    "python": ("#",),
    "php": ("#", "//", "/*", "*"),
    "javascript": ("//", "/*", "*"),
    "java": ("//", "/*", "*"),
    "csharp": ("//", "/*", "*"),
    "ruby": ("#",),
    "go": ("//", "/*", "*"),
    "perl": ("#",),
    "text": ("#",),
}

# How a YAML/INI style file names its language, for the secret rules.
SHELL_COMMENT_LANGUAGES = ("python", "php", "ruby", "perl", "text")


def is_comment(stripped, prefixes):
    # type: (str, Sequence[str]) -> bool
    return any(stripped.startswith(prefix) for prefix in prefixes)


def continues(line):
    # type: (str) -> bool
    """True when a statement carries on past this line."""
    text = line.rstrip()
    if not text:
        return False
    if text.count("'") % 2 or text.count('"') % 2:
        return True
    if text.endswith(("+", ".", ",", "(", "\\", "&&", "||", "%", "=")):
        return True
    if text.count("(") > text.count(")"):
        return True
    return False


def window(lines, index, prefixes, limit=CONTEXT_LINES):
    # type: (List[str], int, Sequence[str], int) -> str
    """Join the statement starting at ``index`` with the lines it continues onto."""
    chunk = [lines[index].strip()[:MAX_LINE_CHARS]]
    cursor = index + 1
    while len(chunk) < limit and cursor < len(lines) and continues(chunk[-1]):
        candidate = lines[cursor].strip()[:MAX_LINE_CHARS]
        if candidate and not is_comment(candidate, prefixes):
            chunk.append(candidate)
        cursor += 1
    return " ".join(chunk)


def iter_files(root, excludes=DEFAULT_EXCLUDES, include_ext=None):
    # type: (str, Sequence[str], Optional[Sequence[str]]) -> List[str]
    """Every file this toolkit knows how to read, under ``root``."""
    exclude_set = set(name.lower() for name in excludes)
    found = []

    if os.path.isfile(root):
        return [root]

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in exclude_set)
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            wanted = (
                ext in LANGUAGE_BY_EXT
                or name.lower() in SENSITIVE_FILENAMES
                or name.lower() in CONFIG_FILENAMES
            )
            if not wanted:
                continue
            if include_ext and ext not in include_ext and name.lower() not in include_ext:
                continue
            found.append(os.path.join(dirpath, name))
    return found


def language_for(path):
    # type: (str) -> str
    ext = os.path.splitext(path)[1].lower()
    if ext in LANGUAGE_BY_EXT:
        return LANGUAGE_BY_EXT[ext]
    return "text"


def read_text(path):
    # type: (str) -> Optional[str]
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    if b"\x00" in raw:
        return None
    return raw.decode("utf-8", "replace")


def snippet(text, limit=EVIDENCE_CHARS):
    # type: (str, int) -> str
    return text.strip()[:limit]
