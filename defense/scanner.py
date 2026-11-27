"""Static audit: find SQL statements assembled with interpolation or concatenation.

This is a read-only check of source files on disk.  It sends no traffic and
touches no database: it looks for the shape of the bug (a query string that is
built from pieces) rather than trying to exploit anything.
"""

import os
import re
from typing import Dict, List, Optional, Sequence

from defense.models import Finding, Severity

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_CHARS = 4000
CONTEXT_LINES = 3
EVIDENCE_CHARS = 220

DEFAULT_EXCLUDES = (
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "venv", ".venv", "env", "ENV", "__pycache__", ".mypy_cache",
    ".pytest_cache", ".tox", "dist", "build", "target", "out",
    "site-packages", ".idea", ".vscode", "thirdparty", "extra",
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
}

COMMENT_PREFIXES = {
    "python": ("#",),
    "php": ("#", "//", "/*", "*"),
    "javascript": ("//", "/*", "*"),
    "java": ("//", "/*", "*"),
    "csharp": ("//", "/*", "*"),
    "ruby": ("#",),
    "go": ("//", "/*", "*"),
    "perl": ("#",),
}

# A SQL statement, tolerant of line breaks inside the string it is written in.
SQL_STATEMENT = re.compile(
    r"\b(?:SELECT\b[^;]{0,500}?\bFROM\b"
    r"|INSERT\s+(?:INTO|IGNORE\s+INTO)\b"
    r"|UPDATE\s+[`\"\[\]\w.]+\s+SET\b"
    r"|DELETE\s+FROM\b"
    r"|REPLACE\s+INTO\b"
    r"|UNION\s+(?:ALL\s+)?SELECT\b"
    r"|ALTER\s+TABLE\b|DROP\s+TABLE\b|CREATE\s+TABLE\b|TRUNCATE\s+TABLE\b"
    r"|EXEC(?:UTE)?\s+\w)",
    re.IGNORECASE | re.DOTALL,
)

WRITE_STATEMENT = re.compile(
    r"\b(?:INSERT\s+(?:INTO|IGNORE\s+INTO)|UPDATE\s+[`\"\[\]\w.]+\s+SET|DELETE\s+FROM"
    r"|REPLACE\s+INTO|DROP\s+TABLE|TRUNCATE\s+TABLE|ALTER\s+TABLE)\b",
    re.IGNORECASE,
)

# Values that come straight from the request or the command line.
TAINT = re.compile(
    r"(?:\$_GET|\$_POST|\$_REQUEST|\$_COOKIE|\$_SERVER\["
    r"|request\.(?:args|form|GET|POST|values|params|json|data|body|cookies)\b"
    r"|req\.(?:query|body|params|cookies|headers)\b"
    r"|params\[|\bargv\b|sys\.argv|input\s*\(|getParameter\s*\(|context\.Request"
    r"|Request\.(?:QueryString|Form|Params)|params\.get\s*\()",
    re.IGNORECASE,
)

# How a query string gets built, per language.  (pattern, human label)
DYNAMIC_PATTERNS = {
    "python": [
        (r"""\b(?:f|fr|rf)\s*["']""", "f-string interpolation"),
        (r"""["']\s*%\s*(?:\(|\[|%|[A-Za-z_])""", "% string formatting"),
        (r"""\.format\s*\(""", ".format() interpolation"),
        (r"""["']\s*\+\s*(?:[A-Za-z_$]|str\s*\()""", "string concatenation"),
        (r"""(?:[A-Za-z_$)\]]|str\s*\([^)]*\))\s*\+\s*["']""", "string concatenation"),
        (r"""["'][^"']*["']\s*\.\s*join\s*\(""", "join() building"),
    ],
    "php": [
        (r'"[^"\n]*\$[A-Za-z_{]', "variable interpolation in a double-quoted string"),
        (r"""['"]\s*\.\s*[\$A-Za-z_(\[]""", "string concatenation"),
        (r"""[\$A-Za-z_)\]]\s*\.\s*['"]""", "string concatenation"),
        (r"\bsprintf\s*\(", "sprintf() building"),
        (r"\bvsprintf\s*\(", "vsprintf() building"),
        (r"\bimplode\s*\(", "implode() building"),
    ],
    "javascript": [
        (r"`[^`\n]*\$\{", "template-literal interpolation"),
        (r"""['"]\s*\+\s*(?:[A-Za-z_$]|String\s*\()""", "string concatenation"),
        (r"""(?:[A-Za-z_$)\]])\s*\+\s*['"]""", "string concatenation"),
        (r"\.concat\s*\(", ".concat() building"),
    ],
    "java": [
        (r"""['"]\s*\+\s*(?:[A-Za-z_$]|\()""", "string concatenation"),
        (r"""(?:[A-Za-z_$)\]])\s*\+\s*['"]""", "string concatenation"),
        (r"\bString\.format\s*\(", "String.format() building"),
        (r"\bMessageFormat\.format\s*\(", "MessageFormat building"),
    ],
    "csharp": [
        (r'\$@?"[^"\n]*\{', "interpolated string"),
        (r"""["']\s*\+\s*[A-Za-z_$(@]""", "string concatenation"),
        (r"""[A-Za-z_$)\]]\s*\+\s*["']""", "string concatenation"),
        (r"\bstring\.Format\s*\(", "string.Format() building"),
    ],
    "ruby": [
        (r'"[^"\n]*#\{', "interpolation"),
        (r"""['"]\s*\+\s*[A-Za-z_$@]""", "string concatenation"),
        (r"""[A-Za-z_$@)\]]\s*\+\s*['"]""", "string concatenation"),
    ],
    "go": [
        (r"\bfmt\.Sprintf\s*\(", "fmt.Sprintf() building"),
        (r"""["']\s*\+\s*[A-Za-z_$]""", "string concatenation"),
    ],
    "perl": [
        (r'"[^"\n]*[@\$][A-Za-z_{]', "variable interpolation"),
        (r"""['"]\s*\.\s*[\$A-Za-z_(]""", "string concatenation"),
        (r"""[\$A-Za-z_)\]]\s*\.\s*['"]""", "string concatenation"),
    ],
}

GENERIC_PATTERNS = [pair for pairs in DYNAMIC_PATTERNS.values() for pair in pairs]

# Risky database APIs, flagged whether or not the query text is visible here.
API_RULES = (
    (
        "SQLI-RAW-STATEMENT",
        "java",
        r"\bcreateStatement\s*\(",
        Severity.MEDIUM,
        "A raw Statement object executes whatever text it is given.",
        "Use Connection.prepareStatement(...) with ? placeholders and set the "
        "values with ps.setString/setInt, so values can never become SQL.",
    ),
    (
        "SQLI-LEGACY-MYSQL",
        "php",
        r"\bmysql_(?:query|db_query|unbuffered_query)\s*\(",
        Severity.HIGH,
        "The mysql_* API is removed in PHP 7 and offers no parameter binding.",
        "Move to PDO or mysqli with prepared statements: "
        "$stmt = $pdo->prepare('SELECT ... WHERE id = ?'); $stmt->execute([$id]);",
    ),
    (
        "SQLI-DJANGO-RAW",
        "python",
        r"\.(?:raw|extra)\s*\(",
        Severity.MEDIUM,
        "Django raw()/extra() bypass the ORM's parameter handling.",
        "Pass parameters separately: Model.objects.raw('SELECT * FROM t WHERE id = %s', [pk]).",
    ),
    (
        "SQLI-RAW-QUERY",
        "javascript",
        r"\b(?:sequelize|knex|pg)\s*\.\s*raw\s*\(",
        Severity.MEDIUM,
        "A raw query helper hands your string to the database unchanged.",
        "Use bindings: sequelize.query('... WHERE id = ?', {replacements: [id]}) "
        "or knex.raw('... WHERE id = ?', [id]).",
    ),
)

FIX_BY_LANGUAGE = {
    "python": (
        "Pass the values as parameters instead of pasting them into the string: "
        "cursor.execute(\"SELECT * FROM users WHERE email = %s\", (email,)). "
        "For table or column names, pick from a hard-coded allow-list."
    ),
    "php": (
        "Use a prepared statement: $stmt = $pdo->prepare('SELECT * FROM users "
        "WHERE email = ?'); $stmt->execute([$email]); Never build the query with "
        "'.' or by putting $variables inside a double-quoted string."
    ),
    "javascript": (
        "Pass bindings to the driver: await db.query('SELECT * FROM users WHERE "
        "email = $1', [email]); Use a query builder or ORM for dynamic filters, "
        "and never interpolate ${...} into SQL."
    ),
    "java": (
        "Use PreparedStatement: ps = conn.prepareStatement(\"SELECT * FROM users "
        "WHERE email = ?\"); ps.setString(1, email); Use an allow-list for "
        "dynamic ORDER BY / column names."
    ),
    "csharp": (
        "Use parameters: cmd.CommandText = \"SELECT * FROM users WHERE email = "
        "@email\"; cmd.Parameters.AddWithValue(\"@email\", email); Do not build "
        "CommandText with + or $\"...{...}\"."
    ),
    "ruby": (
        "Use bind parameters: User.where('email = ?', email) or "
        "connection.exec_query('... WHERE email = $1', 'name', [email]). Never "
        "interpolate #{...} into a SQL string."
    ),
    "go": (
        "Use placeholders: db.QueryRow(\"SELECT * FROM users WHERE email = $1\", "
        "email). Do not build the query with fmt.Sprintf or +."
    ),
    "perl": (
        "Use placeholders: $sth = $dbh->prepare('SELECT * FROM users WHERE email "
        "= ?'); $sth->execute($email);"
    ),
}

GENERIC_FIX = (
    "Build the statement with placeholders and send the values separately "
    "(a prepared statement), and pick table/column names from a hard-coded "
    "allow-list instead of pasting user input into the query."
)


def is_comment(stripped, prefixes):
    # type: (str, Sequence[str]) -> bool
    return any(stripped.startswith(prefix) for prefix in prefixes)


def _continues(line):
    # type: (str) -> bool
    """True when a statement carries on past this line.

    Only then may the next line be joined to it, so a complete, safe statement
    never borrows the interpolation used on the line after it.
    """
    text = line.rstrip()
    if not text:
        return False
    if text.count("'") % 2 or text.count('"') % 2:
        return True  # string literal left open
    if text.endswith(("+", ".", ",", "(", "\\", "&&", "||", "%", "=")):
        return True
    if text.count("(") > text.count(")"):
        return True
    return False


def iter_files(root, excludes=DEFAULT_EXCLUDES, include_ext=None):
    # type: (str, Sequence[str], Optional[Sequence[str]]) -> List[str]
    """Yield source files under ``root`` that this audit knows how to read."""
    exclude_set = set(name.lower() for name in excludes)
    found = []

    if os.path.isfile(root):
        if os.path.splitext(root)[1].lower() in LANGUAGE_BY_EXT:
            found.append(root)
        return found

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in exclude_set)
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            if ext not in LANGUAGE_BY_EXT:
                continue
            if include_ext and ext not in include_ext:
                continue
            found.append(os.path.join(dirpath, name))
    return found


def _read_text(path):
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


def scan_text(text, language, display_path):
    # type: (str, str, str) -> List[Finding]
    """Audit one file's contents.  Split out so tests can feed text directly."""
    lines = text.splitlines()
    prefixes = COMMENT_PREFIXES.get(language, ())
    patterns = DYNAMIC_PATTERNS.get(language, GENERIC_PATTERNS)
    fix = FIX_BY_LANGUAGE.get(language, GENERIC_FIX)
    findings = []
    seen = set()

    for index, raw_line in enumerate(lines):
        line = raw_line[:MAX_LINE_CHARS]
        stripped = line.strip()
        if not stripped or is_comment(stripped, prefixes):
            continue

        # Risky-API rules work on the single line.
        for rule, rule_language, pattern, severity, detail, rule_fix in API_RULES:
            if rule_language != language:
                continue
            if not re.search(pattern, line):
                continue
            key = (index + 1, rule)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule=rule,
                    title="Raw SQL API used in %s code" % language,
                    severity=severity,
                    detail=detail,
                    fix=rule_fix,
                    file=display_path,
                    line=index + 1,
                    evidence=stripped[:EVIDENCE_CHARS],
                    cwe="CWE-89",
                )
            )

        # Statement rules follow the statement onto the next lines only while it
        # is still unfinished, so a complete line cannot inherit a neighbour's
        # interpolation.
        window = [stripped]
        cursor = index + 1
        while (
            len(window) < CONTEXT_LINES
            and cursor < len(lines)
            and _continues(window[-1])
        ):
            candidate = lines[cursor].strip()[:MAX_LINE_CHARS]
            if candidate and not is_comment(candidate, prefixes):
                window.append(candidate)
            cursor += 1
        chunk = " ".join(window)

        if not SQL_STATEMENT.search(chunk):
            continue
        if not any(quote in chunk for quote in ("'", '"', "`")):
            continue

        labels = [label for pattern, label in patterns if re.search(pattern, chunk)]
        if not labels:
            continue

        hit_line = index + 1
        for offset, piece in enumerate(window):
            if SQL_STATEMENT.search(piece):
                hit_line = index + 1 + offset
                break
        key = (hit_line, "SQLI-STRING-BUILD")
        if key in seen:
            continue
        seen.add(key)

        tainted = bool(TAINT.search(chunk))
        writes = bool(WRITE_STATEMENT.search(chunk))
        severity = Severity.CRITICAL if tainted else Severity.HIGH
        detail = (
            "A SQL statement is assembled with %s. Whatever the caller puts in "
            "that value becomes part of the query, so a quote in the input can "
            "change the statement%s."
            % (
                " and ".join(sorted(set(labels))),
                " and alter or read data" if writes else "",
            )
        )
        if tainted:
            detail += " The value comes straight from user input (request data or argv)."
        if re.search(r"\bORDER\s+BY\b|\bLIMIT\b", chunk, re.IGNORECASE) and not writes:
            detail += (
                " Note that placeholders do not cover ORDER BY / LIMIT / table "
                "names; those need a hard-coded allow-list."
            )

        findings.append(
            Finding(
                rule="SQLI-STRING-BUILD",
                title="SQL query built by %s" % ", ".join(sorted(set(labels))),
                severity=severity,
                detail=detail,
                fix=fix,
                file=display_path,
                line=hit_line,
                evidence=lines[hit_line - 1].strip()[:EVIDENCE_CHARS],
                cwe="CWE-89",
                extra={"tainted_input": tainted, "write_statement": writes},
            )
        )

    return findings


def audit_path(
    root,
    excludes=DEFAULT_EXCLUDES,
    include_ext=None,
    min_severity=None,
    progress=None,
):
    # type: (str, Sequence[str], Optional[Sequence[str]], Optional[str], object) -> tuple
    """Audit ``root`` (file or directory) and return ``(findings, stats)``."""
    if not os.path.exists(root):
        raise IOError("path does not exist: %s" % root)

    base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
    findings = []
    stats = {"files_scanned": 0, "files_skipped": 0, "languages": {}}

    for path in iter_files(root, excludes=excludes, include_ext=include_ext):
        language = LANGUAGE_BY_EXT[os.path.splitext(path)[1].lower()]
        text = _read_text(path)
        if text is None:
            stats["files_skipped"] += 1
            continue
        stats["files_scanned"] += 1
        stats["languages"][language] = stats["languages"].get(language, 0) + 1
        display = os.path.relpath(path, base) if os.path.isdir(base) else os.path.basename(path)
        findings.extend(scan_text(text, language, display))
        if callable(progress):
            progress(display)

    if min_severity:
        findings = [f for f in findings if Severity.at_least(f.severity, min_severity)]

    findings.sort(key=lambda f: (f.file or "", f.line or 0, f.rule))
    return findings, stats
