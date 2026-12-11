"""The SQL injection pass, plus the wider rule engine and the secret scan."""

import concurrent.futures
import os
import re
from typing import Dict, List, Optional, Sequence

from defense import engine
from defense import secrets as secret_rules
from defense import taint as taint_module
from defense.models import Finding, Severity
from defense.textutil import (
    COMMENT_PREFIXES,
    CONTEXT_LINES,
    DEFAULT_EXCLUDES,
    EVIDENCE_CHARS,
    LANGUAGE_BY_EXT,
    MAX_LINE_CHARS,
    continues,
    is_comment,
    iter_files,
    language_for,
    read_text,
)

__all__ = [
    "DEFAULT_EXCLUDES",
    "LANGUAGE_BY_EXT",
    "SQL_STATEMENT",
    "audit_path",
    "iter_files",
    "is_comment",
    "scan_text",
]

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
        (r"""\.format_map\s*\(""", ".format_map() interpolation"),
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
        "Pass parameters separately: Model.objects.raw('SELECT * FROM t WHERE id = %s', [pk]).",  # gensql-defense: ignore-line SQLI-DJANGO-RAW
    ),
    (
        "SQLI-RAW-QUERY",
        "javascript",
        r"\b(?:sequelize|knex|pg)\s*\.\s*raw\s*\(",
        Severity.MEDIUM,
        "A raw query helper hands your string to the database unchanged.",
        "Use bindings: sequelize.query('... WHERE id = ?', {replacements: [id]}) "
        "or knex.raw('... WHERE id = ?', [id]).",  # gensql-defense: ignore-line SQLI-DJANGO-RAW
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


def scan_text(text, language, display_path):
    # type: (str, str, str) -> List[Finding]
    """Audit one file's contents for SQL injection."""
    lines = text.splitlines()
    prefixes = COMMENT_PREFIXES.get(language, ())
    patterns = DYNAMIC_PATTERNS.get(language, GENERIC_PATTERNS)
    fix = FIX_BY_LANGUAGE.get(language, GENERIC_FIX)
    findings = []
    seen = set()
    # inline suppressions are documented as applying to every rule, so this
    # pass must honour them too, not just the engine's
    _disabled, suppressions = engine.parse_suppressions(lines)
    if _disabled:
        return []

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
            if engine._suppressed(suppressions, index + 1, rule):
                continue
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
                    extra={"category": "Injection", "owasp": "A03:2021 Injection"},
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
            and continues(window[-1])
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
        if engine._suppressed(suppressions, hit_line, "SQLI-STRING-BUILD"):
            continue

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
                extra={
                    "category": "Injection",
                    "owasp": "A03:2021 Injection",
                    "tainted_input": tainted,
                    "write_statement": writes,
                },
            )
        )

    return findings


def audit_path(
    root,
    excludes=DEFAULT_EXCLUDES,
    include_ext=None,
    min_severity=None,
    progress=None,
    categories=None,
    rules_only=False,
    files=None,
    jobs=1,
    taint=True,
):
    # type: (str, Sequence[str], Optional[Sequence[str]], Optional[str], object, object, bool, Optional[Sequence[str]], int, bool) -> tuple
    """Audit a file or directory and return ``(findings, stats)``."""
    if not os.path.exists(root):
        raise IOError("path does not exist: %s" % root)

    if files is None:
        base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))
        targets = iter_files(root, excludes=excludes, include_ext=include_ext)
    else:
        base = os.path.realpath(root) if os.path.isdir(root) else os.path.dirname(os.path.realpath(root))
        targets = [os.path.realpath(path) for path in files if os.path.isfile(path)]

    def scan_one(path):
        text = read_text(path)
        display = (
            os.path.relpath(path, base)
            if os.path.isdir(base)
            else os.path.basename(path)
        )
        if text is None:
            return display, None, None, []
        language = language_for(path)
        found = []  # type: List[Finding]
        if not rules_only:
            found.extend(scan_text(text, language, display))
        found.extend(
            engine.scan_text(text, language, display, categories=categories)
        )
        sensitive = secret_rules.sensitive_file_finding(path, display)
        if sensitive:
            found.append(sensitive)
        if callable(progress):
            progress(display)
        return display, language, None, found

    if jobs and int(jobs) > 1 and len(targets) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=int(jobs)) as pool:
            results = list(pool.map(scan_one, targets))
    else:
        results = [scan_one(path) for path in targets]

    findings = []  # type: List[Finding]
    stats = {"files_scanned": 0, "files_skipped": 0, "languages": {}}
    for _display, language, _unused, found in results:
        if language is None:
            stats["files_skipped"] += 1
            continue
        stats["files_scanned"] += 1
        stats["languages"][language] = stats["languages"].get(language, 0) + 1
        findings.extend(found)

    if taint and any(f.rule in taint_module.TAINT_RULES for f in findings):
        try:
            index = taint_module.analyse(root, excludes=excludes)
            marked = taint_module.annotate(findings, index)
            stats["taint_files"] = index.parsed
            stats["taint_reachable"] = marked
        except Exception as error:  # noqa: BLE001 - analysis must never break the audit
            stats["taint_error"] = "%s: %s" % (type(error).__name__, error)

    if categories:
        wanted = set(str(c).strip().lower() for c in categories if str(c).strip())
        findings = [
            f
            for f in findings
            if str(f.extra.get("category", "")).strip().lower() in wanted
        ]
    if min_severity:
        findings = [f for f in findings if Severity.at_least(f.severity, min_severity)]

    findings.sort(key=lambda f: (f.file or "", f.line or 0, f.rule))
    return findings, stats
