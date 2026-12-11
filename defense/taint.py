"""Follows user input to the lines that use it. Python only, one project at a time."""

import ast
import os
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

MAX_FILES = 4000

SOURCE_ATTRS = frozenset((
    "args", "form", "json", "data", "values", "cookies", "headers",
    "GET", "POST", "body", "query_params", "files", "params", "request",
))

SOURCE_FUNCS = frozenset(("input", "raw_input"))

# sink function name -> argument positions that carry the dangerous value
SINKS = {
    "execute": (0,),
    "executemany": (0,),
    "executescript": (0,),
    "raw": (0,),
    "extra": (0,),
    "system": (0,),
    "popen": (0,),
    "eval": (0,),
    "exec": (0,),
    "compile": (0,),
    "open": (0,),
    "loads": (0,),
    "load": (0,),
    "render_template_string": (0,),
    "Template": (0,),
    "redirect": (0,),
    "get": (0,),
    "post": (0,),
    "urlopen": (0,),
    "check_output": (0,),
    "call": (0,),
    "run": (0,),
    "Popen": (0,),
}

SINK_LABELS = {
    "execute": "SQL query", "executemany": "SQL query", "executescript": "SQL script",
    "raw": "raw SQL", "extra": "raw SQL",
    "system": "shell command", "popen": "shell command",
    "eval": "code evaluation", "exec": "code evaluation", "compile": "code compilation",
    "open": "file access", "loads": "deserialisation", "load": "deserialisation",
    "render_template_string": "template rendering", "Template": "template rendering",
    "redirect": "redirect target", "get": "outbound request", "post": "outbound request",
    "urlopen": "outbound request", "check_output": "process call", "call": "process call",
    "run": "process call", "Popen": "process call",
}

# Calls that are never sinks even though the name appears above.
NOT_SINKS = frozenset(("dict.get", "os.get", "json.get", "self.get", "cache.get", "conf.get"))

TAINT_RULES = frozenset((
    "SQLI-STRING-BUILD", "SQLI-RAW-STATEMENT", "SQLI-LEGACY-MYSQL", "SQLI-DJANGO-RAW",
    "SQLI-RAW-QUERY", "CMD-OS-SYSTEM", "CMD-SHELL-TRUE", "CMD-RUNTIME-EXEC",
    "CMD-CHILD-PROCESS", "CODE-EVAL-PY", "CODE-EXEC-PY", "CODE-EVAL-JS",
    "CODE-NEW-FUNCTION", "PATH-TRAVERSAL-JOIN", "OPEN-FILE-FROM-INPUT",
    "PHP-INCLUDE-INPUT", "PHP-FILE-READ-INPUT", "DESERIALIZE-PICKLE",
    "DESERIALIZE-YAML", "DESERIALIZE-PHP", "DESERIALIZE-JAVA", "SSTI-RENDER-STRING",
    "SSRF-REQUEST-FROM-INPUT", "OPEN-REDIRECT", "ARCHIVE-EXTRACT-ALL", "HEADER-INJECTION",
))


def _chain(node):
    # type: (ast.AST) -> str
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_chain(node.func))
    else:
        return ""
    return ".".join(reversed(parts))


def _source_of(node):
    # type: (ast.AST) -> Optional[str]
    """Describe the untrusted input an expression reads, if it reads any."""
    for child in ast.walk(node):
        if isinstance(child, ast.Attribute) and child.attr in SOURCE_ATTRS:
            chain = _chain(child)
            if chain:
                return chain
        if isinstance(child, ast.Call):
            name = _chain(child.func)
            short = name.split(".")[-1]
            if short in SOURCE_FUNCS or name in ("sys.argv", "os.environ.get", "os.getenv"):
                return name
        if isinstance(child, ast.Name) and child.id in ("argv", "stdin"):
            return child.id
    return None


def _sink_of(node):
    # type: (ast.Call) -> Optional[Tuple[str, str]]
    name = _chain(node.func)
    if not name:
        return None
    if name in NOT_SINKS:
        return None
    short = name.split(".")[-1]
    if short in SINKS:
        return short, SINK_LABELS.get(short, short)
    return None


class _Function(object):
    __slots__ = ("name", "params", "direct_sinks", "param_sinks", "source_lines", "calls")

    def __init__(self, name, params):
        self.name = name
        self.params = params
        self.direct_sinks = {}   # type: Dict[int, Tuple[str, str]]
        self.param_sinks = {}    # type: Dict[int, Dict[int, Tuple[str, str]]]
        self.source_lines = {}   # type: Dict[int, str]
        self.calls = []          # type: List[Dict[str, object]]


class _Walker(ast.NodeVisitor):
    """One pass over a function body with a given set of tainted names."""

    def __init__(self, tainted):
        self.tainted = set(tainted)
        self.sink_lines = {}    # type: Dict[int, Tuple[str, str]]
        self.source_lines = {}  # type: Dict[int, str]
        self.calls = []         # type: List[Dict[str, object]]
        self.assigned = {}      # type: Dict[int, Set[str]]   line -> tainted names it sets
        self.sink_vars = {}     # type: Dict[int, Set[str]]   line -> tainted names a sink reads

    def visit_Assign(self, node):
        source = _source_of(node.value)
        if source:
            self.source_lines[node.lineno] = source
        if source or self._tainted(node.value):
            names = set()
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
                elif isinstance(target, ast.Tuple):
                    for element in target.elts:
                        if isinstance(element, ast.Name):
                            names.add(element.id)
            self.tainted.update(names)
            if names:
                self.assigned.setdefault(node.lineno, set()).update(names)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None and self._tainted(node.value):
            if isinstance(node.target, ast.Name):
                self.tainted.add(node.target.id)
        self.generic_visit(node)

    def visit_Call(self, node):
        sink = _sink_of(node)
        if sink:
            name, label = sink
            args = list(node.args) + [kw.value for kw in node.keywords]
            for index in SINKS.get(name, (0,)):
                if index < len(args) and self._tainted(args[index]):
                    self.sink_lines[node.lineno] = (name, label)
                    used = self.sink_vars.setdefault(node.lineno, set())
                    for child in ast.walk(args[index]):
                        if isinstance(child, ast.Name) and child.id in self.tainted:
                            used.add(child.id)
                    break

        callee = _chain(node.func).split(".")[-1]
        positions = set()
        source = None
        for position, arg in enumerate(node.args):
            if self._tainted(arg):
                positions.add(position)
                source = source or _source_of(arg)
        if callee and positions:
            self.calls.append(
                {"line": node.lineno, "callee": callee, "positions": positions, "source": source or "parameter"}
            )
        self.generic_visit(node)

    def _tainted(self, node):
        # type: (ast.AST) -> bool
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self.tainted:
                return True
            if isinstance(child, ast.Attribute) and child.attr in SOURCE_ATTRS:
                return True
            if isinstance(child, ast.Call):
                name = _chain(child.func)
                if name.split(".")[-1] in SOURCE_FUNCS or name in ("sys.argv", "os.environ.get", "os.getenv"):
                    return True
        return False


class TaintIndex(object):
    """Which lines in which files receive untrusted data, and from where."""

    def __init__(self):
        self.files = {}        # type: Dict[str, List[_Function]]
        self.call_sites = []   # type: List[Tuple[str, Dict[str, object]]]
        self.parsed = 0
        self.errors = []       # type: List[str]

    def reachable(self, path, line):
        # type: (str, int) -> Optional[Dict[str, object]]
        """The path from user input to ``line``, or None when none was found."""
        key = _norm(path)
        candidates = self.files.get(key)
        if candidates is None:
            # fall back to a suffix match, so relative and absolute paths both work
            for stored, functions in self.files.items():
                if stored.endswith(key) or key.endswith(stored):
                    candidates = functions
                    break
        if not candidates:
            return None

        for function in candidates:
            if line in function.direct_sinks:
                name, label = function.direct_sinks[line]
                source, source_line = self._best_source(function)
                return {
                    "sink": label,
                    "sink_function": name,
                    "sink_line": line,
                    "source": source,
                    "source_line": source_line,
                    "chain": "%s (line %s) -> %s() -> %s (line %d)"
                    % (source, source_line or "?", function.name, name, line),
                }

            for index, sinks in function.param_sinks.items():
                if line not in sinks:
                    continue
                for call_file, call in self.call_sites:
                    if call["callee"] != function.name or index not in call["positions"]:
                        continue
                    name, label = sinks[line]
                    return {
                        "sink": label,
                        "sink_function": name,
                        "sink_line": line,
                        "source": call["source"],
                        "source_line": call["line"],
                        "chain": "%s (line %s, %s) -> %s() -> %s (line %d)"
                        % (call["source"], call["line"], call_file, function.name, name, line),
                    }
        return None

    def _best_source(self, function):
        # type: (_Function) -> Tuple[str, Optional[int]]
        if function.source_lines:
            line = min(function.source_lines)
            return function.source_lines[line], line
        return "user input", None


def _with_aliases(walker, sinks):
    # type: (_Walker, Dict[int, Tuple[str, str]]) -> Dict[int, Tuple[str, str]]
    """Also map the line that builds a tainted query to the sink that runs it.

    ``q = "SELECT ... " + uid`` on one line and ``cur.execute(q)`` on a later
    one: the scanner reports the build line, so that line must resolve too.
    """
    result = dict(sinks)
    for build_line, names in walker.assigned.items():
        for sink_line, used in walker.sink_vars.items():
            if sink_line in sinks and sink_line >= build_line and names & used:
                result.setdefault(build_line, sinks[sink_line])
                break
    return result


def _norm(path):
    # type: (str) -> str
    return path.replace("\\", "/")


def _iter_python(root, excludes):
    # type: (str, Sequence[str]) -> List[str]
    if os.path.isfile(root):
        return [root] if root.endswith(".py") else []
    skip = set(name.lower() for name in excludes) | {
        "node_modules", ".git", "venv", ".venv", "site-packages", "build", "dist",
    }
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in skip)
        for name in sorted(filenames):
            if name.endswith(".py"):
                found.append(os.path.join(dirpath, name))
                if len(found) >= MAX_FILES:
                    return found
    return found


def analyse(root, excludes=(), progress=None):
    # type: (str, Sequence[str], object) -> TaintIndex
    """Parse every Python file under ``root`` and build the index."""
    index = TaintIndex()
    base = root if os.path.isdir(root) else os.path.dirname(os.path.abspath(root))

    for path in _iter_python(root, excludes):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                tree = ast.parse(handle.read())
        except (OSError, SyntaxError) as error:
            index.errors.append("%s: %s" % (path, error))
            continue
        index.parsed += 1
        display = _norm(os.path.relpath(path, base)) if os.path.isdir(base) else os.path.basename(path)
        functions = []

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            params = [a.arg for a in node.args.args]
            function = _Function(node.name, params)

            # which parameters reach a sink (assume each one tainted in turn)
            for position, param in enumerate(params):
                walker = _Walker({param})
                walker.visit(node)
                if walker.sink_lines:
                    function.param_sinks[position] = _with_aliases(walker, walker.sink_lines)

            # what the function itself reads from a source, and which calls it makes
            walker = _Walker(set())
            walker.visit(node)
            function.direct_sinks = _with_aliases(walker, walker.sink_lines)
            function.source_lines = walker.source_lines
            function.calls = walker.calls

            functions.append(function)
            for call in function.calls:
                index.call_sites.append((display, call))

        index.files[display] = functions
        index.files[_norm(path)] = functions
        if callable(progress):
            progress(path)
    return index


def annotate(findings, index):
    # type: (Iterable, TaintIndex) -> int
    """Set ``extra['reachable']`` on findings this analysis applies to."""
    marked = 0
    for finding in findings:
        if finding.rule not in TAINT_RULES or not finding.file or not finding.line:
            continue
        hit = index.reachable(finding.file, finding.line)
        if hit:
            finding.extra["reachable"] = True
            finding.extra["taint"] = hit
            marked += 1
        else:
            finding.extra["reachable"] = False
    return marked


def summary_line(finding):
    # type: (object) -> str
    """One line for the report: the path, or the honest absence of one."""
    reachable = finding.extra.get("reachable")
    if reachable is True:
        hit = finding.extra.get("taint") or {}
        return "reachable: %s" % hit.get("chain", "user input")
    if reachable is False:
        return (
            "no path from user input found in this project - still review it, the "
            "value may arrive from another service"
        )
    return ""
