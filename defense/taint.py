"""Follows user input to the lines that use it. Python only, one project at a time."""

import ast
import os
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

MAX_FILES = 4000
MAX_PASSES = 3          # fixed-point passes, for helpers that return helpers
MAX_HOPS = 8            # longest interprocedural path the report will spell out

SOURCE_ATTRS = frozenset((
    "args", "form", "json", "data", "values", "cookies", "headers",
    "GET", "POST", "body", "query_params", "files", "params", "request",
    "get_json", "get_data", "query_string", "stream",
    "FILES", "COOKIES", "META",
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
    "CMD-CHILD-PROCESS", "CMD-OS-EXEC-FAMILY", "CMD-ARG-INJECTION", "CMD-STRING-COMMAND",
    "CODE-EVAL-PY", "CODE-EXEC-PY", "CODE-EVAL-JS", "CODE-DYNAMIC-IMPORT",
    "CODE-NEW-FUNCTION", "PATH-TRAVERSAL-JOIN", "OPEN-FILE-FROM-INPUT",
    "PHP-INCLUDE-INPUT", "PHP-FILE-READ-INPUT", "DESERIALIZE-PICKLE",
    "DESERIALIZE-YAML", "DESERIALIZE-PHP", "DESERIALIZE-JAVA", "SSTI-RENDER-STRING",
    "SSRF-REQUEST-FROM-INPUT", "SSRF-URLLIB-FROM-INPUT", "XPATH-INJECTION",
    "OPEN-REDIRECT", "ARCHIVE-EXTRACT-ALL", "HEADER-INJECTION",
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


class _Walker(ast.NodeVisitor):
    """One pass over a function body with a given set of tainted names."""

    def __init__(self, tainted, sources_by_call=(), passthrough=None):
        self.tainted = set(tainted)
        self.call_sources = frozenset(sources_by_call)     # helpers whose result is a source
        self.passthrough = passthrough or {}               # helper -> positions it returns unchanged
        self.sink_lines = {}    # type: Dict[int, Tuple[str, str]]
        self.source_lines = {}  # type: Dict[int, str]
        self.calls = []         # type: List[Dict[str, object]]
        self.assigned = {}      # type: Dict[int, Set[str]]
        self.sink_vars = {}     # type: Dict[int, Set[str]]
        self.return_sources = {}  # type: Dict[int, str]
        self.return_tainted = set()  # type: Set[int]
        self.returned_names = set()  # type: Set[str]
        self.return_lines = {}   # type: Dict[int, Set[str]]
        self.call_assigns = {}   # type: Dict[int, Set[str]]   line -> helpers whose result the line stores

    def visit_Assign(self, node):
        source = self._source(node.value)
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
                helpers = self._producing_callees(node.value)
                if helpers:
                    self.call_assigns.setdefault(node.lineno, set()).update(helpers)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None and self._tainted(node.value):
            if isinstance(node.target, ast.Name):
                self.tainted.add(node.target.id)
        self.generic_visit(node)

    def visit_Return(self, node):
        if node.value is not None:
            source = self._source(node.value)
            if source:
                self.return_sources[node.lineno] = source
            names = self._names_in(node.value)
            if source or self._tainted(node.value):
                self.return_tainted.add(node.lineno)
                self.return_lines[node.lineno] = names
                self.returned_names.update(names)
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
        argnames = {}
        for position, arg in enumerate(node.args):
            if self._tainted(arg):
                positions.add(position)
                source = source or self._source(arg)
                argnames[position] = self._names_in(arg) | self._producing_callees(arg)
        if callee and positions:
            self.calls.append(
                {"line": node.lineno, "callee": callee, "positions": positions,
                 "source": source or "parameter", "argnames": argnames}
            )
        self.generic_visit(node)

    def _source(self, node):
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
                if short in self.call_sources:
                    return short
            if isinstance(child, ast.Name) and child.id in ("argv", "stdin"):
                return child.id
        return None

    def _tainted(self, node):
        # type: (ast.AST) -> bool
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self.tainted:
                return True
            if isinstance(child, ast.Attribute) and child.attr in SOURCE_ATTRS:
                return True
            if isinstance(child, ast.Call):
                name = _chain(child.func)
                short = name.split(".")[-1]
                if short in SOURCE_FUNCS or name in ("sys.argv", "os.environ.get", "os.getenv"):
                    return True
                if short in self.call_sources:
                    return True
                if short in self.passthrough and any(self._tainted(a) for a in child.args):
                    return True
        return False

    def _names_in(self, node):
        # type: (ast.AST) -> Set[str]
        """The tainted local names an expression uses."""
        names = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self.tainted:
                names.add(child.id)
        return names

    def _producing_callees(self, node):
        # type: (ast.AST) -> Set[str]
        """Helper calls inside ``node`` whose result carries taint."""
        callees = set()
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            name = _chain(child.func).split(".")[-1]
            if not name:
                continue
            if name in self.call_sources:
                callees.add(name)
            elif name in self.passthrough and any(self._tainted(a) for a in child.args):
                callees.add(name)
        return callees


class _Function(object):
    __slots__ = ("name", "file", "params", "direct_sinks", "direct_sources", "direct_assigned",
                 "direct_calls", "param_sinks", "param_calls", "param_assigned",
                 "param_return_taint", "return_sources", "returned_names",
                 "direct_call_assigns", "param_call_assigns",
                 "direct_return_lines", "param_return_lines")

    def __init__(self, name, path, params):
        self.name = name
        self.file = path
        self.params = params
        self.direct_sinks = {}    # type: Dict[int, Tuple[str, str]]
        self.direct_sources = {}  # type: Dict[int, str]
        self.direct_assigned = {} # type: Dict[int, Set[str]]
        self.direct_calls = []    # type: List[Dict[str, object]]
        self.param_sinks = {}     # type: Dict[int, Dict[int, Tuple[str, str]]]  position -> lines
        self.param_calls = {}     # type: Dict[int, List[Dict[str, object]]]
        self.param_assigned = {}  # type: Dict[int, Dict[int, Set[str]]]
        self.param_return_taint = {}  # type: Dict[int, bool]
        self.return_sources = {}  # type: Dict[int, str]
        self.returned_names = set()   # type: Set[str]
        self.direct_call_assigns = {}  # type: Dict[int, Set[str]]
        self.param_call_assigns = {}   # type: Dict[int, Dict[int, Set[str]]]
        self.direct_return_lines = {}  # type: Dict[int, Set[str]]
        self.param_return_lines = {}   # type: Dict[int, Dict[int, Set[str]]]


class TaintIndex(object):
    """Which lines in which files receive untrusted data, and from where."""

    def __init__(self):
        self.files = {}        # type: Dict[str, List[_Function]]
        self.call_sites = []   # type: List[Tuple[str, Dict[str, object]]]
        self.parsed = 0
        self.errors = []       # type: List[str]
        self._by_name = {}     # type: Dict[str, List[Tuple[str, _Function]]]

    def reachable(self, path, line):
        # type: (str, int) -> Optional[Dict[str, object]]
        """The path from user input to ``line``, or None when none was found."""
        key = _norm(path)
        for function in self._functions_for(key):
            hit = self._resolve(function, line, set())
            if hit:
                return hit
        return None

    # ── resolution ────────────────────────────────────────────────────────────

    def _resolve(self, function, line, seen):
        # type: (_Function, int, set) -> Optional[Dict[str, object]]
        key = (function.name, line, id(function))
        if key in seen:
            return None
        seen = seen | {key}

        if line in function.direct_sinks:
            name, label = function.direct_sinks[line]
            source, source_line = self._best_source(function)
            source, source_line, hops = self._follow_source(source, source_line, 4)
            hops = list(reversed(hops)) + [function.name]
            return self._hit(source, source_line, hops, name, label, line, None)

        for position, sinks in function.param_sinks.items():
            if line not in sinks:
                continue
            name, label = sinks[line]
            sub = self._resolve_param(function, position, seen)
            if sub:
                hops = list(sub["hops"]) + [function.name]
                return self._hit(sub["source"], sub["source_line"], hops, name, label, line, sub["file"])

        hit = self._resolve_build_line(function, line, seen)
        if hit:
            return hit

        return self._resolve_returned(function, line, seen)

    def _resolve_build_line(self, function, line, seen):
        """A value built on this line is handed to another function here."""
        plans = list(function.param_calls.items())
        plans.append((-1, function.direct_calls))
        for position, calls in plans:
            if position == -1:
                assigned = function.direct_assigned
            else:
                assigned = function.param_assigned.get(position, {})
            names = assigned.get(line)
            if not names:
                continue
            for call in calls:
                if call["line"] <= line:
                    continue
                if not any(names & passed for passed in call["argnames"].values()):
                    continue
                target = self._pick_target(call["callee"], function.file)
                if target is None:
                    continue
                for index, passed in call["argnames"].items():
                    if not names & passed:
                        continue
                    sinks = target.param_sinks.get(index)
                    if not sinks:
                        continue
                    sink_line = sorted(sinks)[0]
                    sink_name, sink_label = sinks[sink_line]
                    if position == -1:
                        source, source_line = self._best_source(function)
                        source, source_line, hops = self._follow_source(source, source_line, 4)
                        hops = list(reversed(hops)) + [function.name, target.name]
                        source_file = function.file
                    else:
                        origin = self._resolve_param(function, position, seen)
                        if not origin:
                            continue
                        source, source_line, source_file = origin["source"], origin["source_line"], origin["file"]
                        hops = list(origin["hops"]) + [function.name, target.name]
                    return self._hit(source, source_line, hops, sink_name, sink_label, sink_line, source_file)
        return None

    def _resolve_returned(self, function, line, seen):
        """A value built or returned on this line leaves through the caller.

        ``q = "SELECT..." + value`` then ``return q``: the finding is on the
        build line, but the sink runs in whoever called this helper, so the
        path has to continue at the call site.
        """
        names_here = set(function.direct_assigned.get(line, set()))
        names_here |= set(function.direct_return_lines.get(line, set()))
        for assigned in function.param_assigned.values():
            names_here |= set(assigned.get(line, set()))
        for return_lines in function.param_return_lines.values():
            names_here |= set(return_lines.get(line, set()))
        if not names_here:
            return None
        if not (function.param_return_taint or function.returned_names):
            return None

        for display, call in self.call_sites:
            if call["callee"] != function.name:
                continue
            caller_name = (call.get("caller") or ("?", "?"))[1]
            caller = self._function_in(display, caller_name)
            if caller is None:
                continue
            via = call.get("via")

            if via is None:
                source = call.get("source") or "user input"
                source, source_line, hops = self._follow_source(source, call["line"], 4)
                hops = list(reversed(hops)) + [caller_name]
                source_file = display
                origin = None
                calls = caller.direct_calls
                assigns = caller.direct_call_assigns
                assigned = caller.direct_assigned
            else:
                origin = self._resolve_param(caller, via, seen)
                if not origin:
                    continue
                source, source_line, source_file = origin["source"], origin["source_line"], origin["file"]
                hops = list(origin["hops"]) + [caller_name]
                calls = caller.param_calls.get(via, [])
                assigns = caller.param_call_assigns.get(via, {})
                assigned = caller.param_assigned.get(via, {})

            # where the caller keeps this helper's result: an assignment line
            # that stored the call, or the call's own result used in place
            entry_names = set()
            for at, helpers in assigns.items():
                if function.name in helpers:
                    entry_names |= set(assigned.get(at, set()))

            for other in calls:
                if other is call or other["line"] < call["line"]:
                    continue
                kept = any(
                    (entry_names | {function.name}) & passed
                    for passed in other["argnames"].values()
                )
                if not kept:
                    continue
                target = self._pick_target(other["callee"], caller.file)
                if target is None:
                    continue
                for index in sorted(other["positions"]):
                    sinks = target.param_sinks.get(index)
                    if not sinks:
                        continue
                    sink_line = sorted(sinks)[0]
                    sink_name, sink_label = sinks[sink_line]
                    full_hops = list(hops) + [function.name, target.name]
                    return self._hit(source, source_line, full_hops,
                                     sink_name, sink_label, sink_line, source_file)
        return None

    def _resolve_param(self, function, position, seen):
        # type: (_Function, int, set) -> Optional[Dict[str, object]]
        """Where the taint of ``function``'s parameter ``position`` enters the project."""
        key = (function.name, position, id(function))
        if key in seen:
            return None
        seen = seen | {key}

        for display, call in self.call_sites:
            if call["callee"] != function.name or position not in call["positions"]:
                continue
            via = call.get("via")
            caller_name = (call.get("caller") or ("?", "?"))[1]
            if via is None:
                # the caller passed a value it read from a source itself
                source = call.get("source") or "user input"
                source, source_line, hops = self._follow_source(source, call["line"], 4)
                hops = list(reversed(hops)) + [caller_name]
                return {
                    "source": source,
                    "source_line": source_line,
                    "hops": hops,
                    "file": display,
                }
            caller_function = self._function_in(display, caller_name)
            if caller_function is None:
                continue
            sub = self._resolve_param(caller_function, via, seen)
            if sub:
                return {
                    "source": sub["source"],
                    "source_line": sub["source_line"],
                    "hops": list(sub["hops"]) + [function.name],
                    "file": sub["file"],
                }
        return None

    def _follow_source(self, source, source_line, depth):
        # type: (str, Optional[int], int) -> Tuple[str, Optional[int], List[str]]
        """If ``source`` names a helper that returns user input, follow it to the real read."""
        hops = []
        current = source
        while depth > 0 and current and "." not in current:
            best = None
            for display, function in self._by_name.get(current, ()):
                if function.return_sources:
                    real_line = min(function.return_sources)
                    best = (function.return_sources[real_line], real_line)
                    break
            if not best:
                break
            hops.append(current)
            current, source_line = best
            depth -= 1
        return current, source_line, hops

    def _hit(self, source, source_line, hops, sink_name, sink_label, sink_line, source_file):
        # type: (str, Optional[int], Sequence[str], str, str, int, Optional[str]) -> Dict[str, object]
        hops = hops[:MAX_HOPS]
        prefix = "%s (line %s" % (source, source_line or "?")
        if source_file:
            prefix += ", %s" % source_file
        prefix += ")"
        hops_text = " -> ".join("%s()" % hop for hop in hops)
        return {
            "sink": sink_label,
            "sink_function": sink_name,
            "sink_line": sink_line,
            "source": source,
            "source_line": source_line,
            "chain": "%s -> %s -> %s (line %d)" % (prefix, hops_text, sink_name, sink_line),
        }

    def _functions_for(self, key):
        # type: (str) -> List[_Function]
        candidates = self.files.get(key)
        if candidates is None:
            for stored, functions in self.files.items():
                if stored.endswith(key) or key.endswith(stored):
                    candidates = functions
                    break
        return candidates or []

    def _function_in(self, display, name):
        # type: (str, str) -> Optional[_Function]
        for function in self._functions_for(display):
            if function.name == name:
                return function
        for stored_display, function in self._by_name.get(name, ()):
            if stored_display == display:
                return function
        return None

    def _pick_target(self, name, prefer_file=None):
        # type: (str, Optional[str]) -> Optional[_Function]
        entries = self._by_name.get(name)
        if not entries:
            return None
        for display, function in entries:
            if display == prefer_file:
                return function
        return entries[0][1]

    def _best_source(self, function):
        # type: (_Function) -> Tuple[str, Optional[int]]
        if function.direct_sources:
            line = min(function.direct_sources)
            return function.direct_sources[line], line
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

    trees = []
    for path in _iter_python(root, excludes):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                tree = ast.parse(handle.read())
        except (OSError, SyntaxError) as error:
            index.errors.append("%s: %s" % (path, error))
            continue
        index.parsed += 1
        display = _norm(os.path.relpath(path, base)) if os.path.isdir(base) else os.path.basename(path)
        trees.append((display, path, tree))

    sources_by_call = frozenset()  # type: frozenset
    passthrough = {}               # type: Dict[str, frozenset]

    for _pass in range(MAX_PASSES):
        index.files = {}
        index.call_sites = []
        for display, path, tree in trees:
            functions = []
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                params = [a.arg for a in node.args.args]
                function = _Function(node.name, display, params)

                # which parameters reach a sink (assume each one tainted in turn)
                for position, param in enumerate(params):
                    walker = _Walker({param}, sources_by_call, passthrough)
                    walker.visit(node)
                    function.param_sinks[position] = _with_aliases(walker, walker.sink_lines)
                    function.param_assigned[position] = dict(walker.assigned)
                    function.param_call_assigns[position] = dict(walker.call_assigns)
                    function.param_return_lines[position] = dict(walker.return_lines)
                    for call in walker.calls:
                        call["via"] = position
                        call["caller"] = (display, function.name)
                        function.param_calls.setdefault(position, []).append(call)
                        index.call_sites.append((display, call))
                    if walker.return_tainted:
                        function.param_return_taint[position] = True
                    function.returned_names |= walker.returned_names

                # what the function itself reads from a source, and which calls it makes
                walker = _Walker(set(), sources_by_call, passthrough)
                walker.visit(node)
                function.direct_sinks = _with_aliases(walker, walker.sink_lines)
                function.direct_sources = dict(walker.source_lines)
                function.direct_assigned = dict(walker.assigned)
                function.direct_call_assigns = dict(walker.call_assigns)
                function.direct_return_lines = dict(walker.return_lines)
                for call in walker.calls:
                    call["via"] = None
                    call["caller"] = (display, function.name)
                    function.direct_calls.append(call)
                    index.call_sites.append((display, call))
                function.return_sources = dict(walker.return_sources)

                functions.append(function)
            index.files[display] = functions
            index.files[_norm(path)] = functions
            if callable(progress):
                progress(path)

        by_name = {}
        seen_ids = set()
        for _key, functions in index.files.items():
            for function in functions:
                if id(function) in seen_ids:
                    continue
                seen_ids.add(id(function))
                by_name.setdefault(function.name, []).append((function.file, function))
        index._by_name = by_name

        new_sources = set(
            function.name
            for entries in by_name.values()
            for _display, function in entries
            if function.return_sources
        )
        new_passthrough = {}
        passthrough_seen = set()
        for _key, functions in index.files.items():
            for function in functions:
                if id(function) in passthrough_seen:
                    continue
                passthrough_seen.add(id(function))
                for position, tainted in function.param_return_taint.items():
                    if tainted:
                        new_passthrough.setdefault(function.name, set()).add(position)
        new_passthrough = {name: frozenset(spots) for name, spots in new_passthrough.items()}

        if new_sources == set(sources_by_call) and new_passthrough == passthrough:
            break
        sources_by_call = frozenset(new_sources)
        passthrough = new_passthrough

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