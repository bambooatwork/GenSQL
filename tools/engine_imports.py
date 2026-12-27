#!/usr/bin/env python
"""Standard-library modules the attack engine uses, one per line.

The packaged app runs the engine with the Python inside its own binary, so
those modules have to be in the bundle. PyInstaller cannot see dynamic imports
(six.moves and friends), so the list comes from importing every engine module
and keeping what belongs to the standard library.
"""

import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE_DIRS = ("lib", "plugins", "extra", "thirdparty", "tamper")
SKIP_DIRS = {"__pycache__", "tests", ".git", "build", "dist", "doc", "desktop", "defense"}


def _module_name(path):
    # type: (str) -> str
    name = os.path.relpath(path, ROOT)
    if os.path.basename(name) == "__init__.py":
        name = os.path.dirname(name)
    else:
        name = name[:-3]
    return name.replace(os.sep, ".")


def _sources():
    for name in ("gensql.py", "gensql_core.py"):
        path = os.path.join(ROOT, name)
        if os.path.isfile(path):
            yield path
    for folder in ENGINE_DIRS:
        top = os.path.join(ROOT, folder)
        if not os.path.isdir(top):
            continue
        for base, dirs, files in os.walk(top):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
            for filename in sorted(files):
                if filename.endswith(".py"):
                    yield os.path.join(base, filename)


def _stdlib_set():
    # type: () -> set
    if hasattr(sys, "stdlib_module_names"):
        return set(sys.stdlib_module_names)
    import sysconfig

    standard = sysconfig.get_paths().get("stdlib")
    names = set(sys.builtin_module_names)
    if standard and os.path.isdir(standard):
        for entry in os.listdir(standard):
            if entry.endswith(".py"):
                names.add(entry[:-3])
            elif os.path.isfile(os.path.join(standard, entry, "__init__.py")):
                names.add(entry)
    return names


def _walk_imports():
    # type: () -> None
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    sink = open(os.devnull, "w")
    saved = (sys.stdout, sys.stderr)
    sys.stdout = sys.stderr = sink
    try:
        for path in _sources():
            try:
                __import__(_module_name(path))
            except BaseException:  # noqa: BLE001 - optional dependencies (drivers, psutil)
                continue
    finally:
        sys.stdout, sys.stderr = saved
        sink.close()


def _names_from_source():
    # type: () -> set
    names = set()
    for path in _sources():
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                tree = ast.parse(handle.read())
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules = [node.module]
            else:
                continue
            for module in modules:
                names.add(module)
                parts = module.split(".")
                for index in range(1, len(parts)):
                    names.add(".".join(parts[:index]))
    return names


def imports():
    # type: () -> list
    """The standard-library modules the engine needs, sorted and deduplicated."""
    _walk_imports()
    standard = _stdlib_set()
    found = set()
    for name in list(sys.modules):
        top = name.split(".")[0]
        if top in standard and not name.startswith(("lib", "plugins", "thirdparty", "extra", "tamper")):
            found.add(name)
    for name in _names_from_source():
        if name.split(".")[0] in standard:
            found.add(name)
    return sorted(found)


def main():
    for name in imports():
        print(name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
