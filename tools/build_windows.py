#!/usr/bin/env python
"""Builds the Windows exe with PyInstaller."""

import argparse
import os
import shutil
import subprocess
import sys

APP_NAME = "GenSQL Defense"
BUNDLE_ID = "com.bambooatwork.gensql.defense"
ENGINE_ITEMS = (
    "gensql.py", "gensql_core.py", "gensql.conf",
    "lib", "plugins", "data", "tamper", "extra", "thirdparty",
)


def project_root():
    # type: () -> str
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def app_version(root):
    # type: (str) -> str
    import re

    path = os.path.join(root, "desktop", "__init__.py")
    with open(path, "r", encoding="utf-8") as handle:
        match = re.search(r'__version__ = "([^"]+)"', handle.read())
    return match.group(1) if match else "0.0.0"


_ENGINE_IMPORTS = {}


def engine_imports(root):
    # type: (str) -> list
    """Standard-library modules the attack engine needs inside the bundle."""
    if root in _ENGINE_IMPORTS:
        return _ENGINE_IMPORTS[root]
    script = os.path.join(root, "tools", "engine_imports.py")
    names = []
    try:
        result = subprocess.run(
            [sys.executable, script], cwd=root, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=300,
        )
        if result.returncode == 0:
            names = [line.strip() for line in result.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
    except (OSError, subprocess.SubprocessError):
        names = []
    _ENGINE_IMPORTS[root] = names
    return names


def build_command(root, onefile=False):
    # type: (str, bool) -> list
    """The PyInstaller invocation, kept separate so it can be checked."""
    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--name", APP_NAME,
        "--windowed",
        "--collect-submodules", "defense",
        "--collect-submodules", "lib",
        "--collect-submodules", "plugins",
        "--collect-submodules", "extra",
        "--collect-submodules", "thirdparty",
        "--hidden-import", "defense.secrets",
        "--hidden-import", "defense.scanner",
        "--hidden-import", "defense.outputs",
        "--hidden-import", "defense.webcheck",
        "--hidden-import", "defense.autofix",
        "--hidden-import", "defense.taint",
    ]
    for name in engine_imports(root):
        command += ["--hidden-import", name]
    icon = os.path.join(root, "tools", "icon.ico")
    if os.path.isfile(icon):
        command += ["--icon", icon]
    if onefile:
        command.append("--onefile")
    command.append(os.path.join(root, "gensql_gui.py"))
    return command


def copy_engine(root, destination):
    # type: (str, str) -> list
    """Put the attack engine next to the window so the Attack tab works there."""
    copied = []
    for name in ENGINE_ITEMS:
        source = os.path.join(root, name)
        if not os.path.exists(source):
            continue
        target = os.path.join(destination, name)
        if os.path.isdir(source):
            shutil.copytree(source, target, dirs_exist_ok=True)
        else:
            shutil.copy2(source, target)
        copied.append(name)
    return copied


def main(argv=None):
    # type: (list) -> int
    parser = argparse.ArgumentParser(description="Build the Windows app for %s" % APP_NAME)
    parser.add_argument("--onefile", action="store_true", help="pack everything into a single .exe")
    parser.add_argument("--skip-install", action="store_true", help="do not run pip install")
    args = parser.parse_args(argv)

    if os.name != "nt":
        print("error: this builds a Windows app and must run on Windows.", file=sys.stderr)
        print("       On macOS use tools/build_macos.sh; on Linux run:", file=sys.stderr)
        print("       python3 gensql_gui.py", file=sys.stderr)
        return 1

    root = project_root()
    os.chdir(root)
    version = app_version(root)
    print("GenSQL Defense %s - building for Windows" % version)

    try:
        import tkinter  # noqa: F401
    except Exception:
        print("error: this Python has no tkinter, so the window cannot be built.", file=sys.stderr)
        print("       Re-run the python.org installer and tick 'tcl/tk and IDLE'.", file=sys.stderr)
        return 1

    if not args.skip_install:
        print("==> installing PyInstaller")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pip", "pyinstaller"])

    print("==> cleaning previous output")
    for folder in ("build", "dist"):
        shutil.rmtree(os.path.join(root, folder), ignore_errors=True)

    print("==> building")
    command = build_command(root, onefile=args.onefile)
    print("    " + " ".join(command))
    result = subprocess.call(command)
    if result != 0:
        print("error: PyInstaller failed (exit %d)" % result, file=sys.stderr)
        return result

    if args.onefile:
        target = os.path.join(root, "dist", "%s.exe" % APP_NAME)
    else:
        target = os.path.join(root, "dist", APP_NAME, "%s.exe" % APP_NAME)

    if not os.path.isfile(target):
        print("error: the build finished but %s is missing" % target, file=sys.stderr)
        return 2

    print("==> adding the attack engine")
    copied = copy_engine(root, os.path.dirname(target))
    if copied:
        print("    " + ", ".join(copied))
    else:
        print("    warning: the engine files were not found; the Attack tab needs the source folder",
              file=sys.stderr)

    print("")
    print("Done.")
    print("  app: %s" % target)
    print("")
    print("Run it, or copy the whole folder to another PC and run the .exe there.")
    if not args.onefile:
        print("To share it: right-click the folder -> Send to -> Compressed (zipped) folder.")
    print("SmartScreen may warn the first time: More info -> Run anyway.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
