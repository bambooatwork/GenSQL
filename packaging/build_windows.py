#!/usr/bin/env python
"""Build the GenSQL Defense app for Windows.

    python packaging\\build_windows.py

Produces dist\\GenSQL Defense\\GenSQL Defense.exe - a windowed application with
Python, Tk and the defense package inside it, so the PC it runs on needs
nothing installed.

Optional: pass --onefile for a single .exe (slower to start, simpler to copy).
"""

import argparse
import os
import shutil
import subprocess
import sys

APP_NAME = "GenSQL Defense"
BUNDLE_ID = "com.bambooatwork.gensql.defense"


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


def build_command(root, onefile=False):
    # type: (str, bool) -> list
    """The PyInstaller invocation, kept separate so it can be checked."""
    command = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--name", APP_NAME,
        "--windowed",
        "--collect-submodules", "defense",
        "--hidden-import", "defense.secrets",
        "--hidden-import", "defense.scanner",
        "--hidden-import", "defense.outputs",
        "--hidden-import", "defense.webcheck",
        "--hidden-import", "defense.autofix",
        "--hidden-import", "defense.taint",
    ]
    icon = os.path.join(root, "packaging", "icon.ico")
    if os.path.isfile(icon):
        command += ["--icon", icon]
    if onefile:
        command.append("--onefile")
    command.append(os.path.join(root, "gensql_gui.py"))
    return command


def main(argv=None):
    # type: (list) -> int
    parser = argparse.ArgumentParser(description="Build the Windows app for %s" % APP_NAME)
    parser.add_argument("--onefile", action="store_true", help="pack everything into a single .exe")
    parser.add_argument("--skip-install", action="store_true", help="do not run pip install")
    args = parser.parse_args(argv)

    if os.name != "nt":
        print("error: this builds a Windows app and must run on Windows.", file=sys.stderr)
        print("       On macOS use packaging/build_macos.sh; on Linux run:", file=sys.stderr)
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
