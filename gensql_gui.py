#!/usr/bin/env python3
"""Launches the desktop app."""

import os
import platform
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Apple's Tk 8.5 no longer opens a window on macOS 14 and later (it hangs or
# paints a black window). A newer Tk draws normally.
MIN_TK_ON_MODERN_MACOS = 8.6
MODERN_MACOS = 14

MISSING_TK = """This Python has no tkinter, so the window cannot open.

  macOS      brew install python-tk   (or use the python.org installer)
  Windows    re-run the python.org installer and tick "tcl/tk and IDLE"
  Debian     sudo apt install python3-tk

The command line works without it:  python gensql.py
"""

OLD_TK = """This Python's Tk is %s, and Apple's Tk 8.5 no longer opens a window on this
macOS. Install a current Tk, then run the same command again:

  Homebrew      brew install python-tk
  python.org    https://www.python.org/downloads/

If a newer Python is already installed, run the window with it instead:
  /opt/homebrew/bin/python3 gensql_gui.py

The command line works without it:  python gensql.py
"""

NO_DISPLAY = """tkinter is installed, but there is no display to draw the window on.

  On a server or over SSH there is no screen; use the command line:
      python gensql.py
  On macOS or Windows, run this from a desktop session.
  Under WSL, run it inside an X server (for example VcXsrv).

The window said: %s
"""


def _macos_major():
    """The macOS major version (14 for Sonoma, 26, ...), or 0 when unknown."""
    try:
        return int(platform.mac_ver()[0].split(".")[0])
    except (ValueError, IndexError):
        return 0


def _candidates():
    """Interpreters that may carry a current Tk, best first."""
    found = []

    def add(path):
        if path and os.path.isfile(path) and os.access(path, os.X_OK) and path not in found:
            found.append(path)

    add(os.environ.get("GENSQL_GUI_PYTHON"))
    versions = ("3.15", "3.14", "3.13", "3.12", "3.11", "3.10", "3.9")
    for base in ("/opt/homebrew/bin", "/usr/local/bin"):
        for version in versions:
            add(os.path.join(base, "python" + version))
        add(os.path.join(base, "python3"))
    for version in versions:
        add("/Library/Frameworks/Python.framework/Versions/%s/bin/python3" % version)
    add("/Library/Frameworks/Python.framework/Versions/Current/bin/python3")
    for name in ("python3",) + tuple("python" + version for version in versions):
        add(shutil.which(name))
    return found


def _tk_version_of(python):
    """The Tk version that interpreter would use, without opening a window."""
    try:
        done = subprocess.run(
            [python, "-c", "import tkinter; print(tkinter.TkVersion)"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    try:
        return float(done.stdout.decode("utf-8", "replace").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


def working_python(current=None):
    """A Python on this Mac whose Tk can draw a window, or None."""
    current = os.path.realpath(current or sys.executable)
    for path in _candidates():
        if os.path.realpath(path) == current:
            continue
        version = _tk_version_of(path)
        if version is not None and version >= MIN_TK_ON_MODERN_MACOS:
            return path
    return None


def _run_engine(arguments):
    """Run the attack engine in this process (used by the packaged app)."""
    import runpy

    base = os.path.dirname(os.path.abspath(__file__))
    if getattr(sys, "frozen", False):
        base = os.path.dirname(os.path.abspath(sys.executable))
    engine = os.path.join(base, "gensql.py")
    if not os.path.isfile(engine):
        sys.stderr.write("error: the attack engine is missing (%s)\n" % engine)
        return 2
    if base not in sys.path:
        sys.path.insert(0, base)
    sys.argv = [engine] + list(arguments)
    try:
        runpy.run_path(engine, run_name="__main__")
    except SystemExit as stop:
        code = stop.code
        return code if isinstance(code, int) else (0 if code is None else 1)
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--engine":
        return _run_engine(sys.argv[2:])

    try:
        import tkinter
    except Exception:
        sys.stderr.write(MISSING_TK)
        return 2

    if (sys.platform == "darwin" and tkinter.TkVersion < MIN_TK_ON_MODERN_MACOS
            and _macos_major() >= MODERN_MACOS):
        replacement = working_python()
        if replacement:
            try:
                os.execv(replacement, [replacement, os.path.abspath(__file__)] + sys.argv[1:])
            except OSError as error:
                sys.stderr.write("error: could not switch to %s (%s)\n" % (replacement, error))
                return 2
        sys.stderr.write(OLD_TK % tkinter.TkVersion)
        return 2

    try:
        from desktop.app import main as run
    except Exception as error:
        sys.stderr.write("error: could not load the window (%s: %s)\n"
                         % (type(error).__name__, error))
        return 2

    try:
        return run()
    except tkinter.TclError as error:
        sys.stderr.write(NO_DISPLAY % error)
        return 2
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        sys.stderr.write("error: the window stopped (%s: %s)\n"
                         % (type(error).__name__, error))
        return 2


if __name__ == "__main__":
    sys.exit(main())
