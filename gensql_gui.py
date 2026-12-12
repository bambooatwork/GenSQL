#!/usr/bin/env python3
"""Launches the desktop app."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

MISSING_TK = """This Python has no tkinter, so the window cannot open.

  macOS      brew install python-tk   (or use the python.org installer)
  Windows    re-run the python.org installer and tick "tcl/tk and IDLE"
  Debian     sudo apt install python3-tk

The command line works without it:  python gensql.py
"""


def main():
    try:
        import tkinter  # noqa: F401
    except Exception:
        sys.stderr.write(MISSING_TK)
        return 2

    try:
        from desktop.app import main as run
    except Exception as error:
        sys.stderr.write("error: could not start the window (%s: %s)\n"
                         % (type(error).__name__, error))
        return 2

    return run()


if __name__ == "__main__":
    sys.exit(main())
