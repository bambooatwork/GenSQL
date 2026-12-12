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

NO_DISPLAY = """tkinter is installed, but there is no display to draw the window on.

  On a server or over SSH there is no screen; use the command line:
      python gensql.py
  On macOS or Windows, run this from a desktop session.
  Under WSL, run it inside an X server (for example VcXsrv).

The window said: %s
"""


def main():
    try:
        import tkinter
    except Exception:
        sys.stderr.write(MISSING_TK)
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
