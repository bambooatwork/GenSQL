#!/usr/bin/env python3
"""GenSQL Defense - desktop app launcher.

    python3 gensql_gui.py

On macOS you can also double-click ``GenSQL Defense.app`` after running
``packaging/build_macos.sh``.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from desktop.app import main  # noqa: E402 - path set up above

if __name__ == "__main__":
    main()
