#!/usr/bin/env python3
"""Launches the desktop app."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from desktop.app import main  # noqa: E402 - path set up above

if __name__ == "__main__":
    main()
