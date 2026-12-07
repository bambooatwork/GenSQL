#!/usr/bin/env bash
#
# Update GenSQL on this Mac and open the app.
#
# Double-click this file in Finder (first time: right-click -> Open), or run:
#   bash tools/update.command
#
# It pulls the latest commits, installs nothing you do not already have, and
# launches the desktop app.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "GenSQL updater"
echo "  folder: $ROOT"
echo

if ! command -v git >/dev/null 2>&1; then
  echo "error: git is not installed. Install it with: xcode-select --install"
  read -r -p "Press Enter to close..."
  exit 1
fi

if [ ! -d .git ]; then
  echo "error: this folder is not a git clone."
  echo "       Clone it once with:"
  echo "       git clone https://github.com/bambooatwork/GenSQL.git ~/GenSQL"
  read -r -p "Press Enter to close..."
  exit 1
fi

echo "==> pulling the latest commits"
if ! git pull --ff-only; then
  echo
  echo "Could not fast-forward. You have local changes in this folder:"
  git status --short | head -20
  echo
  echo "Commit or stash them first, then run this again:"
  echo "  git stash && git pull && git stash pop"
  read -r -p "Press Enter to close..."
  exit 1
fi

PY="python3"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "error: python3 not found. Install it from https://www.python.org/downloads/"
  read -r -p "Press Enter to close..."
  exit 1
fi

echo
echo "==> checking the toolkit"
"$PY" -m defense version || {
  echo "error: the defense package did not load. Run: $PY -m pip install -e ."
  read -r -p "Press Enter to close..."
  exit 1
}

echo
echo "==> opening the app"
if "$PY" -c "import tkinter" >/dev/null 2>&1; then
  exec "$PY" gensql_gui.py
else
  echo "tkinter is missing from this python3, so the window cannot open."
  echo "Install the python.org build, or: brew install python-tk@3.12"
  echo "You can still use the command line:"
  echo "  $PY -m defense quick ."
  read -r -p "Press Enter to close..."
fi
