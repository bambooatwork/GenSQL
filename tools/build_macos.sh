#!/usr/bin/env bash
#
# Build "GenSQL Defense.app" and a .dmg on macOS.
#
#   bash tools/build_macos.sh
#
# Output: dist/GenSQL-Defense-<version>.dmg
#
# Requirements: macOS 11+, Xcode command line tools (hdiutil is part of the OS),
# and a Python 3 with a current Tk (8.6 or newer). Apple's Tk 8.5 no longer
# opens a window on macOS 14 and later, so a system Python 3.9 is not enough:
#   brew install python-tk
# or install Python 3 from https://www.python.org/downloads/

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

APP_NAME="GenSQL Defense"
BUNDLE_ID="com.bambooatwork.gensql.defense"
ENGINE_ITEMS=(gensql.py gensql_core.py gensql.conf lib plugins data tamper extra thirdparty)

choose_python() {
  # The first Python 3 whose Tk is 8.6 or newer.
  local candidates=()
  if [[ -n "${GENSQL_PYTHON:-}" ]]; then candidates+=("$GENSQL_PYTHON"); fi
  local version base
  for base in /opt/homebrew/bin /usr/local/bin; do
    for version in 3.15 3.14 3.13 3.12 3.11 3.10 3.9; do
      candidates+=("$base/python$version")
    done
    candidates+=("$base/python3")
  done
  for version in 3.15 3.14 3.13 3.12 3.11 3.10 3.9 Current; do
    candidates+=("/Library/Frameworks/Python.framework/Versions/$version/bin/python3")
  done
  if command -v python3 >/dev/null 2>&1; then candidates+=("$(command -v python3)"); fi
  local candidate
  for candidate in "${candidates[@]}"; do
    if [[ -x "$candidate" ]] && "$candidate" -c 'import sys, tkinter; sys.exit(0 if tkinter.TkVersion >= 8.6 else 1)' >/dev/null 2>&1; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

# ── checks ───────────────────────────────────────────────────────────────────
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script builds a macOS app and must run on macOS." >&2
  echo "       On Linux or Windows, run the app from source: python3 gensql_gui.py" >&2
  exit 1
fi

if ! command -v hdiutil >/dev/null 2>&1; then
  echo "error: hdiutil not found (it ships with macOS)." >&2
  exit 1
fi

if ! PYTHON="$(choose_python)"; then
  echo "error: no Python 3 with a current Tk (8.6 or newer) was found." >&2
  echo "       Apple's Tk 8.5 no longer opens a window on macOS 14 and later." >&2
  echo "       Install one with 'brew install python-tk' or the python.org installer." >&2
  exit 1
fi

echo "==> python: $PYTHON ($("$PYTHON" -c 'import sys, tkinter; print("Python %d.%d, Tk %s" % (sys.version_info[0], sys.version_info[1], tkinter.TkVersion))'))"
VERSION="$("$PYTHON" -c 'import re,sys;print(re.search(r"__version__ = \"([^\"]+)\"", open("desktop/__init__.py").read()).group(1))')"
DMG="dist/GenSQL-Defense-${VERSION}.dmg"

# ── build environment ────────────────────────────────────────────────────────
echo "==> cleaning previous output"
rm -rf build dist "${APP_NAME}.spec"
mkdir -p build
VENV="build/pyinstaller-venv"
export PIP_CACHE_DIR="$ROOT/build/pip-cache"
export PYINSTALLER_CONFIG_DIR="$ROOT/build/pyinstaller"

echo "==> installing PyInstaller in $VENV"
"$PYTHON" -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade pip >/dev/null
"$VENV/bin/python" -m pip install --upgrade pyinstaller

# ── build ────────────────────────────────────────────────────────────────────
echo "==> building ${APP_NAME}.app (version ${VERSION})"
ARGS=(
  --noconfirm
  --clean
  --windowed
  --name "${APP_NAME}"
  --specpath "$ROOT/build"
  --osx-bundle-identifier "${BUNDLE_ID}"
  --collect-submodules defense
  --collect-submodules lib
  --collect-submodules plugins
  --collect-submodules extra
  --collect-submodules thirdparty
  --hidden-import defense.secrets
  --hidden-import defense.scanner
  --hidden-import defense.outputs
  --hidden-import defense.webcheck
)

# The engine runs with the Python inside the bundle, so every standard-library
# module it imports (including dynamic six.moves ones) has to be bundled too.
IMPORTS="$ROOT/build/engine-imports.txt"
"$VENV/bin/python" tools/engine_imports.py > "$IMPORTS"
while IFS= read -r module; do
  if [[ -n "$module" ]]; then ARGS+=(--hidden-import "$module"); fi
done < "$IMPORTS"
if grep -qx "html.parser" "$IMPORTS"; then
  echo "    engine imports: $(wc -l < "$IMPORTS" | tr -d ' ') modules"
else
  echo "error: tools/engine_imports.py did not list the engine's imports" >&2
  exit 1
fi

if [[ -f "tools/icon.icns" ]]; then
  ARGS+=(--icon "tools/icon.icns")
fi
"$VENV/bin/python" -m PyInstaller "${ARGS[@]}" gensql_gui.py

# ── attack engine ────────────────────────────────────────────────────────────
# The Attack tab asks this bundle's own binary to run the engine (--engine),
# so the engine files sit next to the executable.
echo "==> adding the attack engine"
ENGINE_DEST="dist/${APP_NAME}.app/Contents/MacOS"
for item in "${ENGINE_ITEMS[@]}"; do
  if [[ -e "$item" ]]; then
    rm -rf "$ENGINE_DEST/$item"
    cp -R "$item" "$ENGINE_DEST/"
  fi
done
find "$ENGINE_DEST" -type d -name "__pycache__" -prune -exec rm -rf {} + 2>/dev/null || true
if "$ENGINE_DEST/${APP_NAME}" --engine --version >/dev/null 2>&1; then
  echo "    engine ok"
else
  echo "error: the engine did not start from the bundle" >&2
  exit 1
fi

# Adding the engine files invalidates the build signature; sign ad hoc again.
xattr -cr "dist/${APP_NAME}.app" >/dev/null 2>&1 || true
if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --deep --sign - "dist/${APP_NAME}.app" >/dev/null 2>&1; then
    echo "warning: the ad-hoc signature did not refresh (the app still runs from this Mac)" >&2
  fi
fi

PLIST="dist/${APP_NAME}.app/Contents/Info.plist"
if [[ -f "$PLIST" ]]; then
  /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString ${VERSION}" "$PLIST" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Set :CFBundleVersion ${VERSION}" "$PLIST" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Set :NSHighResolutionCapable true" "$PLIST" 2>/dev/null || true
  /usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion 11.0" "$PLIST" 2>/dev/null || true
fi

# ── disk image ───────────────────────────────────────────────────────────────
echo "==> building the disk image"
mkdir -p dist
rm -f "$DMG"
hdiutil create \
  -volname "${APP_NAME}" \
  -srcfolder "dist/${APP_NAME}.app" \
  -ov -format UDZO \
  "$DMG"

echo
echo "Done."
echo "  app: $ROOT/dist/${APP_NAME}.app"
echo "  dmg: $ROOT/${DMG}"
echo
echo "Install: open the .dmg, drag ${APP_NAME} into Applications."
echo "First launch: right-click the app and choose Open (it is not notarised),"
echo "or run: xattr -dr com.apple.quarantine \"/Applications/${APP_NAME}.app\""
