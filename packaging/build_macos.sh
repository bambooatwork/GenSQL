#!/usr/bin/env bash
#
# Build "GenSQL Defense.app" and a .dmg on macOS.
#
#   bash packaging/build_macos.sh
#
# Output: dist/GenSQL-Defense-<version>.dmg
#
# Requirements: macOS 11+, Xcode command line tools (hdiutil is part of the OS),
# Python 3.9+ from python.org or Homebrew (needs tkinter, which python.org
# builds include). Nothing else.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

APP_NAME="GenSQL Defense"
BUNDLE_ID="com.bambooatwork.gensql.defense"
VERSION="$(python3 -c 'import re,sys;print(re.search(r"__version__ = \"([^\"]+)\"", open("desktop/__init__.py").read()).group(1))')"
DMG="dist/GenSQL-Defense-${VERSION}.dmg"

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

if ! python3 -c "import tkinter" >/dev/null 2>&1; then
  echo "error: this python3 has no tkinter. Install the python.org build of" >&2
  echo "       Python 3 (it bundles Tk) or 'brew install python-tk@3.12'." >&2
  exit 1
fi

# ── dependencies ─────────────────────────────────────────────────────────────
echo "==> installing PyInstaller"
python3 -m pip install --upgrade pip >/dev/null
python3 -m pip install --upgrade pyinstaller

# ── build ────────────────────────────────────────────────────────────────────
echo "==> cleaning previous output"
rm -rf build dist "${APP_NAME}.spec"

ICON_ARGS=()
if [[ -f "packaging/icon.icns" ]]; then
  ICON_ARGS=(--icon "packaging/icon.icns")
fi

echo "==> building ${APP_NAME}.app (version ${VERSION})"
python3 -m PyInstaller \
  --noconfirm \
  --clean \
  --windowed \
  --name "${APP_NAME}" \
  --osx-bundle-identifier "${BUNDLE_ID}" \
  --collect-submodules defense \
  --hidden-import defense.secrets \
  --hidden-import defense.scanner \
  --hidden-import defense.outputs \
  --hidden-import defense.webcheck \
  "${ICON_ARGS[@]}" \
  gensql_gui.py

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
