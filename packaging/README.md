# Building the macOS app

Three ways to run GenSQL Defense on a MacBook, from quickest to most polished.

## 1. From source (10 seconds, no build)

```bash
cd GenSQL
python3 gensql_gui.py
```

Needs Python 3.9+ with tkinter. The python.org installer includes it; with
Homebrew, add it: `brew install python-tk@3.12`.

## 2. As a .app and a .dmg (one command)

```bash
cd GenSQL
bash packaging/build_macos.sh
```

That script:

1. installs PyInstaller into your Python,
2. builds `dist/GenSQL Defense.app` (bundles Python, Tk and the `defense`
   package, so the Mac it runs on needs nothing installed),
3. wraps it in `dist/GenSQL-Defense-1.1.0.dmg`.

Install: open the `.dmg`, drag **GenSQL Defense** into **Applications**.

### First launch

The app is not signed or notarised (that needs a paid Apple Developer
account), so macOS will refuse the first double-click. Either:

- right-click the app → **Open** → **Open**, or
- `xattr -dr com.apple.quarantine "/Applications/GenSQL Defense.app"`

### Universal binary

Built on an Apple Silicon Mac, the app runs natively on arm64. For one app that
runs on both architectures, add `--target-arch universal2` to the PyInstaller
command in the script (needs a universal2 Python, e.g. the python.org build).

### Icon

Drop a `icon.icns` in this folder before running the script and it is used
automatically. To make one from a PNG:

```bash
mkdir icon.iconset
sips -z 512 512 logo.png --out icon.iconset/icon_512x512.png
iconutil -c icns icon.iconset -o packaging/icon.icns
```

## 3. Notarised build (for distribution)

Requires an Apple Developer ID certificate and an app-specific password:

```bash
codesign --deep --force --options runtime --sign "Developer ID Application: Your Name (TEAMID)" "dist/GenSQL Defense.app"
xcrun notarytool submit "dist/GenSQL-Defense-1.1.0.dmg" --apple-id you@example.com --team-id TEAMID --password app-specific-password --wait
xcrun stapler staple "dist/GenSQL-Defense-1.1.0.dmg"
```

## Troubleshooting

| Symptom | Cause |
|---------|-------|
| `ModuleNotFoundError: desktop` when launching | run from the repo root, or use the launcher `gensql_gui.py`, which sets the path |
| App opens then closes instantly | build it with `--windowed` (the script does); check `Console.app` for the crash |
| "python3 has no tkinter" | install the python.org build, or `brew install python-tk@3.12` |
| Gatekeeper: "cannot be opened because the developer cannot be verified" | right-click → Open, or the `xattr` command above |
| Blank window on a Retina screen | already handled (`NSHighResolutionCapable`); update to the current script |
