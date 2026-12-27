# Building the desktop app

The window is one Tkinter app (`desktop/app.py`); it runs unchanged on macOS,
Windows and Linux, and follows the OS light/dark theme.

It has two tabs: Defense and Attack. The Attack tab runs the GenSQL engine
inside the app, so both tabs work in the packaged `.app` and `.exe` as well as
from the source folder.

| Platform | Run from source | Build a package |
|----------|-----------------|-----------------|
| macOS | `python3 gensql_gui.py` | `bash tools/build_macos.sh` → `.app` + `.dmg` |
| Windows | `python gensql_gui.py` | `python tools\build_windows.py` → `.exe` |
| Linux | `python3 gensql_gui.py` | `python3 -m PyInstaller --windowed gensql_gui.py` |

## macOS

Three ways to run GenSQL Defense on a MacBook, from quickest to most polished.

## 1. From source (10 seconds, no build)

```bash
cd GenSQL
python3 gensql_gui.py
```

Needs Python 3.9+ with tkinter. The python.org installer includes it; with
Homebrew, add it: `brew install python-tk`.

On macOS 14 and later, Apple's Tk 8.5 (the system Python 3.9) no longer opens a
window - it hangs or paints a black one. The launcher detects that and switches
to any other installed Python with a current Tk (Homebrew or python.org).

## 2. As a .app and a .dmg (one command)

```bash
cd GenSQL
bash tools/build_macos.sh
```

That script:

1. picks a Python whose Tk is 8.6 or newer,
2. installs PyInstaller in a build-only virtual environment,
3. builds `dist/GenSQL Defense.app` (bundles Python, Tk and the `defense`
   package, so the Mac it runs on needs nothing installed),
4. copies the attack engine next to the app executable so the Attack tab works,
5. wraps it in `dist/GenSQL-Defense-<version>.dmg`.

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
iconutil -c icns icon.iconset -o tools/icon.icns
```

## Windows

### Run from source

```bat
cd GenSQL
python gensql_gui.py
```

Needs Python 3.9+ with tkinter — the python.org installer includes it (tick
"tcl/tk and IDLE").

### Build the .exe

```bat
python tools\build_windows.py
```

Produces `dist\GenSQL Defense\GenSQL Defense.exe`, with Python, Tk and the
`defense` package inside it. Copy the whole folder to another PC and run the
exe there; nothing needs installing.

- `--onefile` packs everything into a single `.exe` (starts slower, simplest to
  share).
- Drop an `icon.ico` in this folder and it is used automatically.
- SmartScreen will warn on first run because the exe is unsigned: **More info →
  Run anyway**.

### Installer (optional)

With [Inno Setup](https://jrsoftware.org/isinfo.php) installed:

```bat
iscc tools\windows-installer.iss
```

## 3. Notarised build (for distribution)

Requires an Apple Developer ID certificate and an app-specific password:

```bash
codesign --deep --force --options runtime --sign "Developer ID Application: Your Name (TEAMID)" "dist/GenSQL Defense.app"
xcrun notarytool submit "dist/GenSQL-Defense-<version>.dmg" --apple-id you@example.com --team-id TEAMID --password app-specific-password --wait
xcrun stapler staple "dist/GenSQL-Defense-<version>.dmg"
```

## Troubleshooting

| Symptom | Cause |
|---------|-------|
| `ModuleNotFoundError: desktop` when launching | run from the repo root, or use the launcher `gensql_gui.py`, which sets the path |
| App opens then closes instantly | build it with `--windowed` (the script does); check `Console.app` for the crash |
| "python3 has no tkinter" | install the python.org build, or `brew install python-tk` |
| Black window or hangs on macOS 14+ | Apple's Tk 8.5; install `brew install python-tk` (or the python.org Python), the launcher then switches to it |
| Attack tab says the engine is missing | run from the source folder, or rebuild with `bash tools/build_macos.sh` / `python tools\build_windows.py` (which copy the engine into the bundle) |
| Gatekeeper: "cannot be opened because the developer cannot be verified" | right-click → Open, or the `xattr` command above |
| Blank window on a Retina screen | already handled (`NSHighResolutionCapable`); update to the current script |
| Windows: "python is not recognised" | re-run the python.org installer and tick "Add python.exe to PATH" |
| Windows: SmartScreen blocks the exe | More info → Run anyway (it is unsigned) |
| Windows: window opens behind the terminal | launched from `python.exe` rather than `pythonw.exe`; use the built exe |
