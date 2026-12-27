"""Design tokens for the desktop window: colour, type, motion, theme storage.

Pure Python (no tkinter), so every helper here is testable without a display.
"""

import json
import os
import sys

# ── motion ──────────────────────────────────────────────────────────────────
FAST = 110
MEDIUM = 190
SLOW = 280
THEME_FADE = 220
FRAME_MS = 16


def clamp(value, low=0.0, high=1.0):
    return low if value < low else high if value > high else value


def ease_out_cubic(amount):
    amount = clamp(amount)
    return 1.0 - (1.0 - amount) ** 3


def ease_in_out_cubic(amount):
    amount = clamp(amount)
    if amount < 0.5:
        return 4.0 * amount * amount * amount
    return 1.0 - (-2.0 * amount + 2.0) ** 3 / 2.0


def ease_out_quint(amount):
    amount = clamp(amount)
    return 1.0 - (1.0 - amount) ** 5


# ── colour maths ────────────────────────────────────────────────────────────
def is_hex(value):
    if not isinstance(value, str) or not value.startswith("#") or len(value) != 7:
        return False
    try:
        int(value[1:], 16)
    except ValueError:
        return False
    return True


def parse_hex(value):
    value = value.lstrip("#")
    if len(value) == 3:
        value = "".join(character * 2 for character in value)
    return tuple(int(value[index:index + 2], 16) for index in (0, 2, 4))


def to_hex(rgb):
    return "#%02x%02x%02x" % tuple(max(0, min(255, int(round(channel)))) for channel in rgb)


def blend(first, second, amount):
    """Mix two hex colours. amount 0 gives first, 1 gives second."""
    if not (is_hex(first) and is_hex(second)):
        return second if amount >= 1.0 else first
    amount = clamp(amount)
    a = parse_hex(first)
    b = parse_hex(second)
    return to_hex(tuple(x + (y - x) * amount for x, y in zip(a, b)))


def lighten(colour, amount):
    return blend(colour, "#ffffff", amount)


def darken(colour, amount):
    return blend(colour, "#000000", amount)


def relative_luminance(colour):
    def channel(value):
        value = value / 255.0
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4

    red, green, blue = parse_hex(colour)
    return 0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)


def contrast(first, second):
    high, low = sorted((relative_luminance(first), relative_luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def is_dark(colour):
    return relative_luminance(colour) < 0.35


def on_colour(background):
    """White or near-black text, whichever reads better on a background."""
    return "#ffffff" if contrast(background, "#ffffff") >= contrast(background, "#0b1220") else "#0b1220"


def button_fill(accent):
    """A fill that keeps white text readable even when the accent is bright."""
    if contrast(accent, "#ffffff") >= 3.1:
        return accent
    return darken(accent, 0.30)


def button_hover(fill, dark_theme):
    return lighten(fill, 0.12) if dark_theme else darken(fill, 0.10)


def button_press(fill, dark_theme):
    return lighten(fill, 0.04) if dark_theme else darken(fill, 0.20)


def blend_palette(first, second, amount):
    """Blend two palettes (hex colours, nested dicts and lists included)."""
    if amount <= 0.0:
        return _copy(first)
    if amount >= 1.0:
        return _copy(second)
    return _blend_value(first, second, amount)


def _copy(value):
    if isinstance(value, dict):
        return {key: _copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy(item) for item in value]
    return value


def _blend_value(first, second, amount):
    if isinstance(first, dict) and isinstance(second, dict):
        keys = set(first) | set(second)
        return {
            key: _blend_value(first.get(key, second.get(key)), second.get(key, first.get(key)), amount)
            for key in keys
        }
    if isinstance(first, list) and isinstance(second, list) and len(first) == len(second):
        return [_blend_value(a, b, amount) for a, b in zip(first, second)]
    if is_hex(first) and is_hex(second):
        return blend(first, second, amount)
    return second


# ── palettes ────────────────────────────────────────────────────────────────
LIGHT = {
    "bg": "#f2f5fa",
    "surface": "#ffffff",
    "surface_alt": "#f6f8fc",
    "surface_hi": "#eaf0f9",
    "surface_press": "#dde6f4",
    "border": "#e1e7f1",
    "border_strong": "#c7d2e3",
    "fg": "#0f1b2d",
    "fg_muted": "#5a6980",
    "fg_faint": "#8a97aa",
    "field": "#ffffff",
    "field_border": "#c7d2e3",
    "track": "#d7e0ec",
    "log_bg": "#0b1322",
    "log_fg": "#d6e0ef",
    "accent": "#2563eb",
    "accent_soft": "#e7effe",
    "accent_text": "#1d4ed8",
    "attack": "#d61f1f",
    "attack_soft": "#fdecec",
    "attack_border": "#f4c7c7",
    "attack_text": "#b91c1c",
    "success": "#0a7f45",
    "warning": "#b45309",
    "danger": "#dc2626",
    "info": "#2563eb",
    "chip": "#edf1f8",
    "sel": "#e7effe",
    "shadow": "#dbe2ee",
    "grades": {
        "A+": "#0a7f45", "A": "#15803d", "B": "#4d7c0f", "C": "#b45309",
        "D": "#c2410c", "E": "#dc2626", "F": "#b91c1c",
    },
    "severities": {
        "CRITICAL": "#9333ea", "HIGH": "#dc2626", "MEDIUM": "#b45309",
        "LOW": "#2563eb", "INFO": "#5a6980",
    },
}

DARK = {
    "bg": "#0a0e14",
    "surface": "#121923",
    "surface_alt": "#0e141d",
    "surface_hi": "#1b2432",
    "surface_press": "#232f41",
    "border": "#222e3e",
    "border_strong": "#33445a",
    "fg": "#e8eef7",
    "fg_muted": "#93a3b8",
    "fg_faint": "#64748b",
    "field": "#0d131c",
    "field_border": "#2c3b4e",
    "track": "#2b3a4d",
    "log_bg": "#060a10",
    "log_fg": "#d2ddec",
    "accent": "#60a5fa",
    "accent_soft": "#15243a",
    "accent_text": "#93c5fd",
    "attack": "#f87171",
    "attack_soft": "#321a1f",
    "attack_border": "#5a2a30",
    "attack_text": "#fca5a5",
    "success": "#4ade80",
    "warning": "#fbbf24",
    "danger": "#f87171",
    "info": "#60a5fa",
    "chip": "#18212e",
    "sel": "#1a2637",
    "shadow": "#05080d",
    "grades": {
        "A+": "#4ade80", "A": "#34d399", "B": "#a3e635", "C": "#fbbf24",
        "D": "#fb923c", "E": "#f87171", "F": "#ef4444",
    },
    "severities": {
        "CRITICAL": "#c084fc", "HIGH": "#f87171", "MEDIUM": "#fbbf24",
        "LOW": "#60a5fa", "INFO": "#93a3b8",
    },
}

PALETTES = {"light": LIGHT, "dark": DARK}

# Console colours sit on the always-dark log background in both themes.
CONSOLE_TAGS = {
    "info": "#d2ddec",
    "success": "#7ee2a8",
    "warn": "#f6c177",
    "error": "#ff8a80",
    "command": "#8ab4f8",
    "muted": "#7c8da6",
}


def palette_for(theme_name):
    return PALETTES["dark" if theme_name == "dark" else "light"]


def accents_for(palette):
    return {"defense": palette["accent"], "attack": palette["attack"]}


# ── theme detection and the saved preference ────────────────────────────────
PREFERENCES = ("system", "light", "dark")
PREFERENCE_LABELS = {"system": "System", "light": "Light", "dark": "Dark"}
PREFERENCE_GLYPHS = {"system": "\u25d0", "light": "\u2600", "dark": "\u263e"}


def detect_system_theme():
    """Follow the desktop: dark on macOS dark mode, Windows dark apps, dark GTK."""
    try:
        if sys.platform == "darwin":
            import subprocess

            result = subprocess.run(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                capture_output=True, text=True, timeout=3,
            )
            return "dark" if "dark" in result.stdout.lower() else "light"
        if os.name == "nt":
            import winreg

            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            )
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return "light" if value else "dark"
    except Exception:  # noqa: BLE001 - fall back to a sensible default
        pass
    if "dark" in os.environ.get("GTK_THEME", "").lower():
        return "dark"
    return "light"


def resolve_theme(preference, detected=None):
    if preference == "light":
        return "light"
    if preference == "dark":
        return "dark"
    return detected if detected in ("light", "dark") else detect_system_theme()


def preference_path():
    if sys.platform == "darwin":
        base = os.path.join(os.path.expanduser("~"), "Library", "Application Support")
    elif os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "GenSQL", "ui.json")


def load_preference(path=None):
    target = path or preference_path()
    try:
        with open(target, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        value = data.get("theme") if isinstance(data, dict) else None
        return value if value in PREFERENCES else "system"
    except Exception:  # noqa: BLE001 - no saved preference is not an error
        return "system"


def save_preference(value, path=None):
    if value not in PREFERENCES:
        return False
    target = path or preference_path()
    try:
        folder = os.path.dirname(target)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump({"theme": value}, handle)
        return True
    except Exception:  # noqa: BLE001 - a read-only home must not stop the app
        return False


# ── type ────────────────────────────────────────────────────────────────────
UI_CANDIDATES = (
    "SF Pro Text", "Helvetica Neue", "Helvetica", "Segoe UI Variable Text",
    "Segoe UI", "Inter", "Ubuntu", "Cantarell", "DejaVu Sans", "Arial",
)
DISPLAY_CANDIDATES = (
    "SF Pro Display", "Helvetica Neue", "Helvetica", "Segoe UI Semibold",
    "Segoe UI", "DejaVu Sans", "Arial",
)
MONO_CANDIDATES = (
    "SF Mono", "Menlo", "Consolas", "DejaVu Sans Mono", "Liberation Mono", "Courier New",
)


def _pick(available, candidates, fallback):
    lookup = {name.lower(): name for name in available}
    for candidate in candidates:
        if candidate.lower() in lookup:
            return lookup[candidate.lower()]
    return fallback


def make_fonts(root):
    """Named font tuples, using the nicest family the machine actually has."""
    try:
        from tkinter import font as tkfont

        available = set(tkfont.families(root))
        default = tkfont.nametofont("TkDefaultFont").actual("family")
    except Exception:  # noqa: BLE001 - fonts are cosmetic, never fatal
        available, default = set(), "Helvetica"
    ui = _pick(available, UI_CANDIDATES, default or "Helvetica")
    display = _pick(available, DISPLAY_CANDIDATES, ui)
    mono = _pick(available, MONO_CANDIDATES, "Courier")
    return {
        "brand": (display, 23, "bold"),
        "subtitle": (ui, 12),
        "tab": (ui, 14, "bold"),
        "eyebrow": (ui, 10, "bold"),
        "nav": (ui, 13),
        "nav_active": (ui, 13, "bold"),
        "body": (ui, 13),
        "body_bold": (ui, 13, "bold"),
        "title": (display, 15, "bold"),
        "small": (ui, 11),
        "small_bold": (ui, 11, "bold"),
        "tiny": (ui, 10, "bold"),
        "field": (ui, 13),
        "button": (ui, 13, "bold"),
        "button_small": (ui, 12, "bold"),
        "chip_title": (ui, 9, "bold"),
        "chip_value": (ui, 11),
        "grade": (display, 18, "bold"),
        "mono": (mono, 11),
        "mono_small": (mono, 10),
        "console": (mono, 11),
        "text": (ui, 12),
    }
