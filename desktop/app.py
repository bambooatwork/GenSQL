"""The window: defense checks and authorised testing in one app."""

import os
import queue
import subprocess
import sys
import threading
import time
import traceback

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from desktop import __version__ as VERSION
from desktop import attack, controller, theme, widgets
from desktop.attack import (
    DBMS_CHOICES,
    GOALS,
    LEVELS,
    RISKS,
    TECHNIQUES,
    AttackRequest,
)
from desktop.controller import (
    MODE_LABELS,
    MODES,
    PRESET_LABELS,
    PRESETS,
    SEVERITIES,
    ScanRequest,
    default_report_dir,
    preset_key,
)
from desktop.widgets import (
    BrandMark,
    Card,
    Chip,
    GradeBadge,
    Nav,
    PillButton,
    RoundedEntry,
    SegmentedTabs,
    Shimmer,
    Toast,
    Toggle,
)

APP_NAME = "GenSQL Defense"
SUBTITLE = "defense  \u00b7  authorised testing"
MONO_FONT = {"darwin": "Menlo", "win32": "Consolas"}.get(sys.platform, "DejaVu Sans Mono")
MOD = "\u2318" if sys.platform == "darwin" else "Ctrl+"
RUN_KEY = ("\u2318\u21b5" if sys.platform == "darwin" else "Ctrl+Enter")

# Kept for callers that imported the old tables.
COLORS = dict(theme.LIGHT["severities"])
GRADE_COLORS = dict(theme.LIGHT["grades"])
PALETTES = theme.PALETTES

HELP_TEXT = """How to use it

The window has two parts. Pick one at the top (or press Command/Control+1 or 2).

DEFENSE - for your own code and your own website
  1. Choose a check on the left. Quick scan is the one to start with.
  2. Point it at your project folder (Browse), or paste your own site's
     address for the website check.
  3. Press Run. The table fills in as findings arrive; click a row to read
     what the problem is and how to fix it.

ATTACK - only for systems you own or have written permission to test
  1. Choose a goal on the left, for example Quick check.
  2. Type the target address. Turn on the permission switch.
  3. Press Run. The console shows the live output. The table lists what the
     engine found: the parameter, the injection type, the database and more.

Look
  The button in the top-right corner switches between following the system,
  Light and Dark. The colour glides from blue on Defense to red on Attack.

Keys
  Command/Control+1, +2    Defense / Attack
  Command/Control+Enter    Run the current tab
  Command/Control+S        Save report or attack log
  Command/Control+Shift+T  Cycle System, Light, Dark
  F1                       This help

Nothing leaves your machine. The code checks only read files. The website
check sends three ordinary requests and one TLS handshake, with no attack
payloads. The attack engine sends test payloads to the one address you give
it, so use it only where you are allowed to do so.
"""

ABOUT_TEXT = (
    "%s %s\nbuilt by Jeevraj\n\n"
    "Two tools in one window.\n"
    "  Defense - source checks across injection, secrets, configuration,\n"
    "  cryptography, authentication and exposure, plus a passive site check\n"
    "  and a dependency audit.\n"
    "  Attack - the GenSQL engine: injection detection, database listing,\n"
    "  data extraction and WAF bypass, for systems you may test.\n\n"
    "Standard library only. Nothing is sent anywhere except the one target\n"
    "you ask it to look at."
)


class App(tk.Tk, widgets.Animated):
    def __init__(self):
        super().__init__()
        self._anim_init()
        self.title(APP_NAME)
        # Fit smaller laptop screens: a window taller than the screen cannot be used.
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        width = max(980, min(1320, screen_width - 80))
        height = max(660, min(880, screen_height - 120))
        self._window_size = (width, height)
        self.geometry("%dx%d" % self._window_size)
        self.minsize(min(1180, width), min(760, height))

        # themed-widget registries
        self._themed = []
        self._theme_cards = []
        self._theme_custom = []
        self._accent_custom = []
        self._accent_widgets = []

        # worker state
        self.events = queue.Queue()
        self.cancel_event = threading.Event()
        self.worker = None
        self.result = None

        self.attack_cancel = threading.Event()
        self.attack_worker = None
        self.attack_result = None
        self.attack_lines = []
        self._attack_row_tags = {}

        # form state
        self.section = "defense"
        self.mode = tk.StringVar(value="quick")
        self.path = tk.StringVar(value=os.getcwd())
        self.url = tk.StringVar(value="https://")
        self.preset = tk.StringVar(value=PRESET_LABELS[""])
        self.min_severity = tk.StringVar(value="Any severity")
        self.jobs = tk.IntVar(value=max(1, min(8, os.cpu_count() or 2)))
        self.online = tk.BooleanVar(value=False)
        self.out_dir = tk.StringVar(value=default_report_dir())

        self.attack_goal = tk.StringVar(value="quick")
        self.target_url = tk.StringVar(value="")
        self.authorised = tk.BooleanVar(value=False)
        self.method = tk.StringVar(value="GET")
        self.post_data = tk.StringVar(value="")
        self.cookie = tk.StringVar(value="")
        self.header = tk.StringVar(value="")
        self.param = tk.StringVar(value="")
        self.level = tk.StringVar(value="1")
        self.risk = tk.StringVar(value="1")
        self.technique = tk.StringVar(value="")
        self.tamper = tk.StringVar(value="")
        self.proxy = tk.StringVar(value="")
        self.dbms = tk.StringVar(value="")
        self.extra_options = tk.StringVar(value="")
        self.database = tk.StringVar(value="")
        self.table = tk.StringVar(value="")
        self.save_attack_report = tk.BooleanVar(value=False)
        self.attack_command = tk.StringVar(value="")

        self.chip_parameter = tk.StringVar(value="\u2014")
        self.chip_injection = tk.StringVar(value="\u2014")
        self.chip_dbms = tk.StringVar(value="\u2014")
        self.chip_requests = tk.StringVar(value="0")
        self.attack_status = tk.StringVar(value="Ready.")

        # look and feel
        self.theme_preference = theme.load_preference()
        self._theme_var = tk.StringVar(value=self.theme_preference)
        self.theme = theme.resolve_theme(self.theme_preference)
        self.palette = theme.blend_palette(theme.palette_for(self.theme),
                                           theme.palette_for(self.theme), 0)
        self.accents = theme.accents_for(self.palette)
        self.accent = self.accents["defense"]
        self.fonts = theme.make_fonts(self)
        self._style = None

        self.configure(background=self.palette["bg"])
        self._build_style()
        self._build_menu()
        self._build_status_bar()
        self._build_header()
        self._build_sections()
        self._update_theme_button()
        self._update_status_bar()
        self.show_section("defense", animate=False)
        self._apply_accent(self.accent, final=True)
        self._on_mode_change()
        self._on_attack_goal_change()
        self._centre()
        self.out_dir.trace_add("write", lambda *_args: self._update_status_bar())
        self.target_url.trace_add("write", lambda *_args: self._clear_target_error())
        self.after(90, self._drain)

    # ── theme helpers ───────────────────────────────────────────────────────
    def _token(self, name):
        if name == "@accent":
            return self.accent
        if name == "@on_accent":
            return "#ffffff"
        return self.palette[name]

    def _track(self, widget, mapping):
        self._themed.append((widget, mapping))
        for option, token in mapping.items():
            if token == "@accent":
                self._accent_widgets.append((widget, option))
        return widget

    def _label(self, parent, text="", font_key="body", fg="fg", bg="surface", **options):
        label = tk.Label(parent, text=text, fg=self._token(fg), bg=self._token(bg),
                         font=self.fonts[font_key], **options)
        self._track(label, {"fg": fg, "bg": bg})
        return label

    def _frame(self, parent, bg="bg", **options):
        frame = tk.Frame(parent, bg=self._token(bg), bd=0, highlightthickness=0, **options)
        self._track(frame, {"bg": bg})
        return frame

    def _separator(self, parent, bg="border", **options):
        settings = {"height": 1}
        settings.update(options)
        frame = tk.Frame(parent, bg=self._token(bg), bd=0, highlightthickness=0, **settings)
        self._track(frame, {"bg": bg})
        return frame

    def _card(self, parent, **options):
        card = Card(parent, self.palette, **options)
        self._theme_cards.append(card)
        return card

    def _add_custom(self, widget, accent=True):
        self._theme_custom.append(widget)
        if accent and hasattr(widget, "set_accent"):
            self._accent_custom.append(widget)
        return widget

    # ── styles ──────────────────────────────────────────────────────────────
    def _build_style(self):
        style = ttk.Style(self)
        self._style = style
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        self._configure_styles(self.palette)

    def _configure_styles(self, palette):
        style = self._style
        if style is None:
            return
        fonts = self.fonts
        accent = self.accent
        try:
            style.configure(
                ".", font=fonts["body"], background=palette["bg"],
                foreground=palette["fg"], fieldbackground=palette["field"],
            )
            style.configure("TFrame", background=palette["bg"])
            style.configure("TLabel", background=palette["bg"], foreground=palette["fg"])
            style.configure("Sub.TLabel", background=palette["bg"],
                            foreground=palette["fg_muted"], font=fonts["small"])
            style.configure("TButton", padding=(10, 6))
            style.configure("Run.TButton", font=fonts["button"], padding=(16, 8),
                            foreground="#ffffff")
            style.configure("Stop.TButton", padding=(12, 8))
            style.configure(
                "TCombobox", font=fonts["small"], fieldbackground=palette["field"],
                background=palette["field"], foreground=palette["fg"],
                arrowcolor=palette["fg_muted"], bordercolor=palette["field_border"],
                lightcolor=palette["field"], darkcolor=palette["field"],
                padding=(8, 5), relief="flat",
            )
            style.map(
                "TCombobox",
                fieldbackground=[("readonly", palette["field"]),
                                 ("disabled", palette["surface_alt"])],
                foreground=[("readonly", palette["fg"]), ("disabled", palette["fg_faint"])],
                selectbackground=[("readonly", palette["field"])],
                selectforeground=[("readonly", palette["fg"])],
                arrowcolor=[("disabled", palette["fg_faint"])],
            )
            style.configure(
                "TSpinbox", font=fonts["small"], fieldbackground=palette["field"],
                foreground=palette["fg"], arrowcolor=palette["fg_muted"],
                bordercolor=palette["field_border"], lightcolor=palette["field"],
                darkcolor=palette["field"], padding=(6, 4),
            )
            style.map("TSpinbox", fieldbackground=[("disabled", palette["surface_alt"])])
            style.configure(
                "Treeview", background=palette["surface"], fieldbackground=palette["surface"],
                foreground=palette["fg"], rowheight=30, font=fonts["small"],
                bordercolor=palette["surface"], borderwidth=0, relief="flat",
            )
            style.map("Treeview", background=[("selected", accent)],
                      foreground=[("selected", "#ffffff")])
            style.configure(
                "Treeview.Heading", background=palette["surface_alt"],
                foreground=palette["fg_muted"], font=fonts["tiny"], relief="flat",
                borderwidth=0, padding=(8, 7),
            )
            style.map("Treeview.Heading", background=[("active", palette["surface_hi"])],
                      foreground=[("active", palette["fg"])])
            for orientation, trough in (("Vertical", palette["surface"]),
                                        ("Horizontal", palette["surface"])):
                style.configure(
                    "%s.TScrollbar" % orientation,
                    background=palette["border_strong"], troughcolor=trough,
                    bordercolor=trough, lightcolor=palette["border_strong"],
                    darkcolor=palette["border_strong"], arrowcolor=palette["fg_muted"],
                    relief="flat", arrowsize=11,
                )
                style.map("%s.TScrollbar" % orientation,
                          background=[("active", palette["fg_faint"])])
            for name, trough in (("Log.Vertical.TScrollbar", palette["log_bg"]),
                                 ("Alt.Vertical.TScrollbar", palette["surface_alt"])):
                style.configure(
                    name, background=palette["border_strong"], troughcolor=trough,
                    bordercolor=trough, lightcolor=palette["border_strong"],
                    darkcolor=palette["border_strong"], arrowcolor=palette["fg_muted"],
                    relief="flat", arrowsize=11,
                )
            style.configure("TPanedwindow", background=palette["bg"])
            style.configure("Sash", background=palette["bg"], gripcount=0)
            style.configure("TProgressbar", background=accent, troughcolor=palette["track"])
            self.option_add("*TCombobox*Listbox.background", palette["surface"])
            self.option_add("*TCombobox*Listbox.foreground", palette["fg"])
            self.option_add("*TCombobox*Listbox.selectBackground", accent)
            self.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        except tk.TclError:
            pass

    # ── menu ────────────────────────────────────────────────────────────────
    def _build_menu(self):
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Save report as...", command=self.save_report,
                              accelerator=MOD + "S")
        file_menu.add_command(label="Save attack log as...", command=self.save_attack_log)
        file_menu.add_command(label="Open report folder", command=self.open_report_folder)
        file_menu.add_separator()
        file_menu.add_command(label="Quit", command=self._on_close, accelerator=MOD + "Q")
        menubar.add_cascade(label="File", menu=file_menu)

        view_menu = tk.Menu(menubar, tearoff=0)
        view_menu.add_command(label="Defense", command=lambda: self.show_section("defense"),
                              accelerator=MOD + "1")
        view_menu.add_command(label="Attack", command=lambda: self.show_section("attack"),
                              accelerator=MOD + "2")
        view_menu.add_separator()
        theme_menu = tk.Menu(view_menu, tearoff=0)
        for preference in theme.PREFERENCES:
            theme_menu.add_radiobutton(
                label=theme.PREFERENCE_LABELS[preference],
                variable=self._theme_var,
                value=preference,
                command=lambda value=preference: self.set_theme_preference(value),
            )
        view_menu.add_cascade(label="Theme", menu=theme_menu)
        menubar.add_cascade(label="View", menu=view_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="How to use it", command=self.show_help)
        help_menu.add_command(label="About", command=self.about)
        menubar.add_cascade(label="Help", menu=help_menu)
        self.config(menu=menubar)

        for sequence in ("<Command-s>", "<Control-s>"):
            self.bind(sequence, lambda _event: self._save_current())
        for sequence in ("<Command-q>", "<Control-q>"):
            self.bind(sequence, lambda _event: self._on_close())
        for sequence in ("<Command-1>", "<Control-1>"):
            self.bind(sequence, lambda _event: self.show_section("defense"))
        for sequence in ("<Command-2>", "<Control-2>"):
            self.bind(sequence, lambda _event: self.show_section("attack"))
        self.bind("<Command-Shift-T>", lambda _event: self._cycle_theme())
        self.bind("<Control-Shift-T>", lambda _event: self._cycle_theme())
        self.bind("<F1>", lambda _event: self.show_help())
        for sequence in ("<Command-Return>", "<Control-Return>"):
            self.bind(sequence, lambda _event: self._run_current())

    def _cycle_theme(self):
        order = list(theme.PREFERENCES)
        try:
            index = (order.index(self.theme_preference) + 1) % len(order)
        except ValueError:
            index = 0
        self.set_theme_preference(order[index])

    def _open_theme_menu(self):
        menu = tk.Menu(self, tearoff=0)
        for preference in theme.PREFERENCES:
            menu.add_radiobutton(
                label="%s   %s" % (theme.PREFERENCE_GLYPHS[preference],
                                   theme.PREFERENCE_LABELS[preference]),
                variable=self._theme_var,
                value=preference,
                command=lambda value=preference: self.set_theme_preference(value),
            )
        x = self.theme_button.winfo_rootx()
        y = self.theme_button.winfo_rooty() + self.theme_button.winfo_height() + 2
        try:
            menu.tk_popup(x, y)
        finally:
            try:
                menu.grab_release()
            except tk.TclError:
                pass

    def _update_theme_button(self):
        preference = self.theme_preference
        label = "%s  %s" % (theme.PREFERENCE_GLYPHS.get(preference, "\u25d0"),
                            theme.PREFERENCE_LABELS.get(preference, "System"))
        if getattr(self, "theme_button", None) is not None:
            self.theme_button.configure(text=label)

    def set_theme_preference(self, preference, animate=True):
        if preference not in theme.PREFERENCES:
            return
        if preference == self.theme_preference and self.theme == theme.resolve_theme(preference):
            self._theme_var.set(preference)
            self._update_theme_button()
            return
        self.theme_preference = preference
        self._theme_var.set(preference)
        self.theme = theme.resolve_theme(preference)
        theme.save_preference(preference)
        self._update_theme_button()
        target = theme.blend_palette(theme.palette_for(self.theme),
                                     theme.palette_for(self.theme), 0)
        target_accent = theme.accents_for(target)[self.section]
        if not animate or not self.winfo_exists():
            self._anim_cancel("theme")
            self._paint_palette(target)
            self.accent = target_accent
            self._apply_accent(self.accent, final=True)
            return
        start_palette = theme.blend_palette(self.palette, self.palette, 0)

        def frame(amount):
            self._paint_palette(theme.blend_palette(start_palette, target, amount))

        def done():
            self._paint_palette(target)

        self._anim("theme", theme.THEME_FADE, frame, easing=theme.ease_in_out_cubic, done=done)
        self._animate_accent(target_accent, duration=theme.THEME_FADE)

    def _paint_palette(self, palette):
        self.palette = palette
        self.accents = theme.accents_for(palette)
        try:
            self.configure(bg=palette["bg"])
        except tk.TclError:
            return
        for widget, mapping in list(self._themed):
            try:
                options = {}
                for option, token in mapping.items():
                    options[option] = self._token(token)
                widget.configure(**options)
            except tk.TclError:
                pass
        for card in list(self._theme_cards):
            card.apply_palette(palette)
        for custom in list(self._theme_custom):
            custom.apply_palette(palette)
        self._configure_styles(palette)
        self._configure_tree_tags()
        self._configure_console_tags()
        self._apply_accent(self.accent)

    def _configure_tree_tags(self):
        palette = self.palette
        try:
            for severity, colour in palette["severities"].items():
                self.tree.tag_configure(severity, foreground=colour)
            self.tree.tag_configure("odd", background=palette["surface"])
            self.tree.tag_configure("even", background=palette["surface_alt"])
            self.tree.tag_configure("selected", background=self.accent, foreground="#ffffff")
            self.attack_tree.tag_configure("selected", background=self.accent, foreground="#ffffff")
            self.attack_tree.tag_configure("key", foreground=theme.button_fill(self.accent))
            self.attack_tree.tag_configure("problem", foreground=palette["danger"])
            self.attack_tree.tag_configure("plain", foreground=palette["fg"])
        except (tk.TclError, AttributeError):
            pass

    def _configure_console_tags(self):
        for tag, colour in theme.CONSOLE_TAGS.items():
            try:
                self.console.tag_configure(tag, foreground=colour)
            except (tk.TclError, AttributeError):
                pass

    # ── the section colour: blue for defense, red for attack ────────────────
    def _apply_accent(self, colour, final=False):
        self.accent = colour
        try:
            if self.brand.winfo_exists():
                self.brand.configure(fg=colour)
        except (tk.TclError, AttributeError):
            pass
        for widget, option in list(self._accent_widgets):
            try:
                if widget.winfo_exists():
                    widget.configure(**{option: colour})
            except tk.TclError:
                pass
        for widget in list(self._accent_custom):
            try:
                widget.set_accent(colour)
            except tk.TclError:
                pass
        try:
            if getattr(self, "tabs", None) is not None:
                self.tabs.set_accent(colour)
        except tk.TclError:
            pass
        if self._style is not None:
            dark = theme.is_dark(self.palette["bg"])
            try:
                self._style.configure("Run.TButton", background=colour, foreground="#ffffff")
                self._style.map(
                    "Run.TButton",
                    background=[("disabled", self.palette["fg_faint"]),
                                ("active", theme.button_hover(theme.button_fill(colour), dark))],
                    foreground=[("disabled", "#ffffff")],
                )
                self._style.map("Treeview", background=[("selected", colour)],
                                foreground=[("selected", "#ffffff")])
                self._style.configure("TProgressbar", background=colour)
            except tk.TclError:
                pass
        self._configure_tree_tags()

    def _animate_accent(self, target, animate=True, duration=theme.MEDIUM):
        if not animate or not self.winfo_exists():
            self._anim_cancel("accent")
            self._apply_accent(target, final=True)
            return
        start = self.accent
        if start.lower() == target.lower():
            self._anim_cancel("accent")
            self._apply_accent(target, final=True)
            return

        def apply(amount):
            self._apply_accent(theme.blend(start, target, amount))

        self._anim("accent", duration, apply, easing=theme.ease_out_cubic,
                   done=lambda: self._apply_accent(target, final=True))

    # ── chrome ──────────────────────────────────────────────────────────────
    def _build_header(self):
        palette = self.palette
        top = self._frame(self, bg="bg")
        top.pack(fill="x", padx=24, pady=(12, 10))

        left = self._frame(top, bg="bg")
        left.pack(side="left")
        self.logo = self._add_custom(BrandMark(left, palette, self.fonts, bg_key="bg", size=36))
        self.logo.pack(side="left")
        self.brand = tk.Label(left, text="GenSQL", bg=palette["bg"], fg=self.accent,
                              font=self.fonts["brand"])
        self.brand.pack(side="left", padx=(10, 0))
        subtitle = self._label(left, SUBTITLE, font_key="subtitle", fg="fg_muted", bg="bg")
        subtitle.pack(side="left", padx=(14, 0), pady=(8, 0))

        divider = self._separator(left, bg="border", width=1, height=24)
        divider.pack(side="left", padx=(18, 16), pady=(6, 0))

        self.tabs = self._add_custom(
            SegmentedTabs(left, (("defense", "Defense"), ("attack", "Attack")),
                          palette, self.accents, self.fonts, self.show_section,
                          bg_key="bg", height=38),
            accent=False,
        )
        self.tabs.pack(side="left")

        right = self._frame(top, bg="bg")
        right.pack(side="right")

        self.about_button = self._add_custom(PillButton(
            right, "About", palette, self.fonts, command=self.about, kind="ghost",
            bg_key="bg", height=30, font_key="small_bold", padx=10))
        self.about_button.pack(side="right")
        self.help_button = self._add_custom(PillButton(
            right, "How to use it", palette, self.fonts, command=self.show_help, kind="ghost",
            bg_key="bg", height=30, font_key="small_bold", padx=10))
        self.help_button.pack(side="right", padx=(0, 2))
        self.theme_button = self._add_custom(PillButton(
            right, "\u25d0  System", palette, self.fonts, command=self._open_theme_menu,
            kind="secondary", bg_key="bg", height=30, font_key="small_bold", padx=12))
        self.theme_button.pack(side="right", padx=(0, 10))

        self._separator(self, bg="border").pack(fill="x", padx=24)

    def _build_status_bar(self):
        palette = self.palette
        self._separator(self, bg="border").pack(fill="x", side="bottom")
        bar = self._frame(self, bg="bg")
        bar.pack(fill="x", side="bottom", padx=24, pady=(7, 8))
        self.engine_dot = tk.Canvas(bar, width=8, height=8, bg=palette["bg"],
                                    highlightthickness=0, bd=0)
        self.engine_dot.pack(side="left", padx=(0, 7))
        self._track(self.engine_dot, {"bg": "bg"})
        self.engine_label = self._label(bar, "", font_key="small", fg="fg_muted", bg="bg")
        self.engine_label.pack(side="left")
        self.reports_label = self._label(bar, "", font_key="small", fg="fg_muted", bg="bg")
        self.reports_label.pack(side="right")

    def _update_status_bar(self):
        if not hasattr(self, "engine_label"):
            return
        engine = attack.engine_path()
        found = bool(engine) and os.path.isfile(engine)
        self.engine_label.configure(
            text="Engine: %s" % (os.path.basename(engine) if found else "not found next to this build"))
        colour = self.palette["success"] if found else self.palette["warning"]
        try:
            self.engine_dot.delete("all")
            self.engine_dot.create_oval(0, 0, 7, 7, fill=colour, outline=colour)
        except tk.TclError:
            pass
        folder = self.out_dir.get() or ""
        if len(folder) > 64:
            folder = "\u2026" + folder[-63:]
        self.reports_label.configure(text="Reports: %s" % folder)

    def _centre(self):
        self.update_idletasks()
        width = self.winfo_width() or self._window_size[0]
        height = self.winfo_height() or self._window_size[1]
        x = max(0, (self.winfo_screenwidth() - width) // 2)
        y = max(0, (self.winfo_screenheight() - height) // 2 - 20)
        self.geometry("+%d+%d" % (x, y))

    def show_help(self):
        messagebox.showinfo(APP_NAME, HELP_TEXT)

    def about(self):
        messagebox.showinfo(APP_NAME, ABOUT_TEXT % (APP_NAME, VERSION))

    def show_section(self, key, animate=True):
        if key not in self.sections:
            return
        changed = key != self.section
        self.section = key
        for name, frame in self.sections.items():
            if name == key:
                frame.tkraise()
        if getattr(self, "tabs", None) is not None:
            self.tabs.select(key, animate=animate and changed)
        self._animate_accent(self.accents[key], animate=animate and changed)

    def _run_current(self):
        if self.section == "attack":
            self.attack_start()
        else:
            self.start()

    def _save_current(self):
        if self.section == "attack":
            self.save_attack_log()
        else:
            self.save_report()

    # ── sections ────────────────────────────────────────────────────────────
    def _build_sections(self):
        self.body = self._frame(self, bg="bg")
        self.body.pack(fill="both", expand=True, padx=24, pady=(10, 8))
        self.stage = self._frame(self.body, bg="bg")
        self.stage.pack(fill="both", expand=True)
        self.stage.rowconfigure(0, weight=1)
        self.stage.columnconfigure(0, weight=1)

        self.sections = {
            "defense": self._frame(self.stage, bg="bg"),
            "attack": self._frame(self.stage, bg="bg"),
        }
        for frame in self.sections.values():
            frame.grid(row=0, column=0, sticky="nsew")
        self._build_defense(self.sections["defense"])
        self._build_attack(self.sections["attack"])
        self.toast = self._add_custom(Toast(self, self.palette, self.fonts), accent=False)

    # ── defense: the form ───────────────────────────────────────────────────
    def _build_defense(self, parent):
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)
        palette = self.palette
        fonts = self.fonts

        sidebar = self._card(parent, fill_key="surface", border_key="border", bg_key="bg",
                             radius=16, padding=14, width=232, height=420)
        sidebar.grid(row=0, column=0, sticky="nsew", padx=(0, 16))
        side = sidebar.body
        self._label(side, "WHAT TO CHECK", font_key="eyebrow", fg="@accent", bg="surface",
                    anchor="w").pack(fill="x", pady=(0, 8))
        self.mode_nav = Nav(side, palette, self.accent, self._set_mode, fonts=fonts,
                            bg_key="surface", row_height=34)
        self._add_custom(self.mode_nav)
        self.mode_nav.pack(fill="x")
        for mode in MODES:
            self.mode_nav.add(mode, MODE_LABELS[mode])
        self._separator(side, bg="border").pack(fill="x", pady=(12, 10))
        help_btn = PillButton(side, "How to use it", palette, fonts, command=self.show_help,
                              kind="secondary", bg_key="surface", height=32,
                              font_key="small_bold", stretch=True)
        help_btn.pack(fill="x")
        self._add_custom(help_btn)
        hints = self._frame(side, bg="surface")
        hints.pack(side="bottom", fill="x", pady=(12, 0))
        self._label(hints, "%s1 Defense    %s2 Attack" % (MOD, MOD), font_key="small",
                    fg="fg_faint", bg="surface", anchor="w").pack(fill="x")
        self._label(hints, "%s Run    %sS Save" % (RUN_KEY, MOD), font_key="small",
                    fg="fg_faint", bg="surface", anchor="w").pack(fill="x", pady=(3, 0))

        right = self._frame(parent, bg="bg")
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(3, weight=1)

        config = self._card(right, fill_key="surface", border_key="border", bg_key="bg",
                            radius=16, padding=12, width=760, height=122)
        config.grid(row=0, column=0, sticky="ew")
        self.defense_config_card = config
        body = config.body
        body.columnconfigure(0, weight=1)

        self.target_label = self._label(body, "Project folder", font_key="small_bold",
                                        fg="fg_muted", bg="surface", anchor="w")
        self.target_label.grid(row=0, column=0, columnspan=2, sticky="w")
        self.target_entry = RoundedEntry(body, palette, fonts, textvariable=self.path,
                                         bg_key="surface", height=34, width=620)
        self.target_entry.grid(row=1, column=0, sticky="ew", pady=(4, 0))
        self._add_custom(self.target_entry)
        self.browse_button = PillButton(body, "Browse\u2026", palette, fonts, command=self.browse,
                                        kind="secondary", bg_key="surface", height=34)
        self.browse_button.grid(row=1, column=1, sticky="e", padx=(8, 0), pady=(4, 0))
        self._add_custom(self.browse_button)

        options = self._frame(body, bg="surface")
        options.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        self._label(options, "Preset", font_key="small_bold", fg="fg_muted", bg="surface").grid(
            row=0, column=0, sticky="w", padx=(0, 6))
        self.preset_box = ttk.Combobox(options, textvariable=self.preset,
                                       values=[PRESET_LABELS[p] for p in PRESETS],
                                       state="readonly", width=21)
        self.preset_box.grid(row=0, column=1, sticky="w")
        self._label(options, "Severity", font_key="small_bold", fg="fg_muted", bg="surface").grid(
            row=0, column=2, sticky="w", padx=(14, 6))
        self.severity_box = ttk.Combobox(options, textvariable=self.min_severity,
                                         values=["Any severity"] + list(SEVERITIES[1:]),
                                         state="readonly", width=10)
        self.severity_box.grid(row=0, column=3, sticky="w")
        self._label(options, "Threads", font_key="small_bold", fg="fg_muted", bg="surface").grid(
            row=0, column=4, sticky="w", padx=(14, 6))
        self.jobs_box = ttk.Spinbox(options, from_=1, to=16, textvariable=self.jobs, width=4)
        self.jobs_box.grid(row=0, column=5, sticky="w")
        self.online_check = Toggle(options, self.online, "Versions online", palette, fonts,
                                   accent=self.accent, bg_key="surface", font_key="small")
        self.online_check.grid(row=0, column=6, sticky="w", padx=(14, 0))
        self._add_custom(self.online_check)
        config.fit()

        actions = self._frame(right, bg="bg")
        actions.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        self.run_button = PillButton(actions, "Run", palette, fonts, command=self.start,
                                     accent=self.accent, kind="primary", bg_key="bg", height=34)
        self.run_button.pack(side="left")
        self._add_custom(self.run_button)
        self.cancel_button = PillButton(actions, "Cancel", palette, fonts, command=self.cancel,
                                        kind="secondary", bg_key="bg", height=34)
        self.cancel_button.state(["disabled"])
        self.cancel_button.pack(side="left", padx=(8, 0))
        self._add_custom(self.cancel_button)
        self.save_button = PillButton(actions, "Save report\u2026", palette, fonts,
                                      command=self.save_report, kind="secondary", bg_key="bg",
                                      height=34)
        self.save_button.state(["disabled"])
        self.save_button.pack(side="left", padx=(8, 0))
        self._add_custom(self.save_button)
        self.open_button = PillButton(actions, "Open HTML", palette, fonts, command=self.open_report,
                                      kind="ghost", bg_key="bg", height=34)
        self.open_button.state(["disabled"])
        self.open_button.pack(side="left", padx=(8, 0))
        self._add_custom(self.open_button)
        self._label(actions, RUN_KEY + " Run", font_key="small", fg="fg_faint", bg="bg").pack(
            side="right", pady=(8, 0))

        self.progress = Shimmer(right, palette, accent=self.accent, bg_key="bg", height=4)
        self.progress.grid(row=2, column=0, sticky="ew", pady=(7, 0))
        self._add_custom(self.progress)

        self.defense_panes = ttk.PanedWindow(right, orient="vertical")
        self.defense_panes.grid(row=3, column=0, sticky="nsew", pady=(8, 0))

        results = self._card(self.defense_panes, fill_key="surface", border_key="border",
                             bg_key="bg", radius=16, padding=10, width=760, height=190)
        rb = results.body
        rb.columnconfigure(0, weight=1)
        rb.rowconfigure(1, weight=1)
        header = self._frame(rb, bg="surface")
        header.grid(row=0, column=0, sticky="ew")
        self.grade_label = GradeBadge(header, palette, fonts, bg_key="surface", size=46)
        self.grade_label.pack(side="left", padx=(2, 0))
        self._add_custom(self.grade_label, accent=False)
        verdict_box = self._frame(header, bg="surface")
        verdict_box.pack(side="left", padx=(12, 0), fill="x", expand=True)
        self.verdict_label = self._label(verdict_box, "No scan yet", font_key="title",
                                         fg="fg", bg="surface", anchor="w")
        self.verdict_label.pack(fill="x")
        self.summary_label = self._label(verdict_box, "Choose a mode on the left and press Run.",
                                         font_key="small", fg="fg_muted", bg="surface", anchor="w")
        self.summary_label.pack(fill="x", pady=(2, 0))

        table_frame = self._frame(rb, bg="surface")
        table_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        columns = ("severity", "rule", "title", "location")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        for column, label, width in (
            ("severity", "Severity", 96),
            ("rule", "Rule", 190),
            ("title", "Issue", 380),
            ("location", "Where", 230),
        ):
            self.tree.heading(column, text=label)
            self.tree.column(column, width=width, anchor="w", stretch=(column == "title"))
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        side_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scroll.set, xscrollcommand=side_scroll.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        side_scroll.grid(row=1, column=0, sticky="ew")
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)

        empty = self._frame(table_frame, bg="surface")
        self._label(empty, "\u25ce", font_key="title", fg="fg_faint", bg="surface").pack()
        self.defense_empty_title = self._label(empty, "No findings yet", font_key="body_bold",
                                               fg="fg_muted", bg="surface")
        self.defense_empty_title.pack(pady=(4, 0))
        self.defense_empty_note = self._label(empty, "Choose a mode and press Run.", font_key="small",
                                              fg="fg_faint", bg="surface")
        self.defense_empty_note.pack()
        self.defense_empty_frame = empty
        self._show_defense_empty("No findings yet", "Choose a mode and press Run.")

        details = self._card(self.defense_panes, fill_key="surface_alt", border_key="border",
                             bg_key="bg", radius=16, padding=10, width=760, height=96)
        db = details.body
        db.columnconfigure(0, weight=1)
        db.rowconfigure(1, weight=1)
        self._label(db, "FINDING DETAILS", font_key="eyebrow", fg="fg_muted", bg="surface_alt",
                    anchor="w").grid(row=0, column=0, sticky="w", pady=(0, 6))
        detail_frame = self._frame(db, bg="surface_alt")
        detail_frame.grid(row=1, column=0, sticky="nsew")
        detail_frame.rowconfigure(0, weight=1)
        detail_frame.columnconfigure(0, weight=1)
        self.detail = tk.Text(detail_frame, wrap="word", height=7, relief="flat", bd=0,
                              highlightthickness=0, padx=2, pady=2, font=fonts["text"],
                              background=palette["surface_alt"], foreground=palette["fg"],
                              insertbackground=palette["fg"],
                              selectbackground=palette["accent_soft"],
                              selectforeground=palette["fg"])
        self._track(self.detail, {"bg": "surface_alt", "fg": "fg", "insertbackground": "fg",
                                     "selectbackground": "accent_soft",
                                     "selectforeground": "fg"})
        detail_scroll = ttk.Scrollbar(detail_frame, orient="vertical", command=self.detail.yview,
                                      style="Alt.Vertical.TScrollbar")
        self.detail.configure(yscrollcommand=detail_scroll.set)
        self.detail.grid(row=0, column=0, sticky="nsew")
        detail_scroll.grid(row=0, column=1, sticky="ns")
        self.detail.configure(state="disabled")
        self._set_detail("Select a finding above to read what it means and how to fix it.")

        self.defense_panes.add(results, weight=3)
        self.defense_panes.add(details, weight=2)

        log_card = self._card(right, fill_key="log_bg", border_key="border", bg_key="bg",
                              radius=14, padding=8, width=760, height=76)
        log_card.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        lb = log_card.body
        lb.rowconfigure(0, weight=1)
        lb.columnconfigure(0, weight=1)
        self.log = tk.Text(lb, height=3, wrap="none", relief="flat", bd=0, highlightthickness=0,
                           font=fonts["mono"], background=palette["log_bg"],
                           foreground=palette["log_fg"], insertbackground=palette["log_fg"],
                           padx=2, pady=2)
        self._track(self.log, {"bg": "log_bg", "fg": "log_fg", "insertbackground": "log_fg",
                               "selectbackground": "@accent", "selectforeground": "@on_accent"})
        log_scroll = ttk.Scrollbar(lb, orient="vertical", command=self.log.yview,
                                   style="Log.Vertical.TScrollbar")
        self.log.configure(yscrollcommand=log_scroll.set)
        self.log.grid(row=0, column=0, sticky="nsew")
        log_scroll.grid(row=0, column=1, sticky="ns")
        self.log.configure(state="disabled")
        log_card.fit()

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _show_defense_empty(self, title, note):
        try:
            self.defense_empty_title.configure(text=title)
            self.defense_empty_note.configure(text=note)
            self.defense_empty_frame.place(relx=0.5, rely=0.52, anchor="center")
            self.defense_empty_frame.lift()
        except tk.TclError:
            pass

    def _hide_defense_empty(self):
        try:
            self.defense_empty_frame.place_forget()
        except tk.TclError:
            pass

    # ── defense: behaviour ──────────────────────────────────────────────────
    def _set_mode(self, mode):
        self.mode.set(mode)
        self._on_mode_change()

    def _on_mode_change(self):
        mode = self.mode.get()
        self.mode_nav.select(mode)
        if mode == "web":
            self.target_label.configure(text="Website address (your own site)")
            self.target_entry.configure(textvariable=self.url)
            self.browse_button.state(["disabled"])
            self.online_check.state(["disabled"])
        else:
            self.target_label.configure(text="Project folder")
            self.target_entry.configure(textvariable=self.path)
            self.browse_button.state(["!disabled"])
            self.online_check.state(["!disabled"] if mode in ("deps", "quick") else ["disabled"])

    def browse(self):
        chosen = filedialog.askdirectory(title="Choose your project folder",
                                         initialdir=self.path.get() or os.getcwd())
        if chosen:
            self.path.set(chosen)

    def start(self):
        if self.worker and self.worker.is_alive():
            return
        url = self.url.get().strip()
        if url in ("https://", "http://", "https:/", "http:/"):
            url = ""
        request = ScanRequest(
            mode=self.mode.get(),
            path=self.path.get().strip(),
            url=url,
            preset=preset_key(self.preset.get()),
            min_severity="" if self.min_severity.get() in ("", "Any severity") else self.min_severity.get(),
            online=bool(self.online.get()),
            jobs=_int(self.jobs, 1),
            out_dir=self.out_dir.get().strip(),
        )
        self.cancel_event.clear()
        self.result = None
        self.tree.delete(*self.tree.get_children())
        self._set_detail("")
        self._log_clear()
        self._hide_defense_empty()
        self.run_button.state(["disabled"])
        self.cancel_button.state(["!disabled"])
        self.save_button.state(["disabled"])
        self.open_button.state(["disabled"])
        self.grade_label.configure(text="")
        self.verdict_label.configure(text="Scanning\u2026")
        self.summary_label.configure(text="Working\u2026")
        self.progress.start()

        self.worker = threading.Thread(target=self._work, args=(request,), daemon=True)
        self.worker.start()

    def cancel(self):
        self.cancel_event.set()
        self.summary_label.configure(text="Cancelling\u2026")

    def _work(self, request):
        def emit(line):
            self.events.put(("log", line))

        try:
            result = controller.run(request, emit=emit, cancel=self.cancel_event)
            self.events.put(("done", result))
        except controller.ScanCancelled:
            self.events.put(("cancelled", None))
        except Exception as error:  # noqa: BLE001 - shown to the user, never swallowed
            self.events.put(("error", "%s: %s" % (type(error).__name__, error)))
            self.events.put(("trace", traceback.format_exc()))

    def _drain(self):
        handled = 0
        try:
            while handled < 200:
                kind, payload = self.events.get_nowait()
                handled += 1
                if kind == "log":
                    self._log(payload)
                elif kind == "done":
                    self._done(payload)
                elif kind == "cancelled":
                    self._reset_ui("Cancelled.")
                elif kind == "error":
                    self._reset_ui(payload)
                    self._show_defense_empty("Scan stopped", payload[:80])
                    messagebox.showerror(APP_NAME, payload)
                elif kind == "trace":
                    self._log(payload)
                elif kind == "a/log":
                    self._console_line(payload)
                elif kind == "a/done":
                    self._attack_done(payload)
                elif kind == "a/error":
                    self._attack_failed(payload)
        except queue.Empty:
            pass
        except Exception:  # noqa: BLE001 - one bad message must not stop the pump
            try:
                self._log("window update failed: %s" % traceback.format_exc(limit=1))
            except tk.TclError:
                pass
        finally:
            # Always reschedule, or the window stops reading worker messages.
            try:
                self.after(90, self._drain)
            except tk.TclError:
                pass

    def _done(self, result):
        self.result = result
        self.progress.stop()
        self.run_button.state(["!disabled"])
        self.cancel_button.state(["disabled"])

        if result.report is None:
            self.grade_label.configure(text="")
            self.save_button.state(["!disabled"] if result.written else ["disabled"])
            self.open_button.state(["!disabled"] if result.written else ["disabled"])
            if result.rules:
                self._show_rules(result.rules)
            else:
                self._hide_defense_empty()
                self.verdict_label.configure(text=result.message or "Done.")
                self.summary_label.configure(text="")
            return

        rows = controller.finding_rows(result.report)
        for index, row in enumerate(rows):
            self.tree.insert(
                "", "end",
                values=(row["severity"], row["rule"], row["title"], row["location"]),
                tags=(row["severity"], "even" if index % 2 else "odd"),
            )
        summary = result.summary
        self.grade_label.set_grade(summary["grade"])
        self.verdict_label.configure(text=summary["verdict"])
        counts = summary["counts"]
        pieces = [
            "%d critical" % counts.get("CRITICAL", 0),
            "%d high" % counts.get("HIGH", 0),
            "%d medium" % counts.get("MEDIUM", 0),
            "%d low" % counts.get("LOW", 0),
            "%d info" % counts.get("INFO", 0),
        ]
        self.summary_label.configure(
            text="%s    \u00b7    Score %d/100" % ("  \u00b7  ".join(pieces), summary["score"])
        )
        self.save_button.state(["!disabled"])
        self.open_button.state(["!disabled"] if result.written else ["disabled"])
        self._log("%d finding(s) - grade %s (%d/100)" % (len(rows), summary["grade"], summary["score"]))
        if rows:
            self._hide_defense_empty()
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)
            self.tree.focus(first)
            self.show_detail()
        else:
            self._set_detail("Nothing to fix here - this scan came back clean.")
            self._show_defense_empty("No findings", "This scan came back clean.")

    def _show_rules(self, rules):
        self.tree.delete(*self.tree.get_children())
        for index, rule in enumerate(rules):
            self.tree.insert(
                "", "end",
                values=(rule["severity"], rule["id"], rule["title"], rule["category"]),
                tags=(rule["severity"], "even" if index % 2 else "odd"),
            )
        self._hide_defense_empty()
        self.grade_label.configure(text="")
        self.verdict_label.configure(text="Rule catalogue")
        self.summary_label.configure(text="%d rules in the catalogue" % len(rules))
        self._set_detail("Select a rule above to read what it looks for and how to fix it.")
        self.save_button.state(["disabled"])
        self.open_button.state(["disabled"])

    def _reset_ui(self, message):
        self.progress.stop()
        self.run_button.state(["!disabled"])
        self.cancel_button.state(["disabled"])
        self.summary_label.configure(text=message)

    def show_detail(self, _event=None):
        selection = self.tree.selection()
        self._restyle_defense_rows(selection)
        if not selection:
            return
        values = self.tree.item(selection[0], "values")
        severity, rule, title, location = values[0], values[1], values[2], values[3]
        detail = self._lookup(rule, location)
        text = ["%s  [%s]" % (title, severity), "%s: %s" % (rule, location), ""]
        if detail:
            if detail.get("category") or detail.get("cwe") or detail.get("owasp"):
                text.append(
                    "Category: %s    %s    %s"
                    % (detail.get("category", ""), detail.get("cwe", ""), detail.get("owasp", ""))
                )
                text.append("")
            if detail.get("evidence"):
                text.append("Seen: %s" % detail["evidence"])
                text.append("")
            if detail.get("reachable") is True:
                text.append("Reachable from user input: %s" % detail.get("chain", ""))
                text.append("")
            elif detail.get("reachable") is False:
                text.append(
                    "Reachable: no path from user input found in this project "
                    "(still review it - the value may come from another service)"
                )
                text.append("")
            text.append("What it means")
            text.append(detail.get("detail", ""))
            text.append("")
            if detail.get("fix"):
                text.append("How to fix it")
                text.append(detail["fix"])
        self._set_detail("\n".join(text))

    def _restyle_defense_rows(self, selection):
        active = selection[0] if selection else None
        try:
            for index, item in enumerate(self.tree.get_children()):
                sev = self.tree.item(item, "values")[0]
                stripe = "even" if index % 2 else "odd"
                tags = ("selected",) if item == active else (sev, stripe)
                if tuple(self.tree.item(item, "tags")) != tags:
                    self.tree.item(item, tags=tags)
        except tk.TclError:
            pass

    def _lookup(self, rule_id, location):
        if self.result and self.result.report:
            for row in controller.finding_rows(self.result.report):
                if row["rule"] == rule_id and row["location"] == location:
                    return row
            for row in controller.finding_rows(self.result.report):
                if row["rule"] == rule_id:
                    return row
        if self.result and self.result.rules:
            for row in self.result.rules:
                if row["id"] == rule_id:
                    return row
        return None

    def _set_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.yview_moveto(0.0)
        self.detail.configure(state="disabled")

    def _log(self, line):
        self.log.configure(state="normal")
        self.log.insert("end", str(line) + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _log_clear(self):
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    # ── reports ─────────────────────────────────────────────────────────────
    def save_report(self):
        if not self.result:
            if self.section == "defense":
                messagebox.showinfo(APP_NAME, "Run a scan first.")
            return
        if self.result.report is None:
            messagebox.showinfo(APP_NAME, "This run did not produce a findings report.")
            return
        from defense import outputs

        self._ask_save_report(outputs)

    def _ask_save_report(self, outputs):
        path = filedialog.asksaveasfilename(
            title="Save report",
            defaultextension=".html",
            initialfile="gensql-report.html",
            initialdir=self.out_dir.get() or os.getcwd(),
            filetypes=[
                ("HTML report", "*.html"),
                ("JSON", "*.json"),
                ("SARIF", "*.sarif"),
                ("Markdown", "*.md"),
                ("CSV", "*.csv"),
            ],
        )
        if not path:
            return
        fmt = {
            ".html": "html", ".json": "json", ".sarif": "sarif", ".md": "markdown", ".csv": "csv",
        }.get(os.path.splitext(path)[1].lower(), "html")
        try:
            outputs.write(path, outputs.render(self.result.report, fmt))
        except OSError as error:
            messagebox.showerror(APP_NAME, "Could not write the report: %s" % error)
            return
        self._log("saved %s" % path)
        self.toast.show("Report saved to %s" % os.path.basename(path), "success")

    def open_report(self):
        if not self.result or not self.result.written:
            return
        html = [p for p in self.result.written if p.endswith(".html")]
        if html:
            open_path(html[0])

    def open_report_folder(self):
        folder = self.out_dir.get() or os.getcwd()
        if os.path.isdir(folder):
            open_path(folder)

    # ── attack: the form ────────────────────────────────────────────────────
    def _build_attack(self, parent):
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)
        palette = self.palette
        fonts = self.fonts

        sidebar = self._card(parent, fill_key="surface", border_key="border", bg_key="bg",
                             radius=16, padding=14, width=232, height=430)
        sidebar.grid(row=0, column=0, sticky="nsew", padx=(0, 16))
        side = sidebar.body
        self._label(side, "WHAT TO DO", font_key="eyebrow", fg="@accent", bg="surface",
                    anchor="w").pack(fill="x", pady=(0, 8))
        self.goal_nav = Nav(side, palette, self.accents["attack"], self._set_attack_goal,
                            fonts=fonts, bg_key="surface", row_height=32)
        self._add_custom(self.goal_nav)
        self.goal_nav.pack(fill="x")
        for key, label, _note, _args in GOALS:
            self.goal_nav.add(key, label)
        self._separator(side, bg="border").pack(fill="x", pady=(10, 10))

        notice = self._card(side, fill_key="attack_soft", border_key="attack_border",
                            bg_key="surface", radius=12, padding=10, shadow=False,
                            width=196, height=70)
        notice.pack(fill="x")
        self._label(notice.body,
                    "Authorised testing only. Use the engine only on systems you own "
                    "or have written permission to test.",
                    font_key="small", fg="attack_text", bg="attack_soft",
                    justify="left", wraplength=176, anchor="w").pack(fill="x")
        notice.fit()

        help_btn = PillButton(side, "How to use it", palette, fonts, command=self.show_help,
                              kind="secondary", bg_key="surface", height=32,
                              font_key="small_bold", stretch=True)
        help_btn.pack(fill="x", pady=(10, 0))
        self._add_custom(help_btn)
        hints = self._frame(side, bg="surface")
        hints.pack(side="bottom", fill="x", pady=(12, 0))
        self._label(hints, "%s1 Defense    %s2 Attack" % (MOD, MOD), font_key="small",
                    fg="fg_faint", bg="surface", anchor="w").pack(fill="x")
        self._label(hints, "%s Run    %sS Save" % (RUN_KEY, MOD), font_key="small",
                    fg="fg_faint", bg="surface", anchor="w").pack(fill="x", pady=(3, 0))

        right = self._frame(parent, bg="bg")
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(5, weight=1)

        target_card = self._card(right, fill_key="surface", border_key="border", bg_key="bg",
                                 radius=16, padding=10, width=760, height=150)
        target_card.grid(row=0, column=0, sticky="ew")
        tb = target_card.body
        tb.columnconfigure(0, weight=1)
        label_row = self._frame(tb, bg="surface")
        label_row.grid(row=0, column=0, sticky="ew")
        label_row.columnconfigure(0, weight=1)
        self._label(label_row, "Target address", font_key="small_bold", fg="fg_muted",
                    bg="surface", anchor="w").grid(row=0, column=0, sticky="w")
        self.target_error = self._label(label_row, "", font_key="small", fg="danger",
                                        bg="surface", anchor="e")
        self.target_error.grid(row=0, column=1, sticky="e")
        self.attack_target_entry = RoundedEntry(tb, palette, fonts,
                                                textvariable=self.target_url,
                                                bg_key="surface", height=34, width=620)
        self.attack_target_entry.grid(row=1, column=0, sticky="ew", pady=(4, 0))
        self._add_custom(self.attack_target_entry)
        self.permission_check = Toggle(
            tb, self.authorised,
            "I own this system, or I have written permission to test it.",
            palette, fonts, accent=self.accent, bg_key="surface",
            command=self._on_permission, font_key="small")
        self.permission_check.grid(row=2, column=0, sticky="w", pady=(6, 0))
        self._add_custom(self.permission_check)

        request_row = self._frame(tb, bg="surface")
        request_row.grid(row=3, column=0, sticky="ew", pady=(6, 0))
        request_row.columnconfigure(3, weight=1)
        request_row.columnconfigure(5, weight=1)
        self._label(request_row, "Method", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Combobox(request_row, textvariable=self.method, values=("GET", "POST"),
                     state="readonly", width=6).grid(row=0, column=1, sticky="w")
        self._label(request_row, "Body", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=2, sticky="w", padx=(12, 6))
        self.post_entry = RoundedEntry(request_row, palette, fonts, textvariable=self.post_data,
                                       bg_key="surface", height=34, width=160)
        self.post_entry.grid(row=0, column=3, sticky="ew")
        self._add_custom(self.post_entry)
        self._label(request_row, "Cookie", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=4, sticky="w", padx=(12, 6))
        self.cookie_entry = RoundedEntry(request_row, palette, fonts, textvariable=self.cookie,
                                         bg_key="surface", height=34, width=160)
        self.cookie_entry.grid(row=0, column=5, sticky="ew")
        self._add_custom(self.cookie_entry)
        target_card.fit()

        options_card = self._card(right, fill_key="surface", border_key="border", bg_key="bg",
                                  radius=16, padding=10, width=760, height=96)
        options_card.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        self.options_card = options_card
        ob = options_card.body
        ob.columnconfigure(0, weight=1)

        row_a = self._frame(ob, bg="surface")
        row_a.grid(row=0, column=0, sticky="ew")
        self._label(row_a, "Parameter", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.param_entry = RoundedEntry(row_a, palette, fonts, textvariable=self.param,
                                        bg_key="surface", height=34, width=90)
        self.param_entry.grid(row=0, column=1, sticky="w")
        self._add_custom(self.param_entry)
        self._label(row_a, "Level", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=2, sticky="w", padx=(10, 6))
        ttk.Combobox(row_a, textvariable=self.level, values=LEVELS, state="readonly",
                     width=3).grid(row=0, column=3, sticky="w")
        self._label(row_a, "Risk", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=4, sticky="w", padx=(10, 6))
        ttk.Combobox(row_a, textvariable=self.risk, values=RISKS, state="readonly",
                     width=3).grid(row=0, column=5, sticky="w")
        self._label(row_a, "Technique", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=6, sticky="w", padx=(10, 6))
        ttk.Combobox(row_a, textvariable=self.technique, values=TECHNIQUES,
                     state="readonly", width=7).grid(row=0, column=7, sticky="w")
        self._label(row_a, "Tamper", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=8, sticky="w", padx=(10, 6))
        self.tamper_entry = RoundedEntry(row_a, palette, fonts, textvariable=self.tamper,
                                         bg_key="surface", height=34, width=120)
        self.tamper_entry.grid(row=0, column=9, sticky="ew")
        self._add_custom(self.tamper_entry)
        row_a.columnconfigure(9, weight=1)

        row_b = self._frame(ob, bg="surface")
        row_b.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        self._label(row_b, "Header", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.header_entry = RoundedEntry(row_b, palette, fonts, textvariable=self.header,
                                         bg_key="surface", height=34, width=130)
        self.header_entry.grid(row=0, column=1, sticky="w")
        self._add_custom(self.header_entry)
        self._label(row_b, "Proxy", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=2, sticky="w", padx=(10, 6))
        self.proxy_entry = RoundedEntry(row_b, palette, fonts, textvariable=self.proxy,
                                        bg_key="surface", height=34, width=150)
        self.proxy_entry.grid(row=0, column=3, sticky="w")
        self._add_custom(self.proxy_entry)
        self._label(row_b, "Database type", font_key="small_bold", fg="fg_muted",
                    bg="surface").grid(row=0, column=4, sticky="w", padx=(10, 6))
        ttk.Combobox(row_b, textvariable=self.dbms, values=DBMS_CHOICES, state="readonly",
                     width=14).grid(row=0, column=5, sticky="w")
        self.report_check = Toggle(row_b, self.save_attack_report, "Save HTML report",
                                   palette, fonts, accent=self.accent, bg_key="surface",
                                   font_key="small")
        self.report_check.grid(row=0, column=6, sticky="w", padx=(14, 0))
        self._add_custom(self.report_check)
        row_b.columnconfigure(7, weight=1)

        self.detail_row = self._frame(ob, bg="surface")
        self.detail_row.grid(row=2, column=0, sticky="ew", pady=(6, 0))
        self.database_label = self._label(self.detail_row, "Database name", font_key="small_bold",
                                          fg="fg_muted", bg="surface")
        self.database_box = RoundedEntry(self.detail_row, palette, fonts,
                                         textvariable=self.database, bg_key="surface",
                                         height=34, width=160)
        self.table_label = self._label(self.detail_row, "Table name", font_key="small_bold",
                                       fg="fg_muted", bg="surface")
        self.table_box = RoundedEntry(self.detail_row, palette, fonts,
                                      textvariable=self.table, bg_key="surface",
                                      height=34, width=160)
        self.extra_label = self._label(self.detail_row, "Extra options", font_key="small_bold",
                                       fg="fg_muted", bg="surface")
        self.extra_box = RoundedEntry(self.detail_row, palette, fonts,
                                      textvariable=self.extra_options, bg_key="surface",
                                      height=34, width=420)
        for entry in (self.database_box, self.table_box, self.extra_box):
            self._add_custom(entry)
        self.detail_row.grid_remove()
        options_card.fit()

        actions = self._frame(right, bg="bg")
        actions.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        self.attack_run_button = PillButton(actions, "Run", palette, fonts,
                                            command=self.attack_start, accent=self.accent,
                                            kind="primary", bg_key="bg", height=34)
        self.attack_run_button.pack(side="left")
        self._add_custom(self.attack_run_button)
        self.attack_stop_button = PillButton(actions, "Stop", palette, fonts,
                                             command=self.attack_stop, kind="secondary",
                                             bg_key="bg", height=34)
        self.attack_stop_button.state(["disabled"])
        self.attack_stop_button.pack(side="left", padx=(8, 0))
        self._add_custom(self.attack_stop_button)
        self.attack_save_button = PillButton(actions, "Save log\u2026", palette, fonts,
                                             command=self.save_attack_log, kind="secondary",
                                             bg_key="bg", height=34)
        self.attack_save_button.state(["disabled"])
        self.attack_save_button.pack(side="left", padx=(8, 0))
        self._add_custom(self.attack_save_button)
        self.attack_copy_button = PillButton(actions, "Copy command", palette, fonts,
                                             command=self.copy_command, kind="ghost",
                                             bg_key="bg", height=34)
        self.attack_copy_button.pack(side="left", padx=(8, 0))
        self._add_custom(self.attack_copy_button)
        clear_btn = PillButton(actions, "Clear", palette, fonts, command=self.clear_attack,
                               kind="ghost", bg_key="bg", height=34)
        clear_btn.pack(side="left", padx=(8, 0))
        self._add_custom(clear_btn)
        self.attack_verdict = self._label(actions, "Ready.", font_key="small",
                                          fg="fg_muted", bg="bg")
        self.attack_verdict.pack(side="right", pady=(8, 0))

        self.attack_progress = Shimmer(right, palette, accent=self.accent, bg_key="bg", height=4)
        self.attack_progress.grid(row=3, column=0, sticky="ew", pady=(7, 0))
        self._add_custom(self.attack_progress)

        chips = self._frame(right, bg="bg")
        chips.grid(row=4, column=0, sticky="ew", pady=(7, 0))
        self._chips = []
        chip_specs = (
            ("Status", self.attack_status, 140),
            ("Parameter", self.chip_parameter, 110),
            ("Injection", self.chip_injection, 170),
            ("Database", self.chip_dbms, 115),
            ("Requests", self.chip_requests, 80),
        )
        chip_weights = (100, 85, 155, 100, 75)
        for index, (title, variable, max_width) in enumerate(chip_specs):
            chips.columnconfigure(index, weight=chip_weights[index])
            chip = Chip(chips, title, variable, palette, fonts, accent=self.accent,
                        bg_key="bg", max_value=max_width, stretch=True)
            chip.grid(row=0, column=index, sticky="ew", padx=(0, 8) if index < len(chip_specs) - 1 else 0)
            self._add_custom(chip)
            self._chips.append(chip)

        self.attack_panes = ttk.PanedWindow(right, orient="vertical")
        self.attack_panes.grid(row=5, column=0, sticky="nsew", pady=(8, 0))

        console_card = self._card(self.attack_panes, fill_key="log_bg", border_key="border",
                                  bg_key="bg", radius=16, padding=10, width=760, height=120)
        cb = console_card.body
        cb.rowconfigure(0, weight=1)
        cb.columnconfigure(0, weight=1)
        self.console = tk.Text(cb, wrap="none", relief="flat", bd=0, highlightthickness=0,
                               font=fonts["console"], background=palette["log_bg"],
                               foreground=palette["log_fg"], insertbackground=palette["log_fg"],
                               padx=2, pady=2)
        self._track(self.console, {"bg": "log_bg", "fg": "log_fg",
                                   "insertbackground": "log_fg",
                                   "selectbackground": "@accent",
                                   "selectforeground": "@on_accent"})
        for tag, colour in theme.CONSOLE_TAGS.items():
            self.console.tag_configure(tag, foreground=colour)
        console_scroll = ttk.Scrollbar(cb, orient="vertical", command=self.console.yview,
                                       style="Log.Vertical.TScrollbar")
        self.console.configure(yscrollcommand=console_scroll.set)
        self.console.grid(row=0, column=0, sticky="nsew")
        console_scroll.grid(row=0, column=1, sticky="ns")
        self.console.configure(state="disabled")

        findings_card = self._card(self.attack_panes, fill_key="surface", border_key="border",
                                   bg_key="bg", radius=16, padding=8, width=760, height=150)
        fb = findings_card.body
        fb.columnconfigure(0, weight=1)
        fb.rowconfigure(1, weight=1)
        self._label(fb, "FINDINGS", font_key="eyebrow", fg="fg_muted", bg="surface",
                    anchor="w").grid(row=0, column=0, sticky="w", pady=(0, 6))
        found_frame = self._frame(fb, bg="surface")
        found_frame.grid(row=1, column=0, sticky="nsew")
        found_frame.rowconfigure(0, weight=1)
        found_frame.columnconfigure(0, weight=1)
        self.attack_tree = ttk.Treeview(found_frame, columns=("item", "detail"),
                                        show="headings", selectmode="browse")
        self.attack_tree.heading("item", text="Found")
        self.attack_tree.heading("detail", text="Detail")
        self.attack_tree.column("item", width=150, anchor="w", stretch=False)
        self.attack_tree.column("detail", width=640, anchor="w", stretch=True)
        found_scroll = ttk.Scrollbar(found_frame, orient="vertical",
                                     command=self.attack_tree.yview)
        found_side = ttk.Scrollbar(found_frame, orient="horizontal",
                                   command=self.attack_tree.xview)
        self.attack_tree.configure(yscrollcommand=found_scroll.set,
                                   xscrollcommand=found_side.set)
        self.attack_tree.grid(row=0, column=0, sticky="nsew")
        found_scroll.grid(row=0, column=1, sticky="ns")
        found_side.grid(row=1, column=0, sticky="ew")
        self.attack_tree.bind("<<TreeviewSelect>>", self._restyle_attack_rows)

        empty = self._frame(found_frame, bg="surface")
        self._label(empty, "\u25ce", font_key="title", fg="fg_faint", bg="surface").pack()
        self.attack_empty_title = self._label(empty, "No results yet", font_key="body_bold",
                                              fg="fg_muted", bg="surface")
        self.attack_empty_title.pack(pady=(4, 0))
        self.attack_empty_note = self._label(empty, "Run the engine to see findings here.",
                                             font_key="small", fg="fg_faint", bg="surface")
        self.attack_empty_note.pack()
        self.attack_empty_frame = empty
        self._show_attack_empty("No results yet", "Run the engine to see findings here.")

        self.attack_panes.add(console_card, weight=3)
        self.attack_panes.add(findings_card, weight=2)

    def _show_attack_empty(self, title, note):
        try:
            self.attack_empty_title.configure(text=title)
            self.attack_empty_note.configure(text=note)
            self.attack_empty_frame.place(relx=0.5, rely=0.5, anchor="center")
            self.attack_empty_frame.lift()
        except tk.TclError:
            pass

    def _hide_attack_empty(self):
        try:
            self.attack_empty_frame.place_forget()
        except tk.TclError:
            pass

    # ── attack: behaviour ───────────────────────────────────────────────────
    def _set_attack_goal(self, goal):
        self.attack_goal.set(goal)
        self._on_attack_goal_change()

    def _on_attack_goal_change(self):
        goal = self.attack_goal.get()
        self.goal_nav.select(goal)

        for widget in (self.database_label, self.database_box, self.table_label,
                       self.table_box, self.extra_label, self.extra_box):
            widget.grid_forget()
        for column in range(0, 9):
            try:
                self.detail_row.columnconfigure(column, weight=0)
            except tk.TclError:
                pass

        if goal == "table":
            self.database_label.grid(row=0, column=0, sticky="w", padx=(0, 6))
            self.database_box.grid(row=0, column=1, sticky="w")
            self.table_label.grid(row=0, column=2, sticky="w", padx=(14, 6))
            self.table_box.grid(row=0, column=3, sticky="w")
            self.detail_row.grid()
        elif goal == "own":
            self.extra_label.grid(row=0, column=0, sticky="w", padx=(0, 6))
            self.extra_box.grid(row=0, column=1, columnspan=8, sticky="ew")
            self.detail_row.columnconfigure(1, weight=1)
            self.detail_row.grid()
        else:
            self.detail_row.grid_remove()
        if getattr(self, "options_card", None) is not None:
            self.options_card.fit()

    def _attack_request(self):
        report = ""
        if self.save_attack_report.get():
            folder = self.out_dir.get().strip()
            if folder:
                # A new name per run, so an older report is never overwritten.
                report = os.path.join(
                    folder, "gensql-attack-report-%s.html" % time.strftime("%Y%m%d-%H%M%S"))
        return AttackRequest(
            goal=self.attack_goal.get(),
            url=self.target_url.get().strip(),
            authorised=bool(self.authorised.get()),
            method=self.method.get(),
            data=self.post_data.get().strip(),
            cookie=self.cookie.get().strip(),
            header=self.header.get().strip(),
            param=self.param.get().strip(),
            level=self.level.get().strip(),
            risk=self.risk.get().strip(),
            technique=self.technique.get().strip(),
            tamper=self.tamper.get().strip(),
            proxy=self.proxy.get().strip(),
            dbms=self.dbms.get().strip(),
            database=self.database.get().strip(),
            table=self.table.get().strip(),
            extra=self.extra_options.get().strip(),
            report=report,
        )

    def _clear_target_error(self):
        try:
            if self.target_error.cget("text"):
                self.target_error.configure(text="")
        except (tk.TclError, AttributeError):
            pass

    def _on_permission(self):
        if self.authorised.get():
            self.target_error.configure(text="")

    def attack_start(self):
        if self.attack_worker and self.attack_worker.is_alive():
            return
        if self.save_attack_report.get() and self.out_dir.get().strip():
            try:
                os.makedirs(self.out_dir.get().strip(), exist_ok=True)
            except OSError as error:
                messagebox.showerror(APP_NAME, "Could not create the report folder: %s" % error)
                return
        request = self._attack_request()
        try:
            command = attack.build_command(request)
        except ValueError as error:
            self.target_error.configure(text=str(error))
            messagebox.showwarning(APP_NAME, str(error))
            return
        self.target_error.configure(text="")

        self.clear_attack()
        self.attack_result = None
        self.attack_cancel.clear()
        self.attack_command.set(attack.command_text(command))
        self.attack_status.set("Running\u2026")
        self.attack_verdict.configure(text="Working\u2026")
        self.attack_run_button.state(["disabled"])
        self.attack_stop_button.state(["!disabled"])
        self.attack_save_button.state(["disabled"])
        self.attack_progress.start()
        self._hide_attack_empty()
        self._console_line("Command: %s" % self.attack_command.get(), tag="command")

        self.attack_worker = threading.Thread(target=self._attack_work, args=(request,), daemon=True)
        self.attack_worker.start()

    def _attack_work(self, request):
        try:
            self.attack_result = attack.run(
                request,
                emit=lambda line: self.events.put(("a/log", line)),
                cancel=self.attack_cancel,
            )
            self.events.put(("a/done", self.attack_result))
        except Exception as error:  # noqa: BLE001 - shown to the user
            self.events.put(("a/error", "%s: %s" % (type(error).__name__, error)))

    def attack_stop(self):
        if self.attack_worker and self.attack_worker.is_alive():
            self.attack_cancel.set()
            self.attack_status.set("Stopping\u2026")
            self.attack_verdict.configure(text="Stopping\u2026")

    def _attack_done(self, result):
        self.attack_result = result
        self.attack_progress.stop()
        self.attack_run_button.state(["!disabled"])
        self.attack_stop_button.state(["disabled"])
        self.attack_save_button.state(["!disabled"])

        summary = result.summary
        self.attack_status.set(attack.verdict(summary, cancelled=result.cancelled,
                                             exit_code=result.exit_code))
        self.chip_parameter.set(str(summary.get("parameter") or "\u2014"))
        kinds = summary.get("types") or []
        self.chip_injection.set(", ".join(str(kind) for kind in kinds) or "\u2014")
        self.chip_dbms.set(str(summary.get("dbms") or "\u2014"))
        self.chip_requests.set(str(summary["requests"]) if summary.get("requests") else "\u2014")
        self.attack_verdict.configure(text=summary.get("verdict", "Done."))

        rows = attack.finding_rows(summary)
        self._attack_row_tags = {}
        for label, value in rows:
            tag = "key" if label in ("Parameter", "Database") else (
                "problem" if label == "Problem" else "plain")
            item = self.attack_tree.insert("", "end", values=(label, value), tags=(tag,))
            self._attack_row_tags[item] = tag
        if rows:
            self._hide_attack_empty()
        else:
            item = self.attack_tree.insert("", "end", values=("Result", self.attack_status.get()),
                                           tags=("plain",))
            self._attack_row_tags[item] = "plain"
            self._show_attack_empty("No findings", self.attack_status.get())

        self._console_line("")
        self._console_line("== %s" % self.attack_status.get(),
                           tag="success" if summary.get("vulnerable") else "info")

    def _restyle_attack_rows(self, _event=None):
        try:
            selection = self.attack_tree.selection()
            active = selection[0] if selection else None
            for item in self.attack_tree.get_children():
                tag = "selected" if item == active else self._attack_row_tags.get(item, "plain")
                if tuple(self.attack_tree.item(item, "tags")) != (tag,):
                    self.attack_tree.item(item, tags=(tag,))
        except tk.TclError:
            pass

    def _attack_failed(self, message):
        self.attack_progress.stop()
        self.attack_run_button.state(["!disabled"])
        self.attack_stop_button.state(["disabled"])
        self.attack_status.set("The engine could not run.")
        self.attack_verdict.configure(text="Stopped.")
        self._console_line(message, tag="error")
        self._show_attack_empty("The engine could not run", message[:80])
        messagebox.showerror(APP_NAME, message)

    def _console_line(self, text, tag=None):
        if tag is None:
            tag = _console_tag(text)
        self.attack_lines.append(str(text))
        self.console.configure(state="normal")
        self.console.insert("end", str(text) + "\n", tag)
        lines = int(self.console.index("end-1c").split(".")[0])
        if lines > 5000:
            self.console.delete("1.0", "1000.0")
        self.console.see("end")
        self.console.configure(state="disabled")

    def clear_attack(self):
        self.attack_lines = []
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        self.console.configure(state="disabled")
        self.attack_tree.delete(*self.attack_tree.get_children())
        self._attack_row_tags = {}
        for variable in (self.chip_parameter, self.chip_injection, self.chip_dbms):
            variable.set("\u2014")
        self.chip_requests.set("0")
        self.attack_status.set("Ready.")
        self.attack_verdict.configure(text="Ready.")
        self._show_attack_empty("No results yet", "Run the engine to see findings here.")

    def copy_command(self):
        if not self.authorised.get():
            messagebox.showwarning(
                APP_NAME, "Tick the permission box before you copy or run a command.")
            return
        request = self._attack_request()
        try:
            text = attack.command_text(attack.build_command(request))
        except ValueError as error:
            messagebox.showwarning(APP_NAME, str(error))
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        self.attack_status.set("Command copied.")
        self._console_line("Command: %s" % text, tag="command")
        self.toast.show("Command copied to the clipboard", "info")

    def save_attack_log(self):
        if not self.attack_lines:
            if self.section == "attack":
                messagebox.showinfo(APP_NAME, "Run the attack engine first.")
            return
        path = filedialog.asksaveasfilename(
            title="Save attack log",
            defaultextension=".log",
            initialfile="gensql-attack.log",
            initialdir=self.out_dir.get() or os.getcwd(),
            filetypes=[("Log file", "*.log"), ("Text", "*.txt"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("GenSQL attack log\n")
                if self.attack_command.get():
                    handle.write("Command: %s\n" % self.attack_command.get())
                handle.write("\n".join(self.attack_lines))
                handle.write("\n")
        except OSError as error:
            messagebox.showerror(APP_NAME, "Could not write the log: %s" % error)
            return
        self.toast.show("Attack log saved to %s" % os.path.basename(path), "success")

    # ── closing ─────────────────────────────────────────────────────────────
    def _on_close(self):
        busy = (self.worker and self.worker.is_alive()) or (
            self.attack_worker and self.attack_worker.is_alive()
        )
        if busy:
            if not messagebox.askyesno(APP_NAME, "A scan is running. Quit anyway?"):
                return
            self.cancel_event.set()
            self.attack_cancel.set()
        self.destroy()


# ── helpers ─────────────────────────────────────────────────────────────────

def _console_tag(line):
    text = str(line)
    lowered = text.lower()
    if "[ERROR]" in text or "[CRITICAL]" in text:
        return "error"
    # A negative result must not look green, even though it contains "injectable".
    for marker in ("does not seem to be injectable", "not injectable", "not vulnerable",
                   "no injection", "not found"):
        if marker in lowered:
            return "muted"
    if "[WARNING]" in text:
        return "warn"
    if "[ + ]" in text or "injectable" in text or "vulnerable" in text \
            or "identified the following" in text:
        return "success"
    if text.startswith("Command:") or text.startswith("== "):
        return "command"
    return "info"


def _int(variable, fallback):
    """Read a spinbox value without blowing up on an empty or invalid entry."""
    try:
        value = int(variable.get())
        return value if value > 0 else fallback
    except Exception:  # noqa: BLE001 - a cleared spinbox is not an error
        return fallback


def open_path(path):
    """Open a file or folder in the desktop's default app."""
    try:
        if sys.platform == "darwin":
            subprocess.run(["open", path])
        elif os.name == "nt":
            os.startfile(path)  # noqa: S606 - documented Windows API
        else:
            subprocess.run(["xdg-open", path])
    except Exception:  # noqa: BLE001 - opening a folder must never crash the app
        pass


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
