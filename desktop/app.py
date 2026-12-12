"""The window: defense checks and authorised testing in one app."""

import os
import queue
import subprocess
import sys
import threading
import traceback

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from desktop import attack, controller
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

APP_NAME = "GenSQL Defense"
SUBTITLE = "checks for your own code and website  ·  testing for systems you may test"
MONO_FONT = {"darwin": "Menlo", "win32": "Consolas"}.get(sys.platform, "DejaVu Sans Mono")
VERSION = "1.2.0"

COLORS = {
    "CRITICAL": "#a21caf",
    "HIGH": "#c62828",
    "MEDIUM": "#b45309",
    "LOW": "#1d4ed8",
    "INFO": "#4b5563",
}

GRADE_COLORS = {
    "A+": "#0f9d58", "A": "#1a9e4b", "B": "#7cb342",
    "C": "#f9a825", "D": "#ef6c00", "E": "#d84315", "F": "#c62828",
}

PALETTES = {
    "light": {
        "bg": "#f5f6f8", "panel": "#ffffff", "fg": "#1b2430", "muted": "#5b6674",
        "border": "#dfe3ea", "field": "#ffffff", "text_bg": "#fbfbfd",
        "log_bg": "#1f2430", "log_fg": "#d7dbe3", "accent": "#1d4ed8",
        "attack": "#c62828", "sel": "#e8edf6", "chip": "#eef1f6",
    },
    "dark": {
        "bg": "#161a20", "panel": "#1e242c", "fg": "#e6e9ee", "muted": "#98a2b3",
        "border": "#2b333d", "field": "#232a33", "text_bg": "#1b2129",
        "log_bg": "#0f1318", "log_fg": "#cfd6e0", "accent": "#7aa2f7",
        "attack": "#ef5350", "sel": "#232b36", "chip": "#1e242c",
    },
}

CONSOLE_TAGS = {
    "info": "#cfd6e0",
    "success": "#7bd88f",
    "warn": "#f0c674",
    "error": "#ff7b72",
    "command": "#8ab4f8",
    "muted": "#7c8798",
}


def _hex_to_rgb(value):
    value = value.lstrip("#")
    return tuple(int(value[index:index + 2], 16) for index in (0, 2, 4))


def blend_colour(start, end, amount):
    """Mix two colours. amount 0 gives start, 1 gives end."""
    amount = max(0.0, min(1.0, amount))
    first = _hex_to_rgb(start)
    second = _hex_to_rgb(end)
    return "#%02x%02x%02x" % tuple(
        int(round(a + (b - a) * amount)) for a, b in zip(first, second)
    )


def detect_theme():
    """Follow the desktop: dark on macOS dark mode, Windows dark apps, dark GTK."""
    try:
        if sys.platform == "darwin":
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


HELP_TEXT = """How to use it

The window has two parts. Pick one at the top.

DEFENSE - for your own code and your own website
  1. Choose a check on the left. Quick scan is the one to start with.
  2. Point it at your project folder (Browse), or paste your own site's
     address for the website check.
  3. Press Run. The table fills in as findings arrive; click a row to read
     what the problem is and how to fix it.

ATTACK - only for systems you own or have written permission to test
  1. Choose a goal on the left, for example Quick check.
  2. Type the target address. Tick the permission box.
  3. Press Run. The console shows the live output. The table lists what the
     engine found: the parameter, the injection type, the database and more.

Nothing leaves your machine. The code checks only read files. The website
check sends three ordinary requests and one TLS handshake, with no attack
payloads. The attack engine sends test payloads to the one address you give
it, so use it only where you are allowed to do so.
"""

ABOUT_TEXT = (
    "%s %s\nbuilt by Jeevraj\n\n"
    "Two tools in one window.\n"
    "  Defense - 99 rules across injection, secrets, configuration,\n"
    "  cryptography, authentication and exposure, plus a passive site check\n"
    "  and a dependency audit.\n"
    "  Attack - the GenSQL engine: injection detection, database listing,\n"
    "  data extraction and WAF bypass, for systems you may test.\n\n"
    "Standard library only. Nothing is sent anywhere except the one target\n"
    "you ask it to look at."
)


class Nav:
    """The left-hand list of choices, with a coloured bar on the active row."""

    def __init__(self, parent, palette, accent, command):
        self.palette = palette
        self.accent = accent
        self.command = command
        self.frame = tk.Frame(parent, bg=palette["bg"])
        self.rows = {}
        self.selected = None

    def add(self, key, label, note=""):
        row = tk.Frame(self.frame, bg=self.palette["bg"], cursor="hand2")
        row.pack(fill="x", pady=1)
        bar = tk.Frame(row, width=3, bg=self.palette["bg"])
        bar.pack(side="left", fill="y")
        text = tk.Label(
            row, text=label, anchor="w", justify="left",
            bg=self.palette["bg"], fg=self.palette["fg"],
            font=("Helvetica", 13), padx=10, pady=7, cursor="hand2",
        )
        text.pack(side="left", fill="x", expand=True)
        hint = None
        if note:
            hint = tk.Label(
                row, text=note, anchor="w", justify="left",
                bg=self.palette["bg"], fg=self.palette["muted"],
                font=("Helvetica", 10), padx=10, pady=(0, 7), cursor="hand2",
            )
            hint.pack(side="left", fill="x", expand=True)
        self.rows[key] = (row, bar, text, hint)
        for widget in (row, bar, text) + ((hint,) if hint else ()):
            widget.bind("<Button-1>", lambda _event, k=key: self.command(k))
        for widget in (row, text) + ((hint,) if hint else ()):
            widget.bind("<Enter>", lambda _event, k=key: self.hover(k, True))
            widget.bind("<Leave>", lambda _event, k=key: self.hover(k, False))

    def hover(self, key, inside):
        if key == self.selected:
            return
        background = self.palette["sel"] if inside else self.palette["bg"]
        for widget in self.rows[key][:1] + self.rows[key][2:]:
            if widget is not None:
                widget.configure(bg=background)

    def select(self, key):
        for name, (row, bar, text, hint) in self.rows.items():
            active = name == key
            background = self.palette["sel"] if active else self.palette["bg"]
            for widget in (row, text, hint):
                if widget is not None:
                    widget.configure(bg=background)
            bar.configure(bg=self.accent if active else self.palette["bg"])
            text.configure(fg=self.palette["fg"] if active else self.palette["muted"])
        self.selected = key


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1280x840")
        self.minsize(1200, 700)

        self.events = queue.Queue()
        self.cancel_event = threading.Event()
        self.worker = None
        self.result = None

        self.attack_cancel = threading.Event()
        self.attack_worker = None
        self.attack_result = None
        self.attack_lines = []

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

        self.chip_parameter = tk.StringVar(value="—")
        self.chip_injection = tk.StringVar(value="—")
        self.chip_dbms = tk.StringVar(value="—")
        self.chip_requests = tk.StringVar(value="0")
        self.attack_status = tk.StringVar(value="Ready.")

        self.theme = detect_theme()
        self.palette = PALETTES[self.theme]
        self.accents = {"defense": self.palette["accent"], "attack": self.palette["attack"]}
        self.accent = self.accents["defense"]
        self._accent_job = None
        self._indicator_job = None
        self._indicator_x = 0.0
        self._indicator_width = 0.0
        self._indicator_retries = 0
        self._accent_widgets = []

        self.configure(background=self.palette["bg"])
        self._build_style()
        self._build_menu()
        self._build_status_bar()
        self._build_header()
        self._build_sections()
        self.show_section("defense")
        self._on_mode_change()
        self._on_attack_goal_change()
        self._centre()
        self.after_idle(self._sync_indicator)
        self.after(90, self._drain)

    # ── chrome ──────────────────────────────────────────────────────────────
    def _build_style(self):
        style = ttk.Style(self)
        self._style = style
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        palette = self.palette
        base = ("Helvetica", 13)
        style.configure(
            ".",
            font=base,
            background=palette["bg"],
            foreground=palette["fg"],
            fieldbackground=palette["field"],
        )
        style.configure("TFrame", background=palette["bg"])
        style.configure("TLabel", background=palette["bg"], foreground=palette["fg"])
        style.configure("Sub.TLabel", background=palette["bg"], foreground=palette["muted"],
                        font=("Helvetica", 11))
        style.configure("Head.TLabel", font=("Helvetica", 17, "bold"),
                        background=palette["bg"], foreground=palette["fg"])
        style.configure("Grade.TLabel", font=("Helvetica", 30, "bold"),
                        background=palette["bg"], foreground=palette["fg"])
        style.configure("TCheckbutton", background=palette["bg"], foreground=palette["fg"])
        style.map("TCheckbutton",
                  background=[("active", palette["bg"])],
                  foreground=[("disabled", palette["muted"])])
        style.configure("TButton", padding=(10, 6))
        style.configure("TEntry", fieldbackground=palette["field"], foreground=palette["fg"],
                        insertcolor=palette["fg"], bordercolor=palette["border"])
        style.configure("TCombobox", fieldbackground=palette["field"], foreground=palette["fg"])
        style.configure("TSpinbox", fieldbackground=palette["field"], foreground=palette["fg"])
        style.configure("Treeview", background=palette["panel"], fieldbackground=palette["panel"],
                        foreground=palette["fg"], rowheight=26, font=("Helvetica", 12),
                        bordercolor=palette["border"])
        style.configure("Treeview.Heading", background=palette["chip"], foreground=palette["fg"],
                        font=("Helvetica", 11, "bold"), relief="flat")
        style.map("Treeview", background=[("selected", palette["accent"])],
                  foreground=[("selected", "#ffffff")])
        style.configure("TProgressbar", background=palette["accent"])
        style.configure("Mode.TButton", anchor="w", padding=(12, 9))
        style.configure("Run.TButton", font=("Helvetica", 13, "bold"), padding=(16, 8))
        style.configure("Stop.TButton", padding=(12, 8))
        style.configure("TSeparator", background=palette["border"])

    def _build_menu(self):
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Save report as...", command=self.save_report, accelerator="Cmd+S")
        file_menu.add_command(label="Save attack log as...", command=self.save_attack_log)
        file_menu.add_command(label="Open report folder", command=self.open_report_folder)
        file_menu.add_separator()
        file_menu.add_command(label="Quit", command=self.destroy, accelerator="Cmd+Q")
        menubar.add_cascade(label="File", menu=file_menu)

        view_menu = tk.Menu(menubar, tearoff=0)
        view_menu.add_command(label="Defense", command=lambda: self.show_section("defense"),
                              accelerator="Cmd+1")
        view_menu.add_command(label="Attack", command=lambda: self.show_section("attack"),
                              accelerator="Cmd+2")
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
        self.bind("<Command-1>", lambda _event: self.show_section("defense"))
        self.bind("<Control-1>", lambda _event: self.show_section("defense"))
        self.bind("<Command-2>", lambda _event: self.show_section("attack"))
        self.bind("<Control-2>", lambda _event: self.show_section("attack"))
        self.bind("<F1>", lambda _event: self.show_help())
        for sequence in ("<Command-Return>", "<Control-Return>"):
            self.bind(sequence, lambda _event: self._run_current())

    def show_help(self):
        messagebox.showinfo(APP_NAME, HELP_TEXT)

    def about(self):
        messagebox.showinfo(APP_NAME, ABOUT_TEXT % (APP_NAME, VERSION))

    def _centre(self):
        self.update_idletasks()
        width = self.winfo_width() or 1200
        height = self.winfo_height() or 820
        x = max(0, (self.winfo_screenwidth() - width) // 2)
        y = max(0, (self.winfo_screenheight() - height) // 2 - 20)
        self.geometry("+%d+%d" % (x, y))

    def _build_header(self):
        palette = self.palette
        header = tk.Frame(self, bg=palette["bg"])
        header.pack(fill="x", padx=20, pady=(16, 4))

        self.brand = tk.Label(header, text="GenSQL", bg=palette["bg"], fg=self.accent,
                              font=("Helvetica", 22, "bold"))
        self.brand.pack(side="left")
        tk.Label(header, text=SUBTITLE, bg=palette["bg"], fg=palette["muted"],
                 font=("Helvetica", 11)).pack(side="left", padx=(14, 0), pady=(10, 0))

        for text, command in (("About", self.about), ("How to use it", self.show_help)):
            link = tk.Label(header, text=text, bg=palette["bg"], fg=palette["muted"],
                            font=("Helvetica", 11), cursor="hand2", padx=8, pady=6)
            link.pack(side="right", padx=(4, 0))
            link.bind("<Button-1>", lambda _event, c=command: c())

        self.tabs_bar = tk.Frame(self, bg=palette["bg"])
        self.tabs_bar.pack(fill="x", padx=20, pady=(10, 0))
        self.tab_widgets = {}
        for key, label, colour in (
            ("defense", "Defense", self.accents["defense"]),
            ("attack", "Attack", self.accents["attack"]),
        ):
            holder = tk.Frame(self.tabs_bar, bg=palette["bg"], cursor="hand2")
            holder.pack(side="left", padx=(0, 22))
            text = tk.Label(holder, text=label, bg=palette["bg"], fg=palette["muted"],
                            font=("Helvetica", 15, "bold"), padx=2, pady=6, cursor="hand2")
            text.pack()
            self.tab_widgets[key] = (holder, text, colour)
            for widget in (holder, text):
                widget.bind("<Button-1>", lambda _event, k=key: self.show_section(k))
                widget.bind("<Enter>", lambda _event, k=key: self._tab_hover(k, True))
                widget.bind("<Leave>", lambda _event, k=key: self._tab_hover(k, False))

        self.tab_indicator = tk.Frame(self.tabs_bar, height=3, bg=self.accent)
        self.tabs_bar.bind("<Configure>", self._sync_indicator)

        tk.Frame(self, height=1, bg=palette["border"]).pack(fill="x", padx=20, pady=(0, 10))

    def _build_sections(self):
        self.body = ttk.Frame(self, padding=(16, 0, 16, 6))
        self.body.pack(fill="both", expand=True)

        self.sections = {
            "defense": ttk.Frame(self.body),
            "attack": ttk.Frame(self.body),
        }
        self._build_defense(self.sections["defense"])
        self._build_attack(self.sections["attack"])

    def _build_status_bar(self):
        palette = self.palette
        tk.Frame(self, height=1, bg=palette["border"]).pack(fill="x", side="bottom")
        bar = tk.Frame(self, bg=palette["bg"])
        bar.pack(fill="x", side="bottom", padx=20, pady=6)
        engine = attack.engine_path()
        self.engine_label = tk.Label(
            bar,
            text="Engine: %s" % (os.path.basename(engine) if engine else "not found next to this build"),
            bg=palette["bg"], fg=palette["muted"], font=("Helvetica", 10),
        )
        self.engine_label.pack(side="left")
        tk.Label(bar, text="Reports: %s" % self.out_dir.get(), bg=palette["bg"],
                 fg=palette["muted"], font=("Helvetica", 10)).pack(side="right")

    def show_section(self, key):
        if key not in self.sections:
            return
        self.section = key
        for name, frame in self.sections.items():
            if name == key:
                frame.pack(fill="both", expand=True)
            else:
                frame.pack_forget()
        for name, (_holder, text, colour) in self.tab_widgets.items():
            text.configure(fg=colour if name == key else self.palette["muted"])
        self._animate_indicator(key)
        self._animate_accent(self.accents[key])

    def _tab_hover(self, key, inside):
        _holder, text, colour = self.tab_widgets[key]
        if key == self.section:
            text.configure(fg=colour)
        else:
            text.configure(fg=self.palette["fg"] if inside else self.palette["muted"])

    # ── the section colour: blue for defense, red for attack ────────────────
    def _apply_accent(self, colour, final=False):
        self.accent = colour
        if self.brand.winfo_exists():
            self.brand.configure(fg=colour)
        if self.tab_indicator.winfo_exists():
            self.tab_indicator.configure(bg=colour)
        for widget in self._accent_widgets:
            if widget.winfo_exists():
                widget.configure(fg=colour)
        softer = blend_colour(colour, "#ffffff" if self.theme == "light" else "#000000", 0.18)
        self._style.configure("Run.TButton", background=colour, foreground="#ffffff")
        self._style.map(
            "Run.TButton",
            background=[("disabled", self.palette["muted"]), ("active", softer)],
            foreground=[("disabled", "#ffffff")],
        )
        self._style.configure("TProgressbar", background=colour)
        if final:
            self._style.map("Treeview", background=[("selected", colour)])

    def _animate_accent(self, target):
        if self._accent_job is not None:
            try:
                self.after_cancel(self._accent_job)
            except tk.TclError:
                pass
            self._accent_job = None
        start = self.accent
        if start.lower() == target.lower():
            self._apply_accent(target, final=True)
            return

        steps = 14

        def step(index):
            if not self.winfo_exists():
                return
            amount = index / float(steps)
            eased = amount * amount * (3.0 - 2.0 * amount)
            self._apply_accent(blend_colour(start, target, eased), final=(index == steps))
            if index < steps:
                self._accent_job = self.after(16, lambda: step(index + 1))
            else:
                self._accent_job = None

        step(0)

    def _sync_indicator(self, _event=None):
        """Put the underline under the selected tab, after a resize for example."""
        if not self.tab_widgets or self.section not in self.tab_widgets:
            return
        holder = self.tab_widgets[self.section][0]
        if holder.winfo_width() <= 1:
            # The bar is not laid out yet on the first map: try again shortly.
            if self._indicator_retries < 20:
                self._indicator_retries += 1
                self.after(40, self._sync_indicator)
            return
        self._indicator_retries = 0
        if self._indicator_job is not None:
            try:
                self.after_cancel(self._indicator_job)
            except tk.TclError:
                pass
            self._indicator_job = None
        x = holder.winfo_x()
        width = holder.winfo_width()
        height = max(0, self.tabs_bar.winfo_height() - 3)
        self.tab_indicator.place(x=x, y=height, width=max(2, width), height=3)
        self._indicator_x = float(x)
        self._indicator_width = float(width)

    def _animate_indicator(self, key):
        if key not in self.tab_widgets:
            return
        holder = self.tab_widgets[key][0]
        if self._indicator_job is not None:
            try:
                self.after_cancel(self._indicator_job)
            except tk.TclError:
                pass
            self._indicator_job = None
        if holder.winfo_width() <= 1 or self._indicator_width <= 0:
            self.after_idle(self._sync_indicator)
            return

        start_x, start_width = self._indicator_x, self._indicator_width
        target_x, target_width = float(holder.winfo_x()), float(holder.winfo_width())
        steps = 14

        def step(index):
            if not self.winfo_exists():
                return
            amount = index / float(steps)
            eased = amount * amount * (3.0 - 2.0 * amount)
            x = start_x + (target_x - start_x) * eased
            width = start_width + (target_width - start_width) * eased
            height = max(0, self.tabs_bar.winfo_height() - 3)
            self.tab_indicator.place(x=int(round(x)), y=height,
                                     width=max(2, int(round(width))), height=3)
            self._indicator_x, self._indicator_width = x, width
            if index < steps:
                self._indicator_job = self.after(16, lambda: step(index + 1))
            else:
                self._indicator_job = None

        step(0)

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

    # ── defense: the form ───────────────────────────────────────────────────
    def _build_defense(self, parent):
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)

        left = ttk.Frame(parent, width=216)
        left.grid(row=0, column=0, sticky="nsw", padx=(0, 16))
        left.grid_propagate(False)
        heading = tk.Label(left, text="WHAT TO CHECK", bg=self.palette["bg"],
                           fg=self.accent, font=("Helvetica", 10, "bold"))
        heading.pack(anchor="w", pady=(2, 8))
        self._accent_widgets.append(heading)

        self.mode_nav = Nav(left, self.palette, self.palette["accent"], self._set_mode)
        self.mode_nav.frame.pack(fill="x")
        for mode in MODES:
            self.mode_nav.add(mode, MODE_LABELS[mode])

        ttk.Separator(left).pack(fill="x", pady=12)
        ttk.Button(left, text="How to use it", command=self.show_help).pack(fill="x")

        right = ttk.Frame(parent)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(6, weight=1)

        target = ttk.Frame(right)
        target.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        target.columnconfigure(0, weight=1)
        self.target_label = ttk.Label(target, text="Project folder")
        self.target_label.grid(row=0, column=0, sticky="w")
        self.target_entry = ttk.Entry(target, textvariable=self.path)
        self.target_entry.grid(row=1, column=0, sticky="ew", pady=(3, 0))
        self.browse_button = ttk.Button(target, text="Browse...", command=self.browse)
        self.browse_button.grid(row=1, column=1, sticky="e", padx=(8, 0), pady=(3, 0))

        options = ttk.Frame(right)
        options.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        ttk.Label(options, text="Preset").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.preset_box = ttk.Combobox(
            options, textvariable=self.preset,
            values=[PRESET_LABELS[p] for p in PRESETS], state="readonly", width=26,
        )
        self.preset_box.grid(row=0, column=1, sticky="w")
        ttk.Label(options, text="Severity").grid(row=0, column=2, sticky="w", padx=(16, 6))
        self.severity_box = ttk.Combobox(
            options, textvariable=self.min_severity,
            values=["Any severity"] + list(SEVERITIES[1:]), state="readonly", width=14,
        )
        self.severity_box.grid(row=0, column=3, sticky="w")
        ttk.Label(options, text="Threads").grid(row=0, column=4, sticky="w", padx=(16, 6))
        self.jobs_box = ttk.Spinbox(options, from_=1, to=16, textvariable=self.jobs, width=5)
        self.jobs_box.grid(row=0, column=5, sticky="w")
        self.online_check = ttk.Checkbutton(options, text="Check versions online", variable=self.online)
        self.online_check.grid(row=0, column=6, sticky="w", padx=(16, 0))

        actions = ttk.Frame(right)
        actions.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        self.run_button = ttk.Button(actions, text="Run", style="Run.TButton", command=self.start)
        self.run_button.pack(side="left")
        self.cancel_button = ttk.Button(actions, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=(8, 0))
        self.save_button = ttk.Button(actions, text="Save report...", command=self.save_report,
                                      state="disabled")
        self.save_button.pack(side="left", padx=(8, 0))
        self.open_button = ttk.Button(actions, text="Open HTML report", command=self.open_report,
                                      state="disabled")
        self.open_button.pack(side="left", padx=(8, 0))

        status = ttk.Frame(right)
        status.grid(row=3, column=0, sticky="ew", pady=(0, 6))
        self.grade_label = ttk.Label(status, text="", style="Grade.TLabel")
        self.grade_label.pack(side="left", padx=(0, 12))
        self.summary_label = ttk.Label(status, text="Ready.", style="Sub.TLabel")
        self.summary_label.pack(side="left", pady=(10, 0))
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=160)
        self.progress.pack(side="right", pady=(10, 0))

        panes = ttk.PanedWindow(right, orient="vertical")
        panes.grid(row=6, column=0, sticky="nsew")

        table_frame = ttk.Frame(panes)
        columns = ("severity", "rule", "title", "location")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        for column, label, width in (
            ("severity", "Severity", 90),
            ("rule", "Rule", 170),
            ("title", "Issue", 400),
            ("location", "Where", 230),
        ):
            self.tree.heading(column, text=label)
            self.tree.column(column, width=width, anchor="w", stretch=(column == "title"))
        for severity, colour in COLORS.items():
            self.tree.tag_configure(severity, foreground=colour)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        side_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scroll.set, xscrollcommand=side_scroll.set)
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")
        side_scroll.grid(row=1, column=0, sticky="ew")
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)
        panes.add(table_frame, weight=3)

        detail_frame = ttk.Frame(panes)
        self.detail = tk.Text(detail_frame, wrap="word", height=9, relief="flat",
                              padx=12, pady=10, font=("Helvetica", 12),
                              background=self.palette["text_bg"], foreground=self.palette["fg"],
                              insertbackground=self.palette["fg"])
        self.detail.pack(fill="both", expand=True)
        self.detail.configure(state="disabled")
        panes.add(detail_frame, weight=2)

        log_frame = ttk.Frame(right)
        log_frame.grid(row=7, column=0, sticky="ew", pady=(8, 0))
        self.log = tk.Text(log_frame, height=4, wrap="none", relief="flat",
                           font=(MONO_FONT, 11), background=self.palette["log_bg"],
                           foreground=self.palette["log_fg"])
        self.log.pack(fill="x")
        self.log.configure(state="disabled")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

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
            self.online_check.state([] if mode in ("deps", "quick") else ["disabled"])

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
        self.tree.delete(*self.tree.get_children())
        self._set_detail("")
        self._log_clear()
        self.run_button.state(["disabled"])
        self.cancel_button.state(["!disabled"])
        self.save_button.state(["disabled"])
        self.open_button.state(["disabled"])
        self.grade_label.configure(text="")
        self.summary_label.configure(text="Working...")
        self.progress.start(12)

        self.worker = threading.Thread(target=self._work, args=(request,), daemon=True)
        self.worker.start()

    def cancel(self):
        self.cancel_event.set()
        self.summary_label.configure(text="Cancelling...")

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
        self.after(90, self._drain)

    def _done(self, result):
        self.result = result
        self.progress.stop()
        self.run_button.state(["!disabled"])
        self.cancel_button.state(["disabled"])

        if result.report is None:
            self.summary_label.configure(text=result.message or "Done.")
            self.save_button.state(["!disabled"] if result.written else ["disabled"])
            self.grade_label.configure(text="")
            if result.rules:
                self._show_rules(result.rules)
            return

        rows = controller.finding_rows(result.report)
        for row in rows:
            self.tree.insert(
                "", "end",
                values=(row["severity"], row["rule"], row["title"], row["location"]),
                tags=(row["severity"],),
            )
        summary = result.summary
        self.grade_label.configure(
            text=summary["grade"],
            foreground=GRADE_COLORS.get(summary["grade"], "#333333"),
        )
        counts = summary["counts"]
        self.summary_label.configure(
            text="%s   |   %d critical, %d high, %d medium, %d low, %d info"
            % (
                summary["verdict"],
                counts.get("CRITICAL", 0),
                counts.get("HIGH", 0),
                counts.get("MEDIUM", 0),
                counts.get("LOW", 0),
                counts.get("INFO", 0),
            )
        )
        self.save_button.state(["!disabled"])
        self.open_button.state(["!disabled"] if result.written else ["disabled"])
        self._log("%d finding(s) - grade %s (%d/100)" % (len(rows), summary["grade"], summary["score"]))
        if rows:
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)
            self.tree.focus(first)

    def _show_rules(self, rules):
        self.tree.delete(*self.tree.get_children())
        for rule in rules:
            self.tree.insert(
                "", "end",
                values=(rule["severity"], rule["id"], rule["title"], rule["category"]),
                tags=(rule["severity"],),
            )
        self.summary_label.configure(text="%d rules in the catalogue" % len(rules))
        self.save_button.state(["disabled"])

    def _reset_ui(self, message):
        self.progress.stop()
        self.run_button.state(["!disabled"])
        self.cancel_button.state(["disabled"])
        self.summary_label.configure(text=message)

    def show_detail(self, _event=None):
        selection = self.tree.selection()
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
        messagebox.showinfo(APP_NAME, "Saved to %s" % path)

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

        left = ttk.Frame(parent, width=216)
        left.grid(row=0, column=0, sticky="nsw", padx=(0, 16))
        left.grid_propagate(False)
        heading = tk.Label(left, text="WHAT TO DO", bg=self.palette["bg"],
                           fg=self.accent, font=("Helvetica", 10, "bold"))
        heading.pack(anchor="w", pady=(2, 8))
        self._accent_widgets.append(heading)

        self.goal_nav = Nav(left, self.palette, self.palette["attack"], self._set_attack_goal)
        self.goal_nav.frame.pack(fill="x")
        for key, label, _note, _args in GOALS:
            self.goal_nav.add(key, label)

        ttk.Separator(left).pack(fill="x", pady=12)
        ttk.Label(
            left, text="Use the attack engine only on systems you own or have\nwritten permission to test.",
            style="Sub.TLabel", wraplength=190, justify="left",
        ).pack(anchor="w")
        ttk.Button(left, text="How to use it", command=self.show_help).pack(fill="x", pady=(12, 0))

        right = ttk.Frame(parent)
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(7, weight=1)

        target = ttk.Frame(right)
        target.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        target.columnconfigure(0, weight=1)
        ttk.Label(target, text="Target address").grid(row=0, column=0, sticky="w")
        self.target_error = ttk.Label(target, text="", style="Sub.TLabel")
        self.target_error.grid(row=0, column=1, sticky="e")
        ttk.Entry(target, textvariable=self.target_url).grid(
            row=1, column=0, columnspan=2, sticky="ew", pady=(3, 0)
        )
        self.permission_check = ttk.Checkbutton(
            target,
            text="I own this system, or I have written permission to test it.",
            variable=self.authorised,
            command=self._on_permission,
        )
        self.permission_check.grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))

        request_row = ttk.Frame(right)
        request_row.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(request_row, text="Method").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Combobox(request_row, textvariable=self.method, values=("GET", "POST"),
                     state="readonly", width=6).grid(row=0, column=1, sticky="w")
        ttk.Label(request_row, text="Body").grid(row=0, column=2, sticky="w", padx=(12, 6))
        ttk.Entry(request_row, textvariable=self.post_data, width=20).grid(
            row=0, column=3, sticky="ew")
        ttk.Label(request_row, text="Cookie").grid(row=0, column=4, sticky="w", padx=(12, 6))
        ttk.Entry(request_row, textvariable=self.cookie, width=20).grid(
            row=0, column=5, sticky="ew")
        request_row.columnconfigure(3, weight=1)
        request_row.columnconfigure(5, weight=1)

        options_a = ttk.Frame(right)
        options_a.grid(row=2, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(options_a, text="Parameter").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(options_a, textvariable=self.param, width=10).grid(row=0, column=1, sticky="w")
        ttk.Label(options_a, text="Level").grid(row=0, column=2, sticky="w", padx=(12, 6))
        ttk.Combobox(options_a, textvariable=self.level, values=LEVELS, state="readonly",
                     width=3).grid(row=0, column=3, sticky="w")
        ttk.Label(options_a, text="Risk").grid(row=0, column=4, sticky="w", padx=(12, 6))
        ttk.Combobox(options_a, textvariable=self.risk, values=RISKS, state="readonly",
                     width=3).grid(row=0, column=5, sticky="w")
        ttk.Label(options_a, text="Technique").grid(row=0, column=6, sticky="w", padx=(12, 6))
        ttk.Combobox(options_a, textvariable=self.technique, values=TECHNIQUES,
                     state="readonly", width=8).grid(row=0, column=7, sticky="w")
        ttk.Label(options_a, text="Tamper").grid(row=0, column=8, sticky="w", padx=(12, 6))
        ttk.Entry(options_a, textvariable=self.tamper, width=14).grid(row=0, column=9, sticky="ew")
        options_a.columnconfigure(9, weight=1)

        options_b = ttk.Frame(right)
        options_b.grid(row=3, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(options_b, text="Header").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(options_b, textvariable=self.header, width=16).grid(row=0, column=1, sticky="w")
        ttk.Label(options_b, text="Proxy").grid(row=0, column=2, sticky="w", padx=(12, 6))
        ttk.Entry(options_b, textvariable=self.proxy, width=18).grid(row=0, column=3, sticky="w")
        ttk.Label(options_b, text="Database").grid(row=0, column=4, sticky="w", padx=(12, 6))
        ttk.Combobox(options_b, textvariable=self.dbms, values=DBMS_CHOICES,
                     state="readonly", width=16).grid(row=0, column=5, sticky="w")
        self.report_check = ttk.Checkbutton(
            options_b, text="Save HTML report", variable=self.save_attack_report
        )
        self.report_check.grid(row=0, column=6, sticky="w", padx=(14, 0))
        options_b.columnconfigure(7, weight=1)

        detail_row = ttk.Frame(right)
        detail_row.grid(row=4, column=0, sticky="ew", pady=(0, 8))
        self.database_label = ttk.Label(detail_row, text="Database name")
        self.database_box = ttk.Entry(detail_row, textvariable=self.database, width=18)
        self.table_label = ttk.Label(detail_row, text="Table name")
        self.table_box = ttk.Entry(detail_row, textvariable=self.table, width=18)
        self.extra_label = ttk.Label(detail_row, text="Extra options")
        self.extra_box = ttk.Entry(detail_row, textvariable=self.extra_options, width=40)
        detail_row.columnconfigure(6, weight=1)

        actions = ttk.Frame(right)
        actions.grid(row=5, column=0, sticky="ew", pady=(0, 8))
        self.attack_run_button = ttk.Button(actions, text="Run", style="Run.TButton",
                                            command=self.attack_start)
        self.attack_run_button.pack(side="left")
        self.attack_stop_button = ttk.Button(actions, text="Stop", style="Stop.TButton",
                                             command=self.attack_stop, state="disabled")
        self.attack_stop_button.pack(side="left", padx=(8, 0))
        self.attack_save_button = ttk.Button(actions, text="Save log...", command=self.save_attack_log,
                                             state="disabled")
        self.attack_save_button.pack(side="left", padx=(8, 0))
        self.attack_copy_button = ttk.Button(actions, text="Copy command", command=self.copy_command)
        self.attack_copy_button.pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="Clear", command=self.clear_attack).pack(side="left", padx=(8, 0))

        self.attack_verdict = ttk.Label(actions, text="Ready.", style="Sub.TLabel")
        self.attack_verdict.pack(side="right")

        chips = tk.Frame(right, bg=self.palette["bg"])
        chips.grid(row=6, column=0, sticky="ew", pady=(0, 8))
        self._chips = []
        for title, variable in (
            ("Status", self.attack_status),
            ("Parameter", self.chip_parameter),
            ("Injection", self.chip_injection),
            ("Database", self.chip_dbms),
            ("Requests", self.chip_requests),
        ):
            chip = tk.Frame(chips, bg=self.palette["chip"], padx=10, pady=4)
            chip.pack(side="left", padx=(0, 8))
            key = tk.Label(chip, text=title.upper(), bg=self.palette["chip"],
                           fg=self.palette["muted"], font=("Helvetica", 9, "bold"))
            key.pack(side="left")
            self._accent_widgets.append(key)
            value = tk.Label(chip, textvariable=variable, bg=self.palette["chip"],
                             fg=self.palette["fg"], font=("Helvetica", 11))
            value.pack(side="left", padx=(6, 0))
            self._chips.append((chip, key, value))

        panes = ttk.PanedWindow(right, orient="vertical")
        panes.grid(row=7, column=0, sticky="nsew")

        console_frame = ttk.Frame(panes)
        self.console = tk.Text(
            console_frame, wrap="none", relief="flat", font=(MONO_FONT, 11),
            background=self.palette["log_bg"], foreground=self.palette["log_fg"],
            insertbackground=self.palette["log_fg"],
        )
        for tag, colour in CONSOLE_TAGS.items():
            self.console.tag_configure(tag, foreground=colour)
        console_scroll = ttk.Scrollbar(console_frame, orient="vertical",
                                       command=self.console.yview)
        self.console.configure(yscrollcommand=console_scroll.set)
        self.console.pack(side="left", fill="both", expand=True)
        console_scroll.pack(side="right", fill="y")
        self.console.configure(state="disabled")
        panes.add(console_frame, weight=3)

        found_frame = ttk.Frame(panes)
        self.attack_tree = ttk.Treeview(found_frame, columns=("item", "detail"),
                                        show="headings", selectmode="browse")
        self.attack_tree.heading("item", text="Found")
        self.attack_tree.heading("detail", text="Detail")
        self.attack_tree.column("item", width=140, anchor="w", stretch=False)
        self.attack_tree.column("detail", width=720, anchor="w", stretch=True)
        self.attack_tree.tag_configure("key", foreground=self.palette["attack"])
        self.attack_tree.tag_configure("problem", foreground=COLORS["HIGH"])
        self.attack_tree.tag_configure("plain", foreground=self.palette["fg"])
        found_scroll = ttk.Scrollbar(found_frame, orient="vertical",
                                     command=self.attack_tree.yview)
        found_side = ttk.Scrollbar(found_frame, orient="horizontal",
                                   command=self.attack_tree.xview)
        self.attack_tree.configure(yscrollcommand=found_scroll.set,
                                   xscrollcommand=found_side.set)
        found_frame.rowconfigure(0, weight=1)
        found_frame.columnconfigure(0, weight=1)
        self.attack_tree.grid(row=0, column=0, sticky="nsew")
        found_scroll.grid(row=0, column=1, sticky="ns")
        found_side.grid(row=1, column=0, sticky="ew")
        panes.add(found_frame, weight=2)

    # ── attack: behaviour ───────────────────────────────────────────────────
    def _set_attack_goal(self, goal):
        self.attack_goal.set(goal)
        self._on_attack_goal_change()

    def _on_attack_goal_change(self):
        goal = self.attack_goal.get()
        self.goal_nav.select(goal)

        for widget in (self.database_label, self.database_box, self.table_label, self.table_box):
            widget.grid_forget()
        self.extra_label.grid_forget()
        self.extra_box.grid_forget()

        if goal == "table":
            self.database_label.grid(row=0, column=0, sticky="w", padx=(0, 6))
            self.database_box.grid(row=0, column=1, sticky="w")
            self.table_label.grid(row=0, column=2, sticky="w", padx=(14, 6))
            self.table_box.grid(row=0, column=3, sticky="w")
        if goal == "own":
            self.extra_label.grid(row=0, column=0, sticky="w", padx=(0, 6))
            self.extra_box.grid(row=0, column=1, columnspan=8, sticky="ew")

    def _attack_request(self):
        report = ""
        if self.save_attack_report.get():
            folder = self.out_dir.get().strip()
            if folder:
                report = os.path.join(folder, "gensql-attack-report.html")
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
        self.attack_status.set("Running…")
        self.attack_verdict.configure(text="Working...")
        self.attack_run_button.state(["disabled"])
        self.attack_stop_button.state(["!disabled"])
        self.attack_save_button.state(["disabled"])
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
            self.attack_status.set("Stopping…")
            self.attack_verdict.configure(text="Stopping...")

    def _attack_done(self, result):
        self.attack_result = result
        self.attack_run_button.state(["!disabled"])
        self.attack_stop_button.state(["disabled"])
        self.attack_save_button.state(["!disabled"])

        summary = result.summary
        self.attack_status.set(attack.verdict(summary, cancelled=result.cancelled,
                                             exit_code=result.exit_code))
        self.chip_parameter.set(str(summary.get("parameter") or "—"))
        kinds = summary.get("types") or []
        self.chip_injection.set(", ".join(str(kind) for kind in kinds) or "—")
        self.chip_dbms.set(str(summary.get("dbms") or "—"))
        self.chip_requests.set(str(summary["requests"]) if summary.get("requests") else "—")
        self.attack_verdict.configure(text=summary.get("verdict", "Done."))

        for label, value in attack.finding_rows(summary):
            tag = "key" if label in ("Parameter", "Database") else (
                "problem" if label == "Problem" else "plain")
            self.attack_tree.insert("", "end", values=(label, value), tags=(tag,))
        if not attack.finding_rows(summary):
            self.attack_tree.insert("", "end", values=("Result", self.attack_status.get()),
                                    tags=("plain",))

        self._console_line("")
        self._console_line("== %s" % self.attack_status.get(),
                           tag="success" if summary.get("vulnerable") else "info")

    def _attack_failed(self, message):
        self.attack_run_button.state(["!disabled"])
        self.attack_stop_button.state(["disabled"])
        self.attack_status.set("The engine could not run.")
        self.attack_verdict.configure(text="Stopped.")
        self._console_line(message, tag="error")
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
        for variable in (self.chip_parameter, self.chip_injection, self.chip_dbms):
            variable.set("—")
        self.chip_requests.set("0")
        self.attack_status.set("Ready.")
        self.attack_verdict.configure(text="Ready.")

    def copy_command(self):
        request = self._attack_request()
        request.authorised = True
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
        messagebox.showinfo(APP_NAME, "Saved to %s" % path)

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
    if "[ERROR]" in text or "[CRITICAL]" in text:
        return "error"
    if "[WARNING]" in text:
        return "warn"
    if "[ + ]" in text or "injectable" in text or "vulnerable" in text \
            or "identified the following" in text:
        return "success"
    if text.startswith("Command:") or text.startswith("== "):
        return "command"
    return "info"


def _int(variable, fallback):
    # type: (object, int) -> int
    """Read a spinbox value without blowing up on an empty or invalid entry."""
    try:
        value = int(variable.get())
        return value if value > 0 else fallback
    except Exception:  # noqa: BLE001 - a cleared spinbox is not an error
        return fallback


def open_path(path):
    # type: (str) -> None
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
