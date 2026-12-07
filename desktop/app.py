"""GenSQL Defense - desktop app.

A thin window over :mod:`desktop.controller`, which does the actual work.
Standard library only (tkinter), so the packaged app has no dependencies.

    python3 gensql_gui.py
"""

import os
import queue
import subprocess
import sys
import threading
import traceback

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from desktop import controller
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
MONO_FONT = {"darwin": "Menlo", "win32": "Consolas"}.get(sys.platform, "DejaVu Sans Mono")
VERSION = "1.1.0"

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
    },
    "dark": {
        "bg": "#161a20", "panel": "#1e242c", "fg": "#e6e9ee", "muted": "#98a2b3",
        "border": "#2b333d", "field": "#232a33", "text_bg": "#1b2129",
        "log_bg": "#0f1318", "log_fg": "#cfd6e0", "accent": "#7aa2f7",
    },
}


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

1. Choose a mode on the left.
   Quick scan runs the code audit, the secret scan and the dependency audit
   together - that is the one to start with.

2. Point it at your project folder (Browse) or paste your own site's address
   for the website check. Only check sites you run or have permission to test.

3. Press Run. The table fills in as findings arrive; click a row to read what
   the problem is and how to fix it.

Nothing leaves your machine. The code checks only read files; the website check
sends three ordinary requests and one TLS handshake, with no attack payloads.
"""


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1160x760")
        self.minsize(940, 620)

        self.events = queue.Queue()
        self.cancel_event = threading.Event()
        self.worker = None
        self.result = None
        self.mode = tk.StringVar(value="quick")
        self.path = tk.StringVar(value=os.getcwd())
        self.url = tk.StringVar(value="https://")
        self.preset = tk.StringVar(value=PRESET_LABELS[""])
        self.min_severity = tk.StringVar(value="Any severity")
        self.jobs = tk.IntVar(value=max(1, min(8, os.cpu_count() or 2)))
        self.online = tk.BooleanVar(value=False)
        self.out_dir = tk.StringVar(value=default_report_dir())

        self.theme = detect_theme()
        self.palette = PALETTES[self.theme]
        self.configure(background=self.palette["bg"])
        self._build_style()
        self._build_menu()
        self._build_layout()
        self._on_mode_change()
        self.after(90, self._drain)

    # ── chrome ──────────────────────────────────────────────────────────────
    def _build_style(self):
        style = ttk.Style(self)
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
        style.configure("TCheckbutton", background=palette["bg"], foreground=palette["fg"])
        style.configure("TButton", padding=(10, 6))
        style.configure("TEntry", fieldbackground=palette["field"], foreground=palette["fg"])
        style.configure("TCombobox", fieldbackground=palette["field"], foreground=palette["fg"])
        style.configure("Treeview", background=palette["panel"], fieldbackground=palette["panel"],
                        foreground=palette["fg"], rowheight=26, font=("Helvetica", 12))
        style.configure("Treeview.Heading", background=palette["border"], foreground=palette["fg"],
                        font=("Helvetica", 11, "bold"))
        style.map("Treeview", background=[("selected", palette["accent"])],
                  foreground=[("selected", "#ffffff")])
        style.configure("TProgressbar", background=palette["accent"])
        style.configure("Head.TLabel", font=("Helvetica", 17, "bold"),
                        background=palette["bg"], foreground=palette["fg"])
        style.configure("Grade.TLabel", font=("Helvetica", 30, "bold"),
                        background=palette["bg"], foreground=palette["fg"])
        style.configure("Mode.TButton", anchor="w", padding=(12, 9))
        style.configure("Run.TButton", font=("Helvetica", 13, "bold"), padding=(16, 8))
        style.configure("Treeview", rowheight=26, font=("Helvetica", 12))
        style.configure("Treeview.Heading", font=("Helvetica", 11, "bold"))

    def _build_menu(self):
        menubar = tk.Menu(self)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="Save report as...", command=self.save_report, accelerator="Cmd+S")
        file_menu.add_command(label="Open report folder", command=self.open_report_folder)
        file_menu.add_separator()
        file_menu.add_command(label="Quit", command=self.destroy, accelerator="Cmd+Q")
        menubar.add_cascade(label="File", menu=file_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="How to use it", command=lambda: messagebox.showinfo(APP_NAME, HELP_TEXT))
        help_menu.add_command(label="About", command=self.about)
        menubar.add_cascade(label="Help", menu=help_menu)
        self.config(menu=menubar)

        self.bind("<Command-s>", lambda _event: self.save_report())
        self.bind("<Control-s>", lambda _event: self.save_report())
        self.bind("<Command-q>", lambda _event: self.destroy())
        self.bind("<Control-q>", lambda _event: self.destroy())

    def about(self):
        messagebox.showinfo(
            APP_NAME,
            "%s %s\nbuilt by Jeevraj\n\nSecurity checks for your own code and website.\n"
            "79 rules across injection, secrets, configuration, cryptography,\n"
            "authentication and exposure, plus a passive site check and a\n"
            "dependency audit.\n\n"
            "Standard library only. Nothing is sent anywhere except the one\n"
            "website you ask it to look at." % (APP_NAME, VERSION),
        )

    def _build_layout(self):
        header = ttk.Frame(self, padding=(16, 12, 16, 4))
        header.pack(fill="x")
        ttk.Label(header, text=APP_NAME, style="Head.TLabel").pack(side="left")
        ttk.Label(
            header,
            text="checks for your own code and website  ·  built by Jeevraj",
            style="Sub.TLabel",
        ).pack(side="left", padx=(10, 0), pady=(6, 0))

        body = ttk.Frame(self, padding=(12, 4, 12, 8))
        body.pack(fill="both", expand=True)

        # left: modes
        left = ttk.Frame(body, width=210)
        left.pack(side="left", fill="y", padx=(0, 12))
        left.pack_propagate(False)
        ttk.Label(left, text="WHAT TO CHECK", style="Sub.TLabel").pack(anchor="w", pady=(0, 6))
        self.mode_buttons = {}
        for mode in MODES:
            button = ttk.Button(
                left,
                text=MODE_LABELS[mode],
                style="Mode.TButton",
                command=lambda m=mode: self._set_mode(m),
            )
            button.pack(fill="x", pady=1)
            self.mode_buttons[mode] = button
        ttk.Separator(left).pack(fill="x", pady=10)
        ttk.Button(left, text="How to use it", command=lambda: messagebox.showinfo(APP_NAME, HELP_TEXT)).pack(fill="x")

        # right: everything else
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)

        target = ttk.Frame(right)
        target.pack(fill="x", pady=(0, 6))
        self.target_label = ttk.Label(target, text="Project folder")
        self.target_label.pack(anchor="w")
        row = ttk.Frame(target)
        row.pack(fill="x", pady=(2, 0))
        self.target_entry = ttk.Entry(row, textvariable=self.path)
        self.target_entry.pack(side="left", fill="x", expand=True)
        self.browse_button = ttk.Button(row, text="Browse...", command=self.browse)
        self.browse_button.pack(side="left", padx=(6, 0))

        options = ttk.Frame(right)
        options.pack(fill="x", pady=(0, 8))
        ttk.Label(options, text="Preset").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.preset_box = ttk.Combobox(
            options,
            textvariable=self.preset,
            values=[PRESET_LABELS[p] for p in PRESETS],
            state="readonly",
            width=26,
        )
        self.preset_box.grid(row=0, column=1, sticky="w")
        ttk.Label(options, text="Severity").grid(row=0, column=2, sticky="w", padx=(16, 6))
        self.severity_box = ttk.Combobox(
            options,
            textvariable=self.min_severity,
            values=["Any severity"] + list(SEVERITIES[1:]),
            state="readonly",
            width=14,
        )
        self.severity_box.grid(row=0, column=3, sticky="w")
        ttk.Label(options, text="Threads").grid(row=0, column=4, sticky="w", padx=(16, 6))
        self.jobs_box = ttk.Spinbox(options, from_=1, to=16, textvariable=self.jobs, width=5)
        self.jobs_box.grid(row=0, column=5, sticky="w")
        self.online_check = ttk.Checkbutton(options, text="Check versions online", variable=self.online)
        self.online_check.grid(row=0, column=6, sticky="w", padx=(16, 0))

        actions = ttk.Frame(right)
        actions.pack(fill="x", pady=(0, 8))
        self.run_button = ttk.Button(actions, text="Run", style="Run.TButton", command=self.start)
        self.run_button.pack(side="left")
        self.cancel_button = ttk.Button(actions, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=(8, 0))
        self.save_button = ttk.Button(actions, text="Save report...", command=self.save_report, state="disabled")
        self.save_button.pack(side="left", padx=(8, 0))
        self.open_button = ttk.Button(actions, text="Open HTML report", command=self.open_report, state="disabled")
        self.open_button.pack(side="left", padx=(8, 0))

        status = ttk.Frame(right)
        status.pack(fill="x", pady=(0, 6))
        self.grade_label = ttk.Label(status, text="", style="Grade.TLabel")
        self.grade_label.pack(side="left", padx=(0, 12))
        self.summary_label = ttk.Label(status, text="Ready.", style="Sub.TLabel")
        self.summary_label.pack(side="left", pady=(10, 0))
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=160)
        self.progress.pack(side="right", pady=(10, 0))

        panes = ttk.PanedWindow(right, orient="vertical")
        panes.pack(fill="both", expand=True)

        table_frame = ttk.Frame(panes)
        columns = ("severity", "rule", "title", "location")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        for column, label, width in (
            ("severity", "Severity", 100),
            ("rule", "Rule", 220),
            ("title", "Issue", 460),
            ("location", "Where", 260),
        ):
            self.tree.heading(column, text=label)
            self.tree.column(column, width=width, anchor="w", stretch=(column == "title"))
        for severity, colour in COLORS.items():
            self.tree.tag_configure(severity, foreground=colour)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.show_detail)
        panes.add(table_frame, weight=3)

        detail_frame = ttk.Frame(panes)
        self.detail = tk.Text(detail_frame, wrap="word", height=10, relief="flat",
                              padx=12, pady=10, font=("Helvetica", 12),
                              background=self.palette["text_bg"], foreground=self.palette["fg"],
                              insertbackground=self.palette["fg"])
        self.detail.pack(fill="both", expand=True)
        self.detail.configure(state="disabled")
        panes.add(detail_frame, weight=2)

        log_frame = ttk.Frame(right)
        log_frame.pack(fill="x", pady=(8, 0))
        self.log = tk.Text(log_frame, height=5, wrap="none", relief="flat",
                           font=(MONO_FONT, 11), background=self.palette["log_bg"],
                           foreground=self.palette["log_fg"])
        self.log.pack(fill="x")
        self.log.configure(state="disabled")

        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ── interaction ─────────────────────────────────────────────────────────
    def _set_mode(self, mode):
        self.mode.set(mode)
        self._on_mode_change()

    def _on_mode_change(self):
        mode = self.mode.get()
        for name, button in self.mode_buttons.items():
            button.state(["pressed"] if name == mode else ["!pressed"])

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
        chosen = filedialog.askdirectory(title="Choose your project folder", initialdir=self.path.get() or os.getcwd())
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
        try:
            while True:
                kind, payload = self.events.get_nowait()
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
                "",
                "end",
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
                "",
                "end",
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
                    % (
                        detail.get("category", ""),
                        detail.get("cwe", ""),
                        detail.get("owasp", ""),
                    )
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
            return
        from defense import outputs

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
            if self.result.report is not None:
                outputs.write(path, outputs.render(self.result.report, fmt))
            else:
                messagebox.showinfo(APP_NAME, "This run did not produce a findings report.")
                return
        except OSError as error:
            messagebox.showerror(APP_NAME, "Could not write the report: %s" % error)
            return
        self._log("saved %s" % path)
        messagebox.showinfo(APP_NAME, "Saved to %s" % path)

    def open_report(self):
        if not self.result or not self.result.written:
            return
        html = [p for p in self.result.written if p.endswith(".html")]
        if not html:
            return
        open_path(html[0])

    def open_report_folder(self):
        folder = self.out_dir.get() or os.getcwd()
        if os.path.isdir(folder):
            open_path(folder)

    def _on_close(self):
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno(APP_NAME, "A scan is running. Quit anyway?"):
                return
            self.cancel_event.set()
        self.destroy()


# ── helpers ─────────────────────────────────────────────────────────────────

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
            os.system('open "%s"' % path)
        elif os.name == "nt":
            os.startfile(path)  # noqa: S606 - documented Windows API
        else:
            os.system('xdg-open "%s"' % path)
    except Exception:  # noqa: BLE001 - opening a folder must never crash the app
        pass


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
