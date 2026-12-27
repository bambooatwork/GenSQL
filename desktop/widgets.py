"""Custom-drawn widgets for the desktop window (standard library only).

Everything here draws with tkinter canvases and plain frames: rounded cards,
pill buttons, a sliding tab control, a canvas navigation list, animated
switches, rounded fields, chips, a grade ring and a shimmer progress bar.
"""

import time
import tkinter as tk
from tkinter import font as tkfont

from desktop import theme


# ── canvas geometry helpers ─────────────────────────────────────────────────
def _shape(canvas, x1, y1, x2, y2, radius, fill, tags=()):
    """One filled rounded rectangle, built from four arcs and three rectangles."""
    x1, y1, x2, y2 = (int(round(value)) for value in (x1, y1, x2, y2))
    if x2 - x1 < 1 or y2 - y1 < 1:
        return []
    radius = max(0.0, min(radius, (x2 - x1) / 2.0, (y2 - y1) / 2.0))
    if radius < 1.0:
        return [canvas.create_rectangle(x1, y1, x2, y2, fill=fill, outline=fill, width=0, tags=tags)]
    r = radius
    items = [
        canvas.create_rectangle(x1 + r, y1, x2 - r, y2, fill=fill, outline=fill, width=0, tags=tags),
        canvas.create_rectangle(x1, y1 + r, x1 + r, y2 - r, fill=fill, outline=fill, width=0, tags=tags),
        canvas.create_rectangle(x2 - r, y1 + r, x2, y2 - r, fill=fill, outline=fill, width=0, tags=tags),
        canvas.create_arc(x1, y1, x1 + 2 * r, y1 + 2 * r, start=90, extent=90,
                          style=tk.PIESLICE, fill=fill, outline=fill, width=1, tags=tags),
        canvas.create_arc(x2 - 2 * r, y1, x2, y1 + 2 * r, start=0, extent=90,
                          style=tk.PIESLICE, fill=fill, outline=fill, width=1, tags=tags),
        canvas.create_arc(x2 - 2 * r, y2 - 2 * r, x2, y2, start=270, extent=90,
                          style=tk.PIESLICE, fill=fill, outline=fill, width=1, tags=tags),
        canvas.create_arc(x1, y2 - 2 * r, x1 + 2 * r, y2, start=180, extent=90,
                          style=tk.PIESLICE, fill=fill, outline=fill, width=1, tags=tags),
    ]
    return items


def round_rect(canvas, x1, y1, x2, y2, radius, fill, outline=None, width=1, tags=()):
    """A rounded rectangle with an optional hairline border."""
    items = []
    if outline and width > 0:
        items += _shape(canvas, x1, y1, x2, y2, radius, outline, tags)
        inset = width
        if x2 - x1 > 2 * inset and y2 - y1 > 2 * inset:
            items += _shape(canvas, x1 + inset, y1 + inset, x2 - inset, y2 - inset,
                            max(0, radius - inset), fill, tags)
    else:
        items += _shape(canvas, x1, y1, x2, y2, radius, fill, tags)
    return items


def elide(text, font_object, max_width):
    """Shorten text with an ellipsis so it fits max_width pixels."""
    text = str(text)
    if max_width <= 0 or font_object.measure(text) <= max_width:
        return text
    low, high = 0, len(text)
    while low < high:
        middle = (low + high + 1) // 2
        if font_object.measure(text[:middle] + "\u2026") <= max_width:
            low = middle
        else:
            high = middle - 1
    return text[:low] + "\u2026"


class Animated:
    """Time-based tweening on top of tkinter's after()."""

    def _anim_init(self):
        self._anim_jobs = {}

    def _anim_cancel(self, key):
        job = self._anim_jobs.pop(key, None)
        if job is not None:
            try:
                self.after_cancel(job)
            except tk.TclError:
                pass

    def _anim_stop_all(self):
        for job in list(self._anim_jobs.values()):
            try:
                self.after_cancel(job)
            except tk.TclError:
                pass
        self._anim_jobs.clear()

    def _anim_alive(self):
        try:
            return bool(self.winfo_exists())
        except tk.TclError:
            return False

    def _anim(self, key, duration, frame, easing=theme.ease_out_cubic, done=None):
        """Run frame(amount) from 0 to 1 over duration milliseconds."""
        self._anim_cancel(key)
        start = time.perf_counter()
        duration = max(1.0, float(duration))

        def tick():
            if not self._anim_alive():
                self._anim_jobs.pop(key, None)
                return
            amount = min(1.0, (time.perf_counter() - start) * 1000.0 / duration)
            try:
                frame(easing(amount))
            except tk.TclError:
                self._anim_jobs.pop(key, None)
                return
            if amount < 1.0:
                self._anim_jobs[key] = self.after(theme.FRAME_MS, tick)
            else:
                self._anim_jobs.pop(key, None)
                if done is not None:
                    try:
                        done()
                    except tk.TclError:
                        pass

        try:
            frame(easing(0.0))
        except tk.TclError:
            return
        self._anim_jobs[key] = self.after(theme.FRAME_MS, tick)

    def _anim_to(self, key, start, target, duration, apply, easing=theme.ease_out_cubic, done=None):
        span = float(target) - float(start)
        self._anim(key, duration, lambda amount: apply(start + span * amount), easing=easing, done=done)


# ── cards ───────────────────────────────────────────────────────────────────
class Card(tk.Canvas):
    """A rounded surface with a drop shadow and an inset content frame."""

    def __init__(self, parent, palette, fill_key="surface", border_key="border",
                 bg_key="bg", radius=16, padding=12, shadow=True,
                 width=240, height=100):
        super().__init__(parent, bg=palette[bg_key], highlightthickness=0, bd=0,
                         width=width, height=height, takefocus=0)
        self.palette = palette
        self.fill_key = fill_key
        self.border_key = border_key
        self.bg_key = bg_key
        self.radius = radius
        self.padding = padding
        self.shadow = shadow
        self.body = tk.Frame(self, bg=palette[fill_key], bd=0, highlightthickness=0)
        self._window = self.create_window(padding, padding, anchor="nw", window=self.body)
        self.bind("<Configure>", self._on_configure)

    def _margin(self):
        return 2 if self.shadow else 0

    def _on_configure(self, _event=None):
        self._redraw()

    def _redraw(self):
        if not self.winfo_exists():
            return
        width = max(2, self.winfo_width())
        height = max(2, self.winfo_height())
        self.delete("cardbg")
        margin = self._margin()
        card_x2 = max(2, width - margin - 1)
        card_y2 = max(2, height - margin - 1)
        if self.shadow:
            shadow = self.palette.get("shadow")
            if shadow:
                round_rect(self, margin, margin, width - 1, height - 1,
                           self.radius, shadow, tags=("cardbg",))
        round_rect(self, 0, 0, card_x2, card_y2, self.radius,
                   self.palette[self.fill_key],
                   outline=self.palette.get(self.border_key), width=1, tags=("cardbg",))
        # Keep the background shapes behind the content window, in creation order.
        self.tag_lower("cardbg")
        inner_w = max(1, card_x2 - 2 * self.padding + 1)
        inner_h = max(1, card_y2 - 2 * self.padding + 1)
        self.itemconfigure(self._window, width=inner_w, height=inner_h)
        self.coords(self._window, self.padding, self.padding)

    def fit(self):
        """Size the canvas to its content, for non-stretching cards."""
        self.update_idletasks()
        margin = self._margin()
        width = self.body.winfo_reqwidth() + 2 * self.padding + margin + 1
        height = self.body.winfo_reqheight() + 2 * self.padding + margin + 1
        self.configure(width=max(40, width), height=max(30, height))
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            self.configure(bg=palette[self.bg_key])
            self.body.configure(bg=palette[self.fill_key])
            self._redraw()
        except tk.TclError:
            pass


# ── buttons ─────────────────────────────────────────────────────────────────
class PillButton(tk.Canvas, Animated):
    """A rounded button with hover, press, focus and disabled states."""

    def __init__(self, parent, text, palette, fonts, command=None, accent=None,
                 kind="secondary", bg_key="bg", height=34, font_key="button",
                 padx=None, stretch=False, min_width=0):
        super().__init__(parent, bg=palette[bg_key], highlightthickness=0, bd=0,
                         takefocus=1, cursor="hand2")
        self._anim_init()
        self.palette = palette
        self.fonts = fonts
        self._command = command
        self._accent = accent or palette["accent"]
        self._kind = kind
        self._bg_key = bg_key
        self._height = height
        self._font_key = font_key
        self._font_tuple = fonts[font_key]
        self._font = tkfont.Font(root=self, font=self._font_tuple)
        self._padx = padx if padx is not None else (18 if kind == "primary" else 12)
        self._stretch = stretch
        self._min_width = min_width
        self._text = str(text)
        self._states = set()
        self._hover = 0.0
        self._hover_target = 0.0
        self._pressed = False
        self._inside = False
        self._focused = False
        self._width = 0
        self._height_px = height
        self._req_w = max(self._min_width, self._text_width() + 2 * self._padx) if not stretch else 100
        super().configure(width=self._req_w, height=height)
        self.bind("<Configure>", self._on_configure)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<Button-1>", self._on_press)
        self.bind("<ButtonRelease-1>", self._on_release)
        self.bind("<FocusIn>", self._on_focus_in)
        self.bind("<FocusOut>", self._on_focus_out)
        self.bind("<Return>", self._on_key)
        self.bind("<space>", self._on_key)
        self.configure(cursor="hand2" if self._enabled() else "")
        self._redraw()

    # ttk-style state helpers, so existing callers keep working
    def state(self, spec=None):
        if spec is None:
            return tuple(sorted(self._states))
        for item in spec:
            if item.startswith("!"):
                self._states.discard(item[1:])
            else:
                self._states.add(item)
        self.configure(cursor="hand2" if self._enabled() else "")
        if not self._enabled():
            self._pressed = False
            self._hover_target = 0.0
            self._hover = 0.0
        self._redraw()
        return tuple(sorted(self._states))

    def instate(self, spec, callback=None):
        result = True
        for item in spec:
            if item.startswith("!"):
                if item[1:] in self._states:
                    result = False
            elif item not in self._states:
                result = False
        if callback is not None:
            callback()
        return result

    def invoke(self):
        if self._enabled() and self._command is not None:
            self._command()

    def _enabled(self):
        return "disabled" not in self._states

    def _requested_width(self):
        if self._stretch:
            return 100
        return max(self._min_width, self._text_width() + 2 * self._padx)

    def _text_width(self):
        try:
            return int(self._font.measure(self._text))
        except tk.TclError:
            return len(self._text) * 8

    def _needed_width(self):
        if not self._stretch:
            self._req_w = max(self._min_width, self._text_width() + 2 * self._padx)
        return self._req_w

    def configure(self, cnf=None, **kwargs):
        if cnf:
            kwargs.update(cnf)
        if "text" in kwargs:
            self._text = str(kwargs.pop("text"))
            if not self._stretch:
                self._req_w = max(self._min_width, self._text_width() + 2 * self._padx)
                super().configure(width=self._req_w)
            if self.winfo_exists():
                self._redraw()
        if "width" in kwargs and not self._stretch:
            try:
                self._req_w = int(float(kwargs["width"]))
            except (TypeError, ValueError):
                pass
        if kwargs:
            return super().configure(**kwargs)
        return None

    config = configure

    def cget(self, option):
        if option == "text":
            return self._text
        return super().cget(option)

    def _on_configure(self, event):
        self._width = event.width
        self._height_px = event.height
        self._redraw()

    def _on_enter(self, _event=None):
        self._inside = True
        if not self._enabled():
            return
        self._animate_hover(1.0)

    def _on_leave(self, _event=None):
        self._inside = False
        self._pressed = False
        self._animate_hover(0.0)

    def _animate_hover(self, target):
        if target == self._hover_target:
            return
        start = self._hover
        self._hover_target = target

        def apply(value):
            self._hover = value
            self._redraw()

        self._anim_to("hover", start, target, theme.FAST, apply, easing=theme.ease_out_cubic)

    def _on_press(self, _event=None):
        if not self._enabled():
            return
        self.focus_set()
        self._pressed = True
        self._redraw()

    def _on_release(self, event=None):
        was_pressed = self._pressed
        self._pressed = False
        if event is not None:
            inside = 0 <= event.x <= max(1, self.winfo_width()) and 0 <= event.y <= max(1, self.winfo_height())
        else:
            inside = True
        self._inside = inside
        self._redraw()
        if was_pressed and inside and self._enabled():
            self.invoke()

    def _on_key(self, _event=None):
        if self._enabled():
            self.invoke()
        return "break"

    def _on_focus_in(self, _event=None):
        self._focused = True
        self._redraw()

    def _on_focus_out(self, _event=None):
        self._focused = False
        self._redraw()

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self._redraw()
        except tk.TclError:
            pass

    def _colours(self):
        palette = self.palette
        dark = theme.is_dark(palette["bg"])
        accent = self._accent
        if not self._enabled():
            return (palette["surface_alt"], palette["fg_faint"], palette["border"])
        if self._kind == "primary":
            base = theme.button_fill(accent)
            hover = theme.button_hover(base, dark)
            border = base
        elif self._kind == "ghost":
            base = palette[self._bg_key]
            hover = palette["surface_hi"] if self._bg_key == "surface" else palette["chip"]
            border = None
        else:  # secondary
            base = palette["surface"]
            hover = palette["surface_hi"]
            border = palette["border_strong"]
        fill = theme.blend(base, hover, self._hover)
        if self._pressed:
            fill = theme.button_press(fill, dark)
        text = "#ffffff" if self._kind == "primary" else (
            palette["fg"] if self._kind == "secondary" or self._hover > 0.2 else palette["fg_muted"]
        )
        return (fill, text, border)

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        width = self.winfo_width()
        height = self.winfo_height()
        if width <= 1:
            width = max(2, int(self._req_w))
        if height <= 1:
            height = max(2, int(self._height_px))
        fill, text, border = self._colours()
        radius = max(2, height / 2.0)
        round_rect(self, 0, 0, width - 1, height - 1, radius, fill,
                   outline=border, width=1 if border else 0)
        if self._focused:
            ring = "#ffffff" if self._kind == "primary" else self._accent
            round_rect(self, 1, 1, width - 2, height - 2, max(1, radius - 1), fill,
                       outline=ring, width=1)
        offset = 1 if self._pressed else 0
        self.create_text(width / 2.0, height / 2.0 + offset, text=self._text,
                         fill=text, font=self._font_tuple, anchor="center")


# ── segmented tab control ───────────────────────────────────────────────────
class SegmentedTabs(tk.Canvas, Animated):
    """Defense | Attack as a rounded track with a sliding pill."""

    def __init__(self, parent, options, palette, accents, fonts, command,
                 bg_key="bg", height=38):
        super().__init__(parent, bg=palette[bg_key], highlightthickness=0, bd=0,
                         takefocus=0, height=height)
        self._anim_init()
        self.palette = palette
        self._accents = dict(accents)
        self._bg_key = bg_key
        self._segments = [(key, label) for key, label in options]
        self._command = command
        self._font_tuple = fonts["tab"]
        self._font = tkfont.Font(root=self, font=self._font_tuple)
        widest = max(self._font.measure(label) for _key, label in self._segments)
        self._seg_width = max(92, widest + 44)
        self._pad = 4
        self._height = height
        self._pill_h = height - 2 * self._pad
        self.configure(width=2 * self._pad + self._seg_width * len(self._segments),
                       height=height, cursor="hand2")
        self.active = None
        self._hover_key = None
        self._accent = palette["accent"]
        self._pill_x = float(self._pad)
        self._pill_w = float(self._seg_width)
        self._slot_of = {key: index for index, (key, _label) in enumerate(self._segments)}
        self.bind("<Button-1>", self._on_click)
        self.bind("<Motion>", self._on_motion)
        self.bind("<Leave>", self._on_leave)
        self._redraw()

    def _slot_x(self, index):
        return self._pad + index * self._seg_width

    def _key_at(self, x):
        index = int((x - self._pad) // self._seg_width)
        if 0 <= index < len(self._segments):
            return self._segments[index][0]
        return None

    def select(self, key, animate=True):
        if key not in self._slot_of:
            return
        if key == self.active:
            if self._anim_jobs.get("slide") is None:
                self._pill_x = float(self._slot_x(self._slot_of[key]))
                self._pill_w = float(self._seg_width)
                self._redraw()
            return
        old = self.active
        old_index = self._slot_of.get(old)
        if old_index is not None:
            self._pill_x = float(self._slot_x(old_index))
            self._pill_w = float(self._seg_width)
        self.active = key
        target_x = float(self._slot_x(self._slot_of[key]))
        target_w = float(self._seg_width)
        if old is None or not animate:
            self._anim_cancel("slide")
            self._pill_x, self._pill_w = target_x, target_w
            self._redraw()
            return
        start_x, start_w = self._pill_x, self._pill_w

        def apply(amount):
            self._pill_x = start_x + (target_x - start_x) * amount
            self._pill_w = start_w + (target_w - start_w) * amount
            self._redraw()

        self._anim_to("slide", 0.0, 1.0, theme.MEDIUM, apply, easing=theme.ease_in_out_cubic)

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def set_accents(self, accents):
        self._accents = dict(accents)

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
        except tk.TclError:
            return
        self._redraw()

    def _on_click(self, event):
        key = self._key_at(event.x)
        if key is not None and key != self.active:
            self._command(key)

    def _on_motion(self, event):
        key = self._key_at(event.x)
        if key != self._hover_key:
            self._hover_key = key
            self._redraw()
        self.configure(cursor="hand2" if key else "")

    def _on_leave(self, _event=None):
        if self._hover_key is not None:
            self._hover_key = None
            self._redraw()

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        palette = self.palette
        width = max(2, self.winfo_width())
        if width <= 1:
            width = max(2, int(float(super().cget("width"))))
        height = self.winfo_height()
        if height <= 1:
            height = self._height
        round_rect(self, 0, 0, width - 1, height - 1, height / 2.0,
                   palette["chip"], outline=palette["border"], width=1)
        if self.active is not None:
            fill = theme.button_fill(self._accent)
            x1 = self._pill_x
            x2 = x1 + self._pill_w - 1
            round_rect(self, x1, self._pad, x2, height - self._pad - 1,
                       self._pill_h / 2.0, fill, outline=fill, width=0)
        for index, (key, label) in enumerate(self._segments):
            if key == self.active:
                colour = "#ffffff"
            elif key == self._hover_key:
                colour = palette["fg"]
            else:
                colour = palette["fg_muted"]
            centre = self._pad + index * self._seg_width + self._seg_width / 2.0
            self.create_text(centre, height / 2.0, text=label, fill=colour,
                             font=self._font_tuple, anchor="center")


# ── side navigation list ────────────────────────────────────────────────────
class Nav(tk.Canvas, Animated):
    """A vertical list with a sliding accent pill and faded hover."""

    def __init__(self, parent, palette, accent, command, fonts=None, bg_key="surface",
                 row_height=34):
        super().__init__(parent, bg=palette[bg_key], highlightthickness=0, bd=0,
                         width=196, height=40, takefocus=1)
        self._anim_init()
        self.palette = palette
        self.accent = accent
        self.command = command
        self._bg_key = bg_key
        self._row_height = row_height
        self._fonts = fonts or {}
        self._font_tuple = self._fonts.get("nav", ("Helvetica", 13))
        self._font_bold_tuple = self._fonts.get("nav_active", ("Helvetica", 13, "bold"))
        self._font = tkfont.Font(root=self, font=self._font_tuple)
        self.frame = self
        self.rows = {}
        self._order = []
        self.selected = None
        self._hover_key = None
        self._hover_t = 0.0
        self._pill_y = 0.0
        self._pill_h = float(row_height)
        self._next_y = 2
        self._focused = False
        self.bind("<Configure>", lambda _event: self._redraw())
        self.bind("<Button-1>", self._on_click)
        self.bind("<Motion>", self._on_motion)
        self.bind("<Leave>", self._on_leave)
        self.bind("<FocusIn>", self._on_focus_in)
        self.bind("<FocusOut>", self._on_focus_out)
        self.bind("<Key-Up>", lambda _event: self._step(-1))
        self.bind("<Key-Down>", lambda _event: self._step(1))
        self.bind("<Return>", self._on_return)
        self.bind("<space>", self._on_return)

    def add(self, key, label, note=""):
        height = self._row_height + (12 if note else 0)
        self.rows[key] = {"label": label, "note": note, "y": self._next_y, "height": height}
        self._order.append(key)
        self._next_y += height + 2
        self.configure(height=self._next_y)
        self._redraw()
        return self

    def _row_at(self, y):
        for key in self._order:
            row = self.rows[key]
            if row["y"] <= y < row["y"] + row["height"]:
                return key
        return None

    def select(self, key):
        if key not in self.rows or key == self.selected:
            return
        old = self.rows.get(self.selected)
        self.selected = key
        new = self.rows[key]
        target_y, target_h = float(new["y"]), float(new["height"])
        if old is None:
            self._anim_cancel("pill")
            self._pill_y, self._pill_h = target_y, target_h
            self._redraw()
            return
        start_y, start_h = self._pill_y, self._pill_h

        def apply(amount):
            self._pill_y = start_y + (target_y - start_y) * amount
            self._pill_h = start_h + (target_h - start_h) * amount
            self._redraw()

        self._anim_to("pill", 0.0, 1.0, theme.MEDIUM, apply, easing=theme.ease_in_out_cubic)

    def set_accent(self, colour):
        self.accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
        except tk.TclError:
            return
        self._redraw()

    def _set_hover_value(self, value):
        self._hover_t = value
        self._redraw()

    def _on_motion(self, event):
        key = self._row_at(event.y)
        if key != self._hover_key:
            self._hover_key = key
            self._hover_t = 0.0
            if key is not None and key != self.selected:
                self._anim_to("hover", 0.0, 1.0, theme.FAST,
                              lambda value: self._set_hover_value(value),
                              easing=theme.ease_out_cubic)
            else:
                self._anim_cancel("hover")
                self._redraw()
        self.configure(cursor="hand2" if key is not None else "")

    def _on_leave(self, _event=None):
        if self._hover_key is not None:
            key = self._hover_key
            self._anim_to("hover", self._hover_t, 0.0, theme.FAST,
                          lambda value: self._set_hover_value(value),
                          easing=theme.ease_out_cubic,
                          done=lambda: self._clear_hover(key))
        self.configure(cursor="")

    def _clear_hover(self, key):
        if self._hover_key == key and self._hover_t <= 0.01:
            self._hover_key = None
            self._redraw()

    def _on_click(self, event):
        self.focus_set()
        key = self._row_at(event.y)
        if key is not None:
            self.command(key)

    def _on_focus_in(self, _event=None):
        self._focused = True
        self._redraw()

    def _on_focus_out(self, _event=None):
        self._focused = False
        self._redraw()

    def _step(self, direction):
        if not self._order:
            return "break"
        if self.selected in self._order:
            index = self._order.index(self.selected) + direction
        else:
            index = 0
        index = max(0, min(len(self._order) - 1, index))
        key = self._order[index]
        if key != self.selected:
            self.command(key)
        return "break"

    def _on_return(self, _event=None):
        if self.selected is not None:
            self.command(self.selected)
        return "break"

    def hover(self, key, inside):
        """Compatibility with the old navigation helper."""
        if inside:
            self._hover_key = key
            self._hover_t = 1.0
        else:
            self._hover_key = None
            self._hover_t = 0.0
        self._redraw()

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        palette = self.palette
        width = max(2, self.winfo_width())
        if width <= 1:
            width = max(2, int(float(super().cget("width"))))
        if self.selected is not None and self.selected in self.rows:
            round_rect(self, 2, self._pill_y, width - 3, self._pill_y + self._pill_h - 1,
                       10, palette["accent_soft"])
            bar_h = max(6, self._pill_h - 18)
            bar_y = self._pill_y + (self._pill_h - bar_h) / 2.0
            round_rect(self, 7, bar_y, 10, bar_y + bar_h, 1.5, self.accent)
        if self._hover_key is not None and self._hover_key != self.selected and self._hover_t > 0.01:
            row = self.rows.get(self._hover_key)
            if row:
                fill = theme.blend(palette[self._bg_key], palette["surface_hi"], self._hover_t)
                round_rect(self, 2, row["y"], width - 3, row["y"] + row["height"] - 1, 10, fill)
        for key in self._order:
            row = self.rows[key]
            active = key == self.selected
            hovered = key == self._hover_key and self._hover_t > 0.01
            if active:
                colour = palette["fg"]
                font = self._font_bold_tuple
            elif hovered:
                colour = theme.blend(palette["fg_muted"], palette["fg"], self._hover_t)
                font = self._font_tuple
            else:
                colour = palette["fg_muted"]
                font = self._font_tuple
            text_y = row["y"] + (row["height"] if not row["note"] else self._row_height) / 2.0
            self.create_text(18, text_y, text=row["label"], anchor="w", fill=colour, font=font)
            if row["note"]:
                self.create_text(18, row["y"] + self._row_height + 4, text=row["note"],
                                 anchor="w", fill=palette["fg_faint"],
                                 font=self._fonts.get("small", ("Helvetica", 10)))


# ── rounded input field ─────────────────────────────────────────────────────
class RoundedEntry(tk.Canvas, Animated):
    """A real entry widget inside a rounded border that lights up on focus."""

    def __init__(self, parent, palette, fonts, textvariable=None, height=34,
                 bg_key="surface", width=220, show=None):
        super().__init__(parent, bg=palette[bg_key], highlightthickness=0, bd=0,
                         width=width, height=height)
        self._anim_init()
        self.palette = palette
        self._bg_key = bg_key
        self._height = height
        self._pad = 11
        self._font = fonts["field"]
        self.entry = tk.Entry(
            self, textvariable=textvariable, relief="flat", bd=0, highlightthickness=0,
            bg=palette["field"], fg=palette["fg"], insertbackground=palette["fg"],
            disabledbackground=palette["surface_alt"], disabledforeground=palette["fg_faint"],
            readonlybackground=palette["surface_alt"],
            selectbackground=palette["accent_soft"], selectforeground=palette["fg"],
            font=self._font, show=show or "",
        )
        self._window = self.create_window(self._pad, height / 2.0, anchor="w", window=self.entry)
        self._focused = False
        self._hover = 0.0
        self._hover_target = 0.0
        self._accent = palette["accent"]
        self.bind("<Configure>", self._on_configure)
        for widget in (self, self.entry):
            widget.bind("<Enter>", self._on_enter, add="+")
            widget.bind("<Leave>", self._on_leave, add="+")
            widget.bind("<FocusIn>", self._on_focus_in, add="+")
            widget.bind("<FocusOut>", self._on_focus_out, add="+")
            widget.bind("<Button-1>", self._on_click, add="+")

    def _on_configure(self, event):
        self._layout(event.width, event.height)
        self._redraw()

    def _layout(self, width, height):
        inner = max(1, int(width) - 2 * self._pad)
        self.coords(self._window, self._pad, height / 2.0)
        self.itemconfigure(self._window, width=inner)

    def configure(self, cnf=None, **kwargs):
        if cnf:
            kwargs.update(cnf)
        entry_keys = ("textvariable", "state", "show", "validate", "validatecommand",
                      "exportselection", "justify")
        forwarded = {}
        for key in list(kwargs):
            if key in entry_keys:
                forwarded[key] = kwargs.pop(key)
        if kwargs:
            result = super().configure(**kwargs)
        else:
            result = None
        if forwarded:
            self.entry.configure(**forwarded)
            self._redraw()
        return result

    config = configure

    def _on_click(self, _event=None):
        self.entry.focus_set()

    def _on_enter(self, _event=None):
        self._hover_target = 1.0
        self._animate_hover()

    def _on_leave(self, _event=None):
        if not self._focused:
            self._hover_target = 0.0
            self._animate_hover()

    def _animate_hover(self):
        start = self._hover
        target = self._hover_target

        def apply(value):
            self._hover = value
            self._redraw()

        self._anim_to("hover", start, target, theme.FAST, apply, easing=theme.ease_out_cubic)

    def _on_focus_in(self, _event=None):
        self._focused = True
        self._hover_target = 1.0
        self._animate_hover()
        self._redraw()

    def _on_focus_out(self, _event=None):
        self._focused = False
        self._hover_target = 0.0
        self._animate_hover()
        self._redraw()

    def entry_get(self):
        return self.entry.get()

    def entry_delete(self, first, last=None):
        return self.entry.delete(first, last)

    def entry_insert(self, index, text):
        return self.entry.insert(index, text)

    def focus_entry(self):
        return self.entry.focus_set()

    def bind_entry(self, sequence, callback, add="+"):
        return self.entry.bind(sequence, callback, add=add)

    def state(self, spec=None):
        if spec is None:
            return ("focused",) if self._focused else ()
        for item in spec:
            if item.startswith("!"):
                if item[1:] == "disabled":
                    self.entry.configure(state="normal")
            elif item == "disabled":
                self.entry.configure(state="disabled")
        self._redraw()
        return ()

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self.entry.configure(
                bg=palette["field"], fg=palette["fg"], insertbackground=palette["fg"],
                disabledbackground=palette["surface_alt"], disabledforeground=palette["fg_faint"],
                readonlybackground=palette["surface_alt"],
                selectbackground=palette["accent_soft"], selectforeground=palette["fg"],
            )
            self._redraw()
        except tk.TclError:
            pass

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("border")
        palette = self.palette
        width = self.winfo_width()
        height = self.winfo_height()
        if width <= 1:
            width = max(2, int(float(super().cget("width"))))
        if height <= 1:
            height = max(2, int(float(super().cget("height"))))
        disabled = str(self.entry.cget("state")) == "disabled"
        if disabled:
            fill = palette["surface_alt"]
            border = palette["border"]
        else:
            fill = theme.blend(palette["field"], palette["surface_alt"], self._hover * 0.35)
            base_border = theme.blend(palette["field_border"], palette["border_strong"], self._hover)
            focus = 1.0 if self._focused else 0.0
            border = theme.blend(base_border, self._accent, focus)
        round_rect(self, 0, 0, width - 1, height - 1, 10, fill, outline=border, width=1, tags=("border",))
        if self._focused:
            round_rect(self, 1, 1, width - 2, height - 2, 9, fill,
                       outline=theme.blend(palette["field"], self._accent, 0.35),
                       width=1, tags=("border",))
        if disabled:
            self.entry.configure(bg=fill)
        else:
            self.entry.configure(bg=fill)
        self.tag_lower("border")
        self._layout(width, height)


# ── animated switch ─────────────────────────────────────────────────────────
class Toggle(tk.Frame, Animated):
    """A checkbutton replacement: a pill switch with a sliding knob."""

    WIDTH = 42
    HEIGHT = 24

    def __init__(self, parent, variable, text, palette, fonts, accent=None,
                 bg_key="surface", command=None, font_key="small", wrap=0,
                 max_width=0):
        super().__init__(parent, bg=palette[bg_key], bd=0, highlightthickness=0)
        self._anim_init()
        self.palette = palette
        self._bg_key = bg_key
        self.variable = variable
        self._command = command
        self._accent = accent or palette["accent"]
        self._font = fonts[font_key]
        self._alive = True
        self._states = set()
        self._hover = 0.0
        self._hover_target = 0.0
        self._focused = False
        self._text = str(text)
        self.canvas = tk.Canvas(self, width=self.WIDTH, height=self.HEIGHT,
                                bg=palette[bg_key], highlightthickness=0, bd=0,
                                takefocus=1, cursor="hand2")
        self.canvas.pack(side="left")
        self.label = tk.Label(self, text=self._text, bg=palette[bg_key], fg=palette["fg"],
                              font=self._font, cursor="hand2", anchor="w", justify="left")
        if wrap:
            self.label.configure(wraplength=wrap)
        if max_width:
            self.label.configure(width=0)
        self.label.pack(side="left", padx=(8, 0))
        self._pos = 1.0 if bool(variable.get()) else 0.0
        self._trace = variable.trace_add("write", self._on_variable)
        for widget in (self.canvas, self.label):
            widget.bind("<Button-1>", self._on_click)
            widget.bind("<Enter>", self._on_enter)
            widget.bind("<Leave>", self._on_leave)
        for widget in (self.canvas, self):
            widget.bind("<FocusIn>", self._on_focus_in, add="+")
            widget.bind("<FocusOut>", self._on_focus_out, add="+")
        self.canvas.bind("<Return>", self._on_key)
        self.canvas.bind("<space>", self._on_key)
        self.bind("<Destroy>", self._on_destroy, add="+")
        self._redraw()

    def _enabled(self):
        return "disabled" not in self._states

    def state(self, spec=None):
        if spec is None:
            return tuple(sorted(self._states))
        for item in spec:
            if item.startswith("!"):
                self._states.discard(item[1:])
            else:
                self._states.add(item)
        cursor = "hand2" if self._enabled() else ""
        try:
            self.canvas.configure(cursor=cursor)
            self.label.configure(cursor=cursor,
                                 fg=self.palette["fg"] if self._enabled() else self.palette["fg_faint"])
        except tk.TclError:
            pass
        self._redraw()
        return tuple(sorted(self._states))

    def instate(self, spec, callback=None):
        result = True
        for item in spec:
            if item.startswith("!"):
                if item[1:] in self._states:
                    result = False
            elif item not in self._states:
                result = False
        if callback is not None:
            callback()
        return result

    def _on_destroy(self, event=None):
        if event is not None and event.widget is not self:
            return
        self._alive = False
        try:
            self.variable.trace_remove("write", self._trace)
        except Exception:  # noqa: BLE001 - the variable may already be gone
            pass
        self._anim_stop_all()

    def _on_variable(self, *_args):
        if not self._alive:
            return
        target = 1.0 if bool(self.variable.get()) else 0.0
        start = self._pos

        def apply(value):
            self._pos = value
            self._redraw()

        self._anim_to("knob", start, target, theme.MEDIUM, apply, easing=theme.ease_out_cubic)

    def _toggle(self):
        if not self._enabled():
            return
        self.variable.set(not bool(self.variable.get()))
        if self._command is not None:
            self._command()

    def _on_click(self, _event=None):
        self.canvas.focus_set()
        self._toggle()

    def _on_key(self, _event=None):
        self._toggle()
        return "break"

    def _on_enter(self, _event=None):
        if not self._enabled():
            return
        self._hover_target = 1.0
        self._animate_hover()

    def _on_leave(self, _event=None):
        self._hover_target = 0.0
        self._animate_hover()

    def _animate_hover(self):
        start = self._hover
        target = self._hover_target

        def apply(value):
            self._hover = value
            self._redraw()

        self._anim_to("hover", start, target, theme.FAST, apply, easing=theme.ease_out_cubic)

    def _on_focus_in(self, _event=None):
        self._focused = True
        self._redraw()

    def _on_focus_out(self, _event=None):
        self._focused = False
        self._redraw()

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self.canvas.configure(bg=palette[self._bg_key])
            self.label.configure(bg=palette[self._bg_key],
                                 fg=palette["fg"] if self._enabled() else palette["fg_faint"])
            self._redraw()
        except tk.TclError:
            pass

    def _redraw(self):
        if not self._alive:
            return
        try:
            if not self.canvas.winfo_exists():
                return
        except tk.TclError:
            return
        self.canvas.delete("all")
        palette = self.palette
        dark = theme.is_dark(palette["bg"])
        enabled = self._enabled()
        off = palette["track"]
        on = theme.button_fill(self._accent)
        if not enabled:
            off = theme.blend(off, palette[self._bg_key], 0.45)
            on = theme.blend(on, palette[self._bg_key], 0.55)
        track = theme.blend(off, on, self._pos)
        if self._hover > 0.01 and enabled:
            track = theme.lighten(track, 0.08) if dark else theme.darken(track, 0.06)
        width, height = self.WIDTH, self.HEIGHT
        round_rect(self.canvas, 0, 0, width - 1, height - 1, height / 2.0, track)
        if self._focused:
            round_rect(self.canvas, 0, 0, width - 1, height - 1, height / 2.0, track,
                       outline=self._accent, width=1)
        knob = 18
        x = 3 + self._pos * (width - 6 - knob)
        self.canvas.create_oval(x, 3, x + knob, 3 + knob - 1, fill="#ffffff",
                                outline=theme.blend("#ffffff", "#000000", 0.16))


# ── status chips ────────────────────────────────────────────────────────────
class Chip(tk.Canvas, Animated):
    """A rounded pill with an uppercase label and a live value."""

    def __init__(self, parent, title, variable, palette, fonts, accent=None,
                 bg_key="bg", max_value=120, height=28, stretch=False):
        super().__init__(parent, bg=palette[bg_key], highlightthickness=0, bd=0,
                         height=height, width=140 if stretch else 120)
        self._anim_init()
        self.palette = palette
        self._bg_key = bg_key
        self._accent = accent or palette["accent"]
        self._height = height
        self._title = str(title).upper()
        self._variable = variable
        self._max_value = max_value
        self._title_font_tuple = fonts["chip_title"]
        self._value_font_tuple = fonts["chip_value"]
        self._title_font = tkfont.Font(root=self, font=self._title_font_tuple)
        self._value_font = tkfont.Font(root=self, font=self._value_font_tuple)
        self._title_w = int(self._title_font.measure(self._title))
        self._value = ""
        self._raw = ""
        self._stretch = stretch
        self._flash = 0.0
        self._alive = True
        self._trace = variable.trace_add("write", self._on_variable)
        self.bind("<Destroy>", self._on_destroy, add="+")
        if stretch:
            self.bind("<Configure>", lambda _event: self._redraw())
        self._update_value(animate=False)

    def _on_destroy(self, event=None):
        if event is not None and event.widget is not self:
            return
        self._alive = False
        try:
            self._variable.trace_remove("write", self._trace)
        except Exception:  # noqa: BLE001 - the variable is already gone
            pass
        self._anim_stop_all()

    def _on_variable(self, *_args):
        if self._alive:
            self._update_value(animate=True)

    def _update_value(self, animate=True):
        raw = str(self._variable.get())
        if not raw:
            raw = "\u2014"
        changed = raw != self._raw
        self._raw = raw
        if not self._stretch:
            shown = elide(raw, self._value_font, self._max_value)
            self._value = shown
            value_w = int(self._value_font.measure(shown))
            width = 10 + self._title_w + 7 + value_w + 12
            try:
                super().configure(width=width)
            except tk.TclError:
                pass
        if changed and animate and self._alive:
            self._anim_to("flash", 1.0, 0.0, 320,
                          lambda value: self._set_flash(value), easing=theme.ease_out_cubic)
        else:
            self._redraw()

    def _set_flash(self, value):
        self._flash = value
        self._redraw()

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self._redraw()
        except tk.TclError:
            pass

    def _redraw(self):
        if not self._alive or not self.winfo_exists():
            return
        self.delete("all")
        palette = self.palette
        width = self.winfo_width()
        if width <= 1:
            width = max(2, int(float(super().cget("width"))))
        height = self._height
        if self._stretch:
            available = max(24, width - 10 - self._title_w - 7 - 12)
            self._value = elide(self._raw or "\u2014", self._value_font, available)
        fill = theme.blend(palette["chip"], palette["accent_soft"], self._flash * 0.9)
        border = theme.blend(palette["border"], self._accent, self._flash * 0.55)
        round_rect(self, 0, 0, width - 1, height - 1, height / 2.0, fill,
                   outline=border, width=1)
        self.create_text(11, height / 2.0, text=self._title, anchor="w",
                         fill=theme.blend(self._accent, palette["fg"], self._flash * 0.3),
                         font=self._title_font_tuple)
        self.create_text(11 + self._title_w + 7, height / 2.0, text=self._value,
                         anchor="w", fill=palette["fg"], font=self._value_font_tuple)


# ── grade ring ──────────────────────────────────────────────────────────────
class GradeBadge(tk.Canvas, Animated):
    """The A+..F grade as an animated ring. Keeps configure(text=...) working."""

    def __init__(self, parent, palette, fonts, bg_key="surface", size=54):
        super().__init__(parent, width=size, height=size, bg=palette[bg_key],
                         highlightthickness=0, bd=0, takefocus=0)
        self._anim_init()
        self.palette = palette
        self._bg_key = bg_key
        self._size = size
        self._font_tuple = fonts["grade"]
        self.grade = ""
        self._colour = palette["border_strong"]
        self._target = palette["border_strong"]
        self._progress = 1.0

    def set_grade(self, grade, foreground=None):
        grade = str(grade or "").strip()
        if not grade:
            self._anim_cancel("reveal")
            self.grade = ""
            self._progress = 1.0
            self._redraw()
            return
        colour = foreground or self.palette["grades"].get(grade, self.palette["fg"])
        if grade == self.grade and colour == self._target:
            return
        self.grade = grade
        self._target = colour
        self._colour = self.palette["border_strong"]
        self._progress = 0.0

        def apply(amount):
            self._progress = amount
            self._colour = theme.blend(self.palette["border_strong"], self._target, amount)
            self._redraw()

        self._anim("reveal", 420, apply, easing=theme.ease_out_cubic)

    def configure(self, cnf=None, **kwargs):
        if cnf:
            kwargs.update(cnf)
        if "text" in kwargs or "foreground" in kwargs:
            text = kwargs.pop("text", self.grade)
            foreground = kwargs.pop("foreground", None)
            self.set_grade(text, foreground)
        if kwargs:
            return super().configure(**kwargs)
        return None

    config = configure

    def cget(self, option):
        if option == "text":
            return self.grade
        return super().cget(option)

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self._redraw()
        except tk.TclError:
            pass

    def set_accent(self, _colour):
        pass

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        palette = self.palette
        size = self._size
        active = bool(self.grade)
        if active:
            wash = theme.blend(palette[self._bg_key], self._colour, 0.13)
        else:
            wash = palette["surface_alt"]
        round_rect(self, 3, 3, size - 4, size - 4, (size - 6) / 2.0, wash,
                   outline=theme.blend(palette["border"], self._colour, 0.35 if active else 0.0), width=1)
        inset = 6
        box = (inset, inset, size - inset, size - inset)
        self.create_oval(*box, outline=palette["track"], width=3)
        if active and self._progress > 0.001:
            self.create_arc(*box, start=90, extent=-359.9 * self._progress,
                            style="arc", outline=self._colour, width=3)
        text = self.grade if active else "\u2013"
        colour = self._colour if active else palette["fg_faint"]
        self.create_text(size / 2.0, size / 2.0, text=text, fill=colour,
                         font=self._font_tuple, anchor="center")


# ── slim animated progress bar ──────────────────────────────────────────────
class Shimmer(tk.Canvas, Animated):
    """A 4px track with a soft pill that glides while a scan is running."""

    def __init__(self, parent, palette, accent=None, bg_key="bg", height=4):
        super().__init__(parent, height=height, bg=palette[bg_key], highlightthickness=0,
                         bd=0, takefocus=0)
        self._anim_init()
        self.palette = palette
        self._bg_key = bg_key
        self._accent = accent or palette["accent"]
        self._height = height
        self._running = False
        self._phase = 0.0
        self._started = 0.0
        self.bind("<Configure>", lambda _event: self._redraw())

    def start(self):
        if self._running:
            return
        self._running = True
        self._phase = 0.0
        self._started = time.perf_counter()
        self._tick()

    def stop(self):
        self._running = False
        self._anim_cancel("shimmer")
        self._redraw()

    def _tick(self):
        if not self._running or not self._anim_alive():
            return
        elapsed = (time.perf_counter() - self._started) * 1000.0
        cycle = 1500.0
        phase = (elapsed % cycle) / cycle
        pingpong = phase if phase <= 0.5 else 1.0 - phase
        self._phase = theme.ease_in_out_cubic(pingpong * 2.0)
        self._redraw()
        self._anim_jobs["shimmer"] = self.after(theme.FRAME_MS, self._tick)

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self._redraw()
        except tk.TclError:
            pass

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        palette = self.palette
        width = self.winfo_width()
        height = self.winfo_height()
        if width <= 1 or height <= 1:
            return
        round_rect(self, 0, 0, width - 1, height - 1, height / 2.0, palette["track"])
        if self._running:
            thumb = max(40.0, width * 0.24)
            x = self._phase * max(0.0, width - thumb)
            round_rect(self, x, 0, x + thumb - 1, height - 1, height / 2.0, self._accent)


# ── toast ───────────────────────────────────────────────────────────────────
class Toast(tk.Canvas, Animated):
    """A short confirmation that slides up from the bottom-right."""

    def __init__(self, root, palette, fonts):
        super().__init__(root, bg=palette["log_bg"], highlightthickness=0, bd=0,
                         height=38, width=140)
        self._anim_init()
        self.palette = palette
        self._font_tuple = fonts["small_bold"]
        self._font = tkfont.Font(root=self, font=self._font_tuple)
        self._text = ""
        self._kind = "success"
        self._base_y = -44
        self._visible = False
        self._hide_job = None
        self.place_forget()

    def _accent_colour(self):
        return {
            "success": self.palette["success"],
            "error": self.palette["danger"],
            "info": self.palette["info"],
            "warning": self.palette["warning"],
        }.get(self._kind, self.palette["success"])

    def show(self, message, kind="success"):
        if not self.winfo_exists():
            return
        self._cancel_hide()
        self._text = str(message)
        self._kind = kind
        self._visible = True
        width = min(560, max(140, int(self._font.measure(self._text)) + 58))
        super().configure(width=width, height=38)
        self.apply_palette(self.palette)
        self.place(relx=1.0, rely=1.0, anchor="se", x=-24, y=self._base_y + 14)

        def slide(value):
            try:
                self.place_configure(y=self._base_y + int(round(value)))
            except tk.TclError:
                pass

        self._anim_to("slide", 14.0, 0.0, theme.MEDIUM, slide, easing=theme.ease_out_cubic)
        self._hide_job = self.after(2800, self.hide)

    def hide(self):
        self._cancel_hide()
        if not self._visible:
            return

        def slide(value):
            try:
                self.place_configure(y=self._base_y + int(round(value)))
            except tk.TclError:
                pass

        def done():
            self._visible = False
            try:
                self.place_forget()
            except tk.TclError:
                pass

        self._anim_to("slide", 0.0, 14.0, 170, slide, easing=theme.ease_in_out_cubic, done=done)

    def _cancel_hide(self):
        if self._hide_job is not None:
            try:
                self.after_cancel(self._hide_job)
            except tk.TclError:
                pass
            self._hide_job = None

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette["log_bg"])
            self._redraw()
        except tk.TclError:
            pass

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        palette = self.palette
        width = max(2, int(float(super().cget("width"))))
        height = 38
        dark = theme.is_dark(palette["bg"])
        fill = palette["surface_hi"] if dark else palette["surface"]
        border = palette["border_strong"]
        text_colour = palette["fg"]
        round_rect(self, 0, 0, width - 1, height - 1, height / 2.0, fill,
                   outline=border, width=1)
        dot = self._accent_colour()
        self.create_oval(15, height / 2.0 - 4, 23, height / 2.0 + 4, fill=dot, outline=dot)
        self.create_text(33, height / 2.0, text=self._text, anchor="w",
                         fill=text_colour, font=self._font_tuple)


# ── brand mark ──────────────────────────────────────────────────────────────
class BrandMark(tk.Canvas):
    """A rounded tile with the GenSQL monogram."""

    def __init__(self, parent, palette, fonts, bg_key="bg", size=36):
        super().__init__(parent, width=size, height=size, bg=palette[bg_key],
                         highlightthickness=0, bd=0, takefocus=0)
        self.palette = palette
        self._bg_key = bg_key
        self._size = size
        self._accent = palette["accent"]
        self._font_tuple = (fonts["brand"][0], 18, "bold")
        self._redraw()

    def set_accent(self, colour):
        self._accent = colour
        self._redraw()

    def apply_palette(self, palette):
        self.palette = palette
        try:
            super().configure(bg=palette[self._bg_key])
            self._redraw()
        except tk.TclError:
            pass

    def _redraw(self):
        if not self.winfo_exists():
            return
        self.delete("all")
        size = self._size
        fill = theme.button_fill(self._accent)
        round_rect(self, 0, 0, size - 1, size - 1, size / 3.0, fill)
        round_rect(self, 1, 1, size - 2, size - 2, (size - 2) / 3.0, fill,
                   outline=theme.lighten(fill, 0.18), width=1)
        self.create_text(size / 2.0, size / 2.0 + 1, text="G", fill="#ffffff",
                         font=self._font_tuple, anchor="center")
