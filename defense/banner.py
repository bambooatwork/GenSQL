"""The startup logo, and the animation that plays with it."""

import os
import sys
import time

LOGO = (
    "  ██████╗ ███████╗███╗   ██╗███████╗ ██████╗ ██╗",
    " ██╔════╝ ██╔════╝████╗  ██║██╔════╝██╔═══██╗██║",
    " ██║  ███╗█████╗  ██╔██╗ ██║███████╗██║   ██║██║",
    " ██║   ██║██╔══╝  ██║╚██╗██║╚════██║██║▄▄ ██║██║",
    " ╚██████╔╝███████╗██║ ╚████║███████║╚██████╔╝███████╗",
    "  ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚══▀▀═╝ ╚══════╝",
)

TAGLINE = "built by Jeevraj"
SUBTITLE = "security toolkit  ·  defense and scanning  ·  v1.1"

RESET = "\033[0m"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"
CLEAR = "\033[H\033[J"

# cyan -> violet, so the sweep reads as one continuous band
STOPS = ((34, 211, 238), (99, 102, 241), (192, 132, 252))


def _blend(t):
    """Colour at 0..1 along the gradient."""
    t = min(max(t, 0.0), 1.0)
    span = 1.0 / (len(STOPS) - 1)
    index = min(int(t / span), len(STOPS) - 2)
    local = (t - index * span) / span
    a, b = STOPS[index], STOPS[index + 1]
    return tuple(int(a[i] + (b[i] - a[i]) * local) for i in range(3))


def _paint(text, colour, dim=False):
    r, g, b = colour
    prefix = "\033[2m" if dim else ""
    return "%s\033[38;2;%d;%d;%dm%s%s" % (prefix, r, g, b, text, RESET)


def _logo_frame(progress, sweep):
    """Logo with a moving highlight; lines fade in with progress."""
    visible = max(1, int(round(progress * len(LOGO))))
    out = []
    width = max(len(line) for line in LOGO)
    for index, line in enumerate(LOGO[:visible]):
        cells = []
        for column, char in enumerate(line):
            if char == " ":
                cells.append(" ")
                continue
            position = column / float(width)
            distance = abs(position - sweep)
            # a bright band travels across, the rest sits in the gradient
            bright = max(0.0, 1.0 - distance * 3.2)
            base = _blend(position)
            lit = tuple(min(255, int(c + (255 - c) * bright * 0.85)) for c in base)
            cells.append(_paint(char, lit))
        out.append("".join(cells))
    return out


def _typewriter(text, step, colour):
    return _paint(text[:step], colour)


def animate(stream=None, frames=22, delay=0.035):
    """Play the logo. Restores the cursor even if interrupted."""
    stream = stream or sys.stdout
    try:
        stream.write(HIDE_CURSOR)
        for frame in range(frames):
            progress = min(1.0, (frame + 1) / (frames * 0.45))
            sweep = (frame / float(frames)) * 1.35 - 0.15
            lines = _logo_frame(progress, sweep)
            stream.write(CLEAR + "\n")
            for line in lines:
                stream.write("  " + line + "\n")
            stream.write("\n")
            stream.flush()
            time.sleep(delay)

        # tagline types itself in
        for step in range(0, len(TAGLINE) + 1, 2):
            stream.write(CLEAR + "\n")
            for line in _logo_frame(1.0, 0.5):
                stream.write("  " + line + "\n")
            stream.write("\n  " + _typewriter(TAGLINE, step, (250, 204, 21)) + "\n")
            stream.flush()
            time.sleep(0.012)

        stream.write(CLEAR + "\n")
        for line in _logo_frame(1.0, 0.5):
            stream.write("  " + line + "\n")
        stream.write("\n  " + _paint(TAGLINE, (250, 204, 21)))
        stream.write("\n  " + _paint(SUBTITLE, (148, 163, 184), dim=True) + "\n\n")
        stream.flush()
    except (KeyboardInterrupt, OSError):
        pass
    finally:
        stream.write(SHOW_CURSOR)
        stream.flush()


def plain():
    """The logo without colour or motion, for pipes, logs and CI."""
    lines = ["  " + line for line in LOGO]
    lines.append("")
    lines.append("  %s - %s" % (TAGLINE, SUBTITLE))
    return "\n".join(lines)


def play(stream=None, force=False):
    """Animate on a terminal; print the plain logo anywhere else."""
    stream = stream or sys.stdout
    try:
        interactive = stream.isatty()
    except (AttributeError, ValueError):
        interactive = False

    if force or (
        interactive
        and not os.environ.get("NO_COLOR")
        and os.environ.get("GENSQL_NO_ANIM") != "1"
    ):
        animate(stream)
    else:
        stream.write(plain() + "\n")
        stream.flush()
