"""Tabele UTF-8/ASCII z ramkami, kolorami i dopasowaniem do szerokosci terminala.

Wyglad:
  2026-10-29 13:36:00  ::  Routery
  ┌────────┬──────────────────────┬───────┬───────┐
  │ router │        adres         │ stan  │ sesje │
  ├────────┼──────────────────────┼───────┼───────┤
  │ AGR34  │ 192.168.100.34:55222 │  UP   │   312 │
  ├────────┼──────────────────────┼───────┼───────┤
  │ SUM    │                      │       │   312 │
  └────────┴──────────────────────┴───────┴───────┘

Sterowanie:
  MPAGR_ASCII=1        ramki ASCII (+-|) zamiast Unicode
  MPAGR_NO_COLOR=1     bez ANSI
  MPAGR_COLOR=1        wymus kolory (np. do potoku)
  set_color_override() / set_width_override() - uzywane przez serwer SSH
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
ELLIPSIS = "…"
MIN_COL = 4

BOX = {"h": "─", "v": "│", "tl": "┌", "tm": "┬", "tr": "┐",
       "ml": "├", "mm": "┼", "mr": "┤", "bl": "└", "bm": "┴", "br": "┘"}
if os.environ.get("MPAGR_ASCII", "").strip().lower() in ("1", "true", "yes"):
    BOX = {"h": "-", "v": "|", "tl": "+", "tm": "+", "tr": "+",
           "ml": "+", "mm": "+", "mr": "+", "bl": "+", "bm": "+", "br": "+"}

C_RESET = "\033[0m"
C_HEAD = "\033[1;36m"
C_BORDER = "\033[90m"
C_FOOT = "\033[1m"
C_TITLE = "\033[1;37m"

_OVERRIDE = {"color": None, "width": None}


# ------------------------------------------------------------------ sterowanie
def set_color_override(value):
    """True/False = wymus; None = automatycznie (tty)."""
    _OVERRIDE["color"] = value


def set_width_override(value):
    """Szerokosc terminala (np. z PTY klienta SSH); None = auto."""
    _OVERRIDE["width"] = int(value) if value else None


def color_enabled() -> bool:
    if _OVERRIDE["color"] is not None:
        return bool(_OVERRIDE["color"])
    if os.environ.get("MPAGR_NO_COLOR", "").strip().lower() in ("1", "true", "yes"):
        return False
    if os.environ.get("MPAGR_COLOR", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def terminal_width(default: int = 120) -> int:
    if _OVERRIDE["width"]:
        return int(_OVERRIDE["width"])
    try:
        return shutil.get_terminal_size((default, 30)).columns
    except (OSError, ValueError):
        return default


# ------------------------------------------------------------------ pomocnicze
def clean(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "YES" if value else "NO"
    return str(value)


def visible_len(text) -> int:
    return len(ANSI_RE.sub("", str(text)))


def clip(text, width: int) -> str:
    text = str(text)
    if width <= 0:
        return ""
    plain = ANSI_RE.sub("", text)
    if len(plain) <= width:
        return plain
    return plain[: max(0, width - 1)] + ELLIPSIS


def _pad(text, width: int, align: str) -> str:
    text = clip(text, width)
    space = width - len(text)
    if space <= 0:
        return text
    if align == "r":
        return " " * space + text
    if align == "c":
        left = space // 2
        return " " * left + text + " " * (space - left)
    return text + " " * space


def _cells(row, columns):
    if isinstance(row, dict):
        return [clean(row.get(col)) for col in columns]
    return [clean(value) for value in row]


# ------------------------------------------------------------------ render
def render(columns, rows, align=None, footer=None, title=None, width=None,
           max_col=None, header_align="c", empty="brak danych", colors=None,
           zebra=False) -> str:
    """Zwraca gotowa tabele (wielowierszowy tekst)."""
    columns = [str(c) for c in columns]
    count = len(columns)

    body = []
    for row in (rows or []):
        cells = _cells(row, columns)
        if len(cells) < count:
            cells += [""] * (count - len(cells))
        body.append(cells[:count])

    foot = None
    if footer:
        foot = _cells(footer, columns)
        if len(foot) < count:
            foot += [""] * (count - len(foot))
        foot = foot[:count]

    align_map = {str(k): v for k, v in (align or {}).items()}
    aligns = [align_map.get(col, "l") for col in columns]

    total = int(width or terminal_width())
    limit = max_col or max(MIN_COL, total // 2)
    use_color = color_enabled() if colors is None else bool(colors)

    widths = []
    for index, col in enumerate(columns):
        longest = max(visible_len(col), MIN_COL)
        for row in body:
            longest = max(longest, visible_len(row[index]))
        if foot:
            longest = max(longest, visible_len(foot[index]))
        widths.append(min(longest, limit))

    overhead = 3 * count + 1
    guard = 0
    while sum(widths) + overhead > total and guard < 10000:
        guard += 1
        index = max(range(count), key=lambda k: widths[k])
        if widths[index] <= MIN_COL:
            break
        widths[index] -= 1

    def paint(text, code):
        return ("%s%s%s" % (code, text, C_RESET)) if (use_color and code) else text

    def border(left, mid, right):
        return paint(left + mid.join(BOX["h"] * (w + 2) for w in widths) + right, C_BORDER)

    sep = paint(BOX["v"], C_BORDER)

    def line(values, aligns_, color=None):
        parts = [_pad(v, w, a) for v, w, a in zip(values, widths, aligns_)]
        if color:
            parts = [paint(p, color) for p in parts]
        return sep + " " + (" " + sep + " ").join(parts) + " " + sep

    out = []
    if title:
        out.append(paint(time.strftime("%Y-%m-%d %H:%M:%S"), C_BORDER)
                   + "  ::  " + paint(str(title), C_TITLE))
    out.append(border(BOX["tl"], BOX["tm"], BOX["tr"]))
    out.append(line(columns, [header_align] * count, C_HEAD))
    out.append(border(BOX["ml"], BOX["mm"], BOX["mr"]))

    if not body and not foot:
        inner = sum(widths) + 3 * (count - 1)
        out.append(sep + " " + clip(empty, inner).ljust(inner) + " " + sep)
        out.append(border(BOX["bl"], BOX["bm"], BOX["br"]))
        return "\n".join(out)

    for row in body:
        out.append(line(row, aligns))
    out.append(border(BOX["ml"], BOX["mm"], BOX["mr"]))
    if foot:
        out.append(line(foot, aligns, C_FOOT))
        out.append(border(BOX["ml"], BOX["mm"], BOX["mr"]))
    out.append(border(BOX["bl"], BOX["bm"], BOX["br"]))
    return "\n".join(out)


def render_kv(title, items, width=None, colors=None) -> str:
    return render(["parametr", "wartość"], list(items or []), title=title,
                  width=width, header_align="l", colors=colors)


def banner(lines, width=None, colors=None) -> str:
    lines = [clean(line) for line in (lines or []) if clean(line)]
    total = width or terminal_width()
    inner = min(max([visible_len(line) for line in lines] + [20]), max(20, total - 4))
    use_color = color_enabled() if colors is None else bool(colors)

    def paint(text, code):
        return ("%s%s%s" % (code, text, C_RESET)) if (use_color and code) else text

    top = paint(BOX["tl"] + BOX["h"] * (inner + 2) + BOX["tr"], C_BORDER)
    bottom = paint(BOX["bl"] + BOX["h"] * (inner + 2) + BOX["br"], C_BORDER)
    side = paint(BOX["v"], C_BORDER)
    body = [side + " " + clip(line, inner).ljust(inner) + " " + side for line in lines]
    return "\n".join([top] + body + [bottom])


def bar(value, maximum, width=24, char="█", empty_char="░") -> str:
    try:
        ratio = 0.0 if not maximum else max(0.0, min(1.0, float(value) / float(maximum)))
    except (TypeError, ValueError, ZeroDivisionError):
        ratio = 0.0
    filled = int(round(ratio * width))
    return char * filled + empty_char * (width - filled)


def flatten(data, prefix="") -> list:
    rows = []
    for key, value in (data or {}).items():
        name = "%s%s" % (prefix, key)
        if isinstance(value, dict):
            rows.extend(flatten(value, name + "."))
        elif isinstance(value, (list, tuple)):
            rows.append([name, ", ".join(clean(v) for v in value)])
        else:
            rows.append([name, value])
    return rows