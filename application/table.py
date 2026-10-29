"""Tabele ASCII/UTF-8 z ramkami, kolorami nagłówka i automatycznym dopasowaniem.

Wygląd:
  2026-10-28 20:14:02  ::  Routery
  ┌────────┬──────────────────────┬───────┬───────┐
  │ router │        adres         │ stan  │ sesje │
  ├────────┼──────────────────────┼───────┼───────┤
  │ AGR34  │ 192.168.100.34:55222 │  UP   │   312 │
  ├────────┼──────────────────────┼───────┼───────┤
  │ SUM    │                      │       │   312 │
  └────────┴──────────────────────┴───────┴───────┘

Zmienne środowiskowe: MPAGR_ASCII=1 (ramki ASCII), MPAGR_NO_COLOR=1 (bez ANSI).
"""
from __future__ import annotations

import os
import re
import shutil
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
ELLIPSIS = "…"
MIN_COL = 4

ASCII_MODE = os.environ.get("MPAGR_ASCII", "").strip() in ("1", "true", "yes")
NO_COLOR = os.environ.get("MPAGR_NO_COLOR", "").strip() in ("1", "true", "yes")

BOX = {
    "h": "─", "v": "│", "tl": "┌", "tm": "┬", "tr": "┐",
    "ml": "├", "mm": "┼", "mr": "┤", "bl": "└", "bm": "┴", "br": "┘",
}
if ASCII_MODE:
    BOX = {"h": "-", "v": "|", "tl": "+", "tm": "+", "tr": "+",
           "ml": "+", "mm": "+", "mr": "+", "bl": "+", "bm": "+", "br": "+"}

C_RESET = "\033[0m"
C_HEAD = "\033[1;36m"      # bold cyan - nagłówek
C_BORDER = "\033[90m"      # grey - ramki
C_FOOT = "\033[1m"         # bold - stopka (SUM)
C_TITLE = "\033[1;37m"


def _colors(enabled=None) -> bool:
    if enabled is not None:
        return bool(enabled) and not NO_COLOR
    return (not NO_COLOR) and os.environ.get("TERM", "") not in ("dumb", "")


def terminal_width(default: int = 120) -> int:
    try:
        return shutil.get_terminal_size((default, 30)).columns
    except (OSError, ValueError):
        return default


def clean(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "YES" if value else "NO"
    return str(value)


def visible_len(text: str) -> int:
    return len(ANSI_RE.sub("", str(text)))


def clip(text: str, width: int) -> str:
    text = str(text)
    if width <= 0:
        return ""
    if visible_len(text) <= width:
        return text
    plain = ANSI_RE.sub("", text)
    return plain[: max(0, width - 1)] + ELLIPSIS


def _pad(text: str, width: int, align: str) -> str:
    text = clip(text, width)
    space = width - visible_len(text)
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


def render(columns, rows, align=None, footer=None, title=None, width=None,
           max_col=None, header_align="c", empty="brak danych", colors=None,
           zebra=False) -> str:
    """Zwraca gotowy wielowierszowy tekst tabeli (zgodny ze starym API)."""
    columns = [str(c) for c in columns]
    rows = [_cells(r, columns) for r in (rows or [])]
    footer = _cells(footer, columns) if footer else None
    align = {str(k): v for k, v in (align or {}).items()}
    width = width or terminal_width()
    max_col = max_col or max(MIN_COL, width // 2)
    use_color = _colors(colors)

    widths = []
    for index, col in enumerate(columns):
        longest = visible_len(col)
        for row in rows:
            longest = max(longest, visible_len(row[index]))
        if footer:
            longest = max(longest, visible_len(footer[index]))
        widths.append(min(max(longest, MIN_COL), max_col))

    overhead = 3 * len(columns) + 1
    while widths and sum(widths) + overhead > width:
        index = max(range(len(widths)), key=lambda k: widths[k])
        if widths[index] <= MIN_COL:
            break
        widths[index] -= 1

    cell_align = [align.get(col, "l") for col in columns]

    def paint(text, code):
        return "%s%s%s" % (code, text, C_RESET) if use_color else text

    def rule(left, mid, right):
        body = mid.join(BOX["h"] * (w + 2) for w in widths)
        return paint("%s%s%s" % (left, body, right), C_BORDER)

    def line(values, is_footer=False):
        parts = []
        for value, w, a in zip(values, widths, cell_align):
            cell = _pad(value, w, a)
            parts.append(paint(cell, C_FOOT) if is_footer else cell)
        return paint(BOX["v"], C_BORDER) + " " + \
            (" %s " % paint(BOX["v"] + " ", C_BORDER)).join(parts).replace(
                paint(BOX["v"] + " ", C_BORDER), paint(BOX["v"], C_BORDER) + " ") + " " + \
            paint(BOX["v"], C_BORDER)

    out = []
    if title:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        out.append("%s  ::  %s" % (paint(stamp, C_BORDER), paint(str(title), C_TITLE)))
    out.append(rule(BOX["tl"], BOX["tm"], BOX["tr"]))
    out.append(line([_pad(c, w, header_align) for c, w in zip(columns, widths)])
               .replace(BOX["v"], BOX["v"]))
    if use_color:
        # kolorujemy nagłówek: podmiana na wersję z C_HEAD
        header_line = out[-1]
        plain = ANSI_RE.sub("", header_line)
        out[-1] = C_HEAD + plain + C_RESET
    out.append(rule(BOX["ml"], BOX["mm"], BOX["mr"]))
    if not rows and not footer:
        if empty:
            total = sum(widths) + 3 * (len(widths) - 1)
            out.append(paint(BOX["v"], C_BORDER) + " " + clip(empty, total).ljust(total)
                       + " " + paint(BOX["v"], C_BORDER))
            out.append(rule(BOX["bl"], BOX["bm"], BOX["br"]))
        return "\n".join(out)
    for index, row in enumerate(rows):
        text = line(row)
        if zebra and use_color and index % 2:
            plain = ANSI_RE.sub("", text)
            out.append(plain.replace(BOX["v"], paint(BOX["v"], C_BORDER)))
        else:
            out.append(text)
    out.append(rule(BOX["ml"], BOX["mm"], BOX["mr"]))
    if footer:
        out.append(line(footer, is_footer=True))
        out.append(rule(BOX["ml"], BOX["mm"], BOX["mr"]))
    out.append(rule(BOX["bl"], BOX["bm"], BOX["br"]))
    return "\n".join(out)


def render_kv(title, items, width=None, colors=None) -> str:
    return render(["parametr", "wartość"], list(items or []), title=title,
                  width=width, header_align="l", colors=colors)


def banner(lines, width=None, colors=None) -> str:
    lines = [clean(line) for line in (lines or []) if clean(line)]
    width = width or terminal_width()
    inner = min(max([visible_len(line) for line in lines] + [20]), max(20, width - 4))
    paint = (lambda t, c: "%s%s%s" % (c, t, C_RESET)) if _colors(colors) else (lambda t, c: t)
    top = paint(BOX["tl"] + BOX["h"] * (inner + 2) + BOX["tr"], C_BORDER)
    bottom = paint(BOX["bl"] + BOX["h"] * (inner + 2) + BOX["br"], C_BORDER)
    body = []
    for line in lines:
        text = clip(line, inner)
        body.append(paint(BOX["v"], C_BORDER) + " " + text.ljust(inner) + " "
                    + paint(BOX["v"], C_BORDER))
    return "\n".join([top] + body + [bottom])


def bar(value, maximum, width=24, char="█", empty="░") -> str:
    """Prosty pasek: 42% -> '████████░░░░░░░░░░░░'."""
    try:
        ratio = 0.0 if not maximum else max(0.0, min(1.0, float(value) / float(maximum)))
    except (TypeError, ValueError, ZeroDivisionError):
        ratio = 0.0
    filled = int(round(ratio * width))
    return char * filled + empty * (width - filled)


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