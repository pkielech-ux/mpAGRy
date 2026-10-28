"""Ładne tabele ASCII — wygląd jak w starej konsoli AGRy (ramki +---+)."""
from __future__ import annotations

import re
import shutil
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
ELLIPSIS = "…"
MIN_COL = 5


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


def _cells(row, columns):
    if isinstance(row, dict):
        return [clean(row.get(col)) for col in columns]
    return [clean(value) for value in row]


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


def render(columns, rows, align=None, footer=None, title=None, width=None,
           max_col=None, header_align="c", empty="brak danych") -> str:
    """Zwraca gotowy wielowierszowy tekst tabeli."""
    columns = [str(col) for col in columns]
    rows = [_cells(row, columns) for row in (rows or [])]
    footer = _cells(footer, columns) if footer else None
    align = {str(k): v for k, v in (align or {}).items()}
    width = width or terminal_width()
    max_col = max_col or max(MIN_COL, width // 2)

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

    def rule() -> str:
        return "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(values) -> str:
        return "| " + " | ".join(_pad(v, w, a)
                                 for v, w, a in zip(values, widths, cell_align)) + " |"

    out = []
    if title:
        out.append(f"{time.strftime('%Y-%m-%d %H:%M:%S')}   ::  {title}")
    out.append(rule())
    out.append("| " + " | ".join(_pad(c, w, header_align)
                                 for c, w in zip(columns, widths)) + " |")
    out.append(rule())
    if not rows and not footer:
        if empty:
            total = sum(widths) + 3 * (len(widths) - 1)
            out.append("| " + clip(empty, total).ljust(total) + " |")
            out.append(rule())
        return "\n".join(out)
    for row in rows:
        out.append(line(row))
    out.append(rule())
    if footer:
        out.append(line(footer))
        out.append(rule())
    return "\n".join(out)


def render_kv(title, items, width=None) -> str:
    return render(["parametr", "wartość"], list(items or []), title=title,
                  width=width, header_align="l")


def banner(lines, width=None) -> str:
    lines = [clean(line) for line in (lines or []) if clean(line)]
    width = width or terminal_width()
    inner = max([visible_len(line) for line in lines] + [20])
    inner = min(inner, max(20, width - 4))
    top = "+" + "-" * (inner + 2) + "+"
    body = ["| " + line.ljust(inner) + " |" if visible_len(line) <= inner
            else "| " + clip(line, inner).ljust(inner) + " |" for line in lines]
    return "\n".join([top] + body + [top])


def flatten(data, prefix="") -> list:
    """dict (zagnieżdżony) -> [[klucz, wartość]]."""
    rows = []
    for key, value in (data or {}).items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            rows.extend(flatten(value, name + "."))
        elif isinstance(value, (list, tuple)):
            rows.append([name, ", ".join(clean(v) for v in value)])
        else:
            rows.append([name, value])
    return rows