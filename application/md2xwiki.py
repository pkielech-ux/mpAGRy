#!/usr/bin/env python3
"""Konwersja Markdown -> XWiki/2.1 (bez zaleznosci zewnetrznych).

Zrodlo: docs/*.md   Wynik: docs-xwiki/*.xwiki

Mapowanie:
  # H1..###### H6        -> = H1 =  ..  ===== H5 =====
  tabela GFM            -> |=Naglowek  /  |komorka
  ```bash ... ```        -> {{code language="bash"}} ... {{/code}}
  `kod`                 -> ##kod##
  **bold** / *italic*   -> **bold** / //italic//
  [tekst](url)          -> [[tekst>>url]]
  - / 1. (zagniezdzone) -> * / ** / ***  oraz  1. / 11. / 111.
  ---                   -> ----
  > cytat               -> > cytat
  { } | ~               -> ~{ ~} ~| ~~

Uzycie:
  python3 application/md2xwiki.py                          # docs/ -> docs-xwiki/
  python3 application/md2xwiki.py --src docs --dst docs-xwiki
  python3 application/md2xwiki.py --input plik.md [--output plik.xwiki]
  python3 application/md2xwiki.py --input plik.md --check
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# ------------------------------------------------------------------ escape

def esc_literal(text: str) -> str:
    """Escapuje znaki specjalne XWiki/2.1 w tekscie bez formatowania."""
    text = text.replace("~", "~~")
    text = text.replace("{", "~{").replace("}", "~}")
    text = text.replace("|", "~|")
    return text


def esc_code(text: str) -> str:
    """Escapuje tresc inline-code (##...#)."""
    text = text.replace("~", "~~")
    text = text.replace("#", "~#")
    text = text.replace("{", "~{").replace("}", "~}")
    return text


# ------------------------------------------------------------------ inline
_INLINE_CODE = re.compile(r"(`+)(.+?)\1")
_BOLD = re.compile(r"\*\*(?!\s)(.+?)(?<!\s)\*\*")
_ITALIC = re.compile(r"(?<!\*)\*(?!\*)(?!\s)(.+?)(?<!\s)\*(?!\*)")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")


def _inline_text(text: str) -> str:
    text = esc_literal(text)
    text = _LINK.sub(lambda m: "[[%s>>%s]]" % (m.group(1).strip(), m.group(2).strip()), text)
    text = _BOLD.sub(lambda m: "**%s**" % m.group(1), text)
    text = _ITALIC.sub(lambda m: "//%s//" % m.group(1), text)
    return text


def inline(text: str) -> str:
    """Inline Markdown -> XWiki/2.1 z ochrona blokow inline-code."""
    out: list[str] = []
    pos = 0
    for match in _INLINE_CODE.finditer(text):
        out.append(_inline_text(text[pos:match.start()]))
        out.append("##%s##" % esc_code(match.group(2)))
        pos = match.end()
    out.append(_inline_text(text[pos:]))
    return "".join(out)


# ------------------------------------------------------------------ tabele

def _split_row(line: str) -> list[str]:
    """Dzieli wiersz tabeli GFM, respektujac \\| jako literalny pipe."""
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]

    cells: list[str] = []
    buffer: list[str] = []
    escaped = False
    for char in line:
        if escaped:
            buffer.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "|":
            cells.append("".join(buffer).strip())
            buffer = []
            continue
        buffer.append(char)
    cells.append("".join(buffer).strip())
    return cells


_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$")


def is_table_sep(line: str) -> bool:
    return bool(_TABLE_SEP.match(line))


def convert_table(lines: list[str], start: int) -> tuple[str, int]:
    """Markdown GFM -> natywna tabela XWiki/2.1 (|=naglowek, |komorka)."""
    header = _split_row(lines[start])
    width = len(header)

    rows: list[list[str]] = []
    index = start + 2
    while index < len(lines) and lines[index].strip().startswith("|"):
        row = _split_row(lines[index])
        while len(row) < width:
            row.append("")
        rows.append(row[:width])
        index += 1

    def cell(text: str) -> str:
        # Pipe wewnatrz komorki nie moze byc escapowany jako ~| (XWiki rozbija to
        # na kolumny), dlatego zamieniamy go na encje HTML.
        return inline(text).replace("~|", "&#124;")

    out = ["|" + "|".join("=%s" % cell(c) for c in header)]
    for row in rows:
        out.append("|" + "|".join(cell(c) for c in row))
    return "\n".join(out), index


# ------------------------------------------------------------------ bloki
_FENCE = re.compile(r"^(\s*)```([\w+#.-]*)\s*$")
_HEAD = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_HR = re.compile(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$")
_LI = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
_QUOTE = re.compile(r"^>\s?(.*)$")


def _heading(level: int, text: str) -> str:
    level = max(1, min(level, 5))
    mark = "=" * level
    return "%s %s %s" % (mark, inline(text), mark)


def _list_item(indent: int, marker: str, text: str) -> str:
    """Punktowana: * ** ***   Numerowana: 1. 11. 111. (znacznik powtorzony = poziom)."""
    depth = min(indent, 4) + 1
    if marker[0].isdigit():
        prefix = "1" * depth + "."
    else:
        prefix = "*" * depth
    return "%s %s" % (prefix, inline(text))


def md_to_xwiki(md: str) -> str:
    lines = md.splitlines()
    out: list[str] = []

    in_code = False
    code_lang = ""
    code_lines: list[str] = []
    index = 0

    def flush_code() -> None:
        nonlocal code_lines, code_lang, in_code
        body = "\n".join(code_lines)
        if code_lang:
            out.append('{{code language="%s"}}' % code_lang)
        else:
            out.append("{{code}}")
        out.append(body)
        out.append("{{/code}}")
        out.append("")
        code_lines = []
        code_lang = ""
        in_code = False

    while index < len(lines):
        line = lines[index]

        fence = _FENCE.match(line)
        if fence:
            if in_code:
                flush_code()
            else:
                code_lang = (fence.group(2) or "").strip().lower()
                code_lines = []
                in_code = True
            index += 1
            continue

        if in_code:
            code_lines.append(line)
            index += 1
            continue

        if not line.strip():
            if out and out[-1] != "":
                out.append("")
            index += 1
            continue

        head = _HEAD.match(line)
        if head:
            out.append(_heading(len(head.group(1)), head.group(2)))
            out.append("")
            index += 1
            continue

        if _HR.match(line):
            out.append("----")
            out.append("")
            index += 1
            continue

        if line.strip().startswith("|") and index + 1 < len(lines) \
                and is_table_sep(lines[index + 1]):
            block, index = convert_table(lines, index)
            out.append(block)
            out.append("")
            continue

        item = _LI.match(line)
        if item:
            indent = len(item.group(1).replace("\t", "    ")) // 2
            out.append(_list_item(indent, item.group(2), item.group(3)))
            index += 1
            continue

        quote = _QUOTE.match(line)
        if quote:
            out.append("> %s" % inline(quote.group(1)))
            index += 1
            continue

        paragraph = [line.strip()]
        while index + 1 < len(lines):
            nxt = lines[index + 1]
            if not nxt.strip() or _HEAD.match(nxt) or _HR.match(nxt) \
                    or _FENCE.match(nxt) or _LI.match(nxt) or _QUOTE.match(nxt) \
                    or nxt.strip().startswith("|"):
                break
            index += 1
            paragraph.append(nxt.strip())
        out.append(" ".join(inline(p) for p in paragraph))
        out.append("")
        index += 1

    if in_code:
        flush_code()

    while out and out[-1] == "":
        out.pop()
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ CLI

def convert_text(md: str) -> str:
    return md_to_xwiki(md)


def convert_file(src: Path, dst: Path) -> Path:
    md = src.read_text(encoding="utf-8")
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(convert_text(md), encoding="utf-8")
    return dst


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", default="docs")
    parser.add_argument("--dst", default="docs-xwiki")
    parser.add_argument("--input")
    parser.add_argument("--output")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    if args.input:
        src = Path(args.input)
        if not src.is_file():
            print("[FAIL] brak pliku %s" % src, file=sys.stderr)
            return 2
        if args.check:
            sys.stdout.write(convert_text(src.read_text(encoding="utf-8")))
            return 0
        dst = Path(args.output) if args.output else Path(args.dst) / (src.stem + ".xwiki")
        convert_file(src, dst)
        print("[OK] %s -> %s" % (src, dst))
        return 0

    src_dir = Path(args.src)
    if not src_dir.is_dir():
        print("[FAIL] brak katalogu %s" % src_dir, file=sys.stderr)
        return 2
    files = sorted(src_dir.glob("*.md"))
    if not files:
        print("[FAIL] brak plikow .md w %s" % src_dir, file=sys.stderr)
        return 2

    dst_dir = Path(args.dst)
    for src in files:
        dst = dst_dir / (src.stem + ".xwiki")
        convert_file(src, dst)
        print("[OK] %s -> %s" % (src.name, dst.name))

    print("\nGotowe: %d plikow w %s" % (len(files), dst_dir))
    print("XWiki: edytuj strone w trybie 'Wiki' (skladnia XWiki/2.1) i wklej tresc.")
    return 0


if __name__ == "__main__":
    sys.exit(main())