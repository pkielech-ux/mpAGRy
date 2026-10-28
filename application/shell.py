"""Konsola shell MPAGR — tabele ASCII, historia jak w bashu, pasek na dole.

./main.py shell          (opcjonalnie: --plain)
"""
from __future__ import annotations

import os
import re
import shlex
import sys

from .table import banner, render, terminal_width

try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    from prompt_toolkit.completion import NestedCompleter
    from prompt_toolkit.formatted_text import HTML
    from prompt_toolkit.history import FileHistory, InMemoryHistory
    from prompt_toolkit.styles import Style
except ImportError:                                   # pragma: no cover
    PromptSession = None

HELP_ROWS = [
    ["status", "stan procesu, cache, routerów, DB"],
    ["refresh [router]", "odśwież cache sesji z routerów"],
    ["pppoe stats", "statystyki PPPoE (tabele + SUM)"],
    ["pppoe show <pole> <fraza> [router]", "szukaj sesji (ip|login|client|ip6|pd|if|mac|band|state)"],
    ["pppoe show all [router]", "wszystkie sesje z cache"],
    ["pppoe terminate <pole> <fraza> [router] [--ssh] [--force]", "rozłącz sesje"],
    ["client show <ip|login> [--days N] [--raw]", "diagnostyka: adresy, czasy, NAT444, radacct"],
    ["client history <ip|login> [--days N] [--limit N] [--active]", "historia radacct"],
    ["client nat444 <ip> [--days N] [--active]", "sesje NAT444 (public IP + porty)"],
    ["client timeline <ip|login> [--days N]", "oś czasu klienta"],
    ["history [N]", "historia poleceń (jak w bashu)"],
    ["!N / !!", "powtórz polecenie N / ostatnie"],
    ["log [N] / clear / help / exit", ""],
]

HISTORY_RE = re.compile(r"^!(?P<idx>\d*)$")


class Shell:
    def __init__(self, ctx):
        self.ctx = ctx
        self.diag = ctx.diag
        self.logger = ctx.logger
        cfg = ctx.cfg.get("shell") or {}
        self.history_path = os.path.expanduser(cfg.get("history", "~/.mpagr_history"))
        self.vi_mode = bool(cfg.get("vi_mode", False))
        self.width = int(cfg.get("width") or terminal_width())
        self._commands = []
        self._session = None

    # ------------------------------------------------------------------ render
    def _emit(self, payload):
        width = min(self.width, terminal_width())
        if payload is None:
            return
        if not isinstance(payload, dict):
            print(payload)
            return

        for block in payload.get("kv") or []:
            print(render(["parametr", "wartość"], block.get("items") or [],
                         title=block.get("title"), width=width, header_align="l"))

        for table in payload.get("tables") or []:
            print(render(table.get("columns") or [],
                         table.get("rows") or [],
                         align=table.get("align"),
                         footer=table.get("footer"),
                         title=table.get("title"),
                         width=width))
            if table.get("note"):
                print(f"  {table['note']}")

        for note in payload.get("notes") or []:
            print(f"  \033[90m{note}\033[0m")

        if payload.get("count") is not None and not payload.get("tables") and not payload.get("kv"):
            print(f"  wyników: {payload['count']}")

        if payload.get("error"):
            print(f"\n\033[91m{payload['error']}\033[0m")

    def _emit_flat(self, data, title="status"):
        rows = []
        for key, value in self._walk(data):
            rows.append([key, value])
        print(render(["parametr", "wartość"], rows, title=title,
                     width=min(self.width, terminal_width()), header_align="l"))

    def _walk(self, data, prefix=""):
        for key, value in (data or {}).items():
            name = f"{prefix}{key}"
            if isinstance(value, dict):
                yield from self._walk(value, name + ".")
            elif isinstance(value, (list, tuple)):
                yield name, ", ".join(str(v) for v in value)
            elif isinstance(value, bool):
                yield name, "YES" if value else "NO"
            else:
                yield name, "" if value is None else value

    # ------------------------------------------------------------------ parsowanie
    @staticmethod
    def _flags(tokens):
        flags, rest = set(), []
        for token in tokens:
            if token.startswith("--"):
                flags.add(token[2:].lower())
            else:
                rest.append(token)
        return flags, rest

    @staticmethod
    def _int(value, default=None):
        try:
            return int(value)
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _opts(rest):
        """--days 7 --limit 50 --active  ->  {'days': 7, 'limit': 50, 'active': True}"""
        opts, plain = {}, []
        index = 0
        while index < len(rest):
            token = rest[index]
            if token.startswith("--"):
                name = token[2:].lower()
                nxt = rest[index + 1] if index + 1 < len(rest) else None
                if nxt is not None and not nxt.startswith("--") and re.fullmatch(r"\d+", nxt):
                    opts[name] = int(nxt)
                    index += 2
                    continue
                opts[name] = True
            else:
                plain.append(token)
            index += 1
        return opts, plain

    # ------------------------------------------------------------------ komendy
    def execute(self, line):
        line = (line or "").strip()
        if not line:
            return
        # historia jak w bashu: !! i !N
        if line.startswith("!"):
            match = HISTORY_RE.match(line)
            if match:
                idx = match.group("idx")
                if idx:
                    try:
                        line = self._commands[int(idx) - 1]
                    except IndexError:
                        print(f"brak polecenia {idx} w historii")
                        return
                elif self._commands:
                    line = self._commands[-1]
                else:
                    print("pusta historia")
                    return
        self._commands.append(line)

        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            print(f"błąd składni: {exc}")
            return
        if not tokens:
            return

        cmd = tokens[0].lower()
        try:
            if cmd in ("exit", "quit"):
                raise SystemExit(0)
            elif cmd == "help":
                print(render(["polecenie", "opis"], HELP_ROWS, title="MPAGR — pomoc",
                             width=min(self.width, terminal_width())))
            elif cmd == "clear":
                os.system("clear")
            elif cmd == "status":
                status = self.ctx.status()
                self._emit_flat(status, "status")
                dbs = status.get("db") or {}
                print(render(["baza", "stan"], [[k, "OK" if v else "FAIL"] for k, v in dbs.items()],
                             title="Bazy danych", width=min(self.width, terminal_width()),
                             align={"stan": "c"}))
            elif cmd == "refresh":
                router = tokens[1] if len(tokens) > 1 else None
                self._emit(self.ctx.diag_refresh(router))
            elif cmd == "history":
                limit = self._int(tokens[1], 30) if len(tokens) > 1 else 30
                rows = [[i + 1, text] for i, text in
                        enumerate(self._commands[-limit:])]
                offset = max(0, len(self._commands) - limit)
                rows = [[offset + i + 1, text] for i, text in
                        enumerate(self._commands[-limit:])]
                print(render(["#", "polecenie"], rows, title="historia",
                             width=min(self.width, terminal_width()), align={"#": "r"}))
            elif cmd == "log":
                limit = self._int(tokens[1], 30) if len(tokens) > 1 else 30
                for text in self.logger.recent(limit):
                    print(text)
            elif cmd == "pppoe":
                self._pppoe(tokens[1:])
            elif cmd == "client":
                self._client(tokens[1:])
            else:
                print(f"nieznane polecenie: {cmd} (wpisz help)")
        except SystemExit:
            raise
        except Exception as exc:
            self.logger.log("exception", f"shell: {exc}", "SHELL")
            print(f"\033[91mBŁĄD: {exc}\033[0m")

    def _pppoe(self, args):
        sub = args[0].lower() if args else "help"
        flags, rest = self._flags(args[1:])
        if sub == "stats":
            self._emit(self.diag.stats())
        elif sub in ("show", "sessions"):
            if not rest:
                print("  pppoe show <pole> <fraza> [router]   |   pppoe show all [router]")
                return
            if rest[0].lower() in ("all", "*"):
                self._emit(self.diag.show("login", "", rest[1] if len(rest) > 1 else None))
                return
            if len(rest) < 2:
                print("  pppoe show <pole> <fraza> [router]")
                return
            router = rest[2] if len(rest) > 2 else None
            self._emit(self.diag.show(rest[0], rest[1], router))
        elif sub in ("terminate", "term", "kill"):
            if len(rest) < 2:
                print("  pppoe terminate <pole> <fraza> [router] [--ssh] [--force]")
                return
            router = rest[2] if len(rest) > 2 and not rest[2].startswith("--") else None
            method = "ssh" if ("ssh" in flags or "cut" in flags) else "radius"
            self._emit(self.diag.terminate(rest[0], rest[1], router, method=method,
                                           force="force" in flags))
        else:
            print(render(["polecenie", "opis"], [
                ["pppoe stats", "statystyki"],
                ["pppoe show <pole> <fraza> [router]", "szukaj sesji"],
                ["pppoe show all [router]", "wszystkie sesje"],
                ["pppoe terminate <pole> <fraza> [router] [--ssh]", "rozłącz"],
            ], title="pppoe", width=min(self.width, terminal_width())))

    def _client(self, args):
        sub = args[0].lower() if args else "help"
        flags, rest = self._flags(args[1:])
        opts, plain = self._opts(rest)
        if sub == "show":
            if not plain:
                print("  client show <ip|login> [--days N] [--raw]")
                return
            self._emit(self.diag.client(plain[0], days=opts.get("days"),
                                        include_raw="raw" in flags))
        elif sub in ("history", "radacct"):
            if not plain:
                print("  client history <ip|login> [--days N] [--limit N] [--active]")
                return
            self._emit(self.diag.history(plain[0], days=opts.get("days"),
                                         limit=opts.get("limit"),
                                         active_only="active" in flags))
        elif sub == "nat444":
            if not plain:
                print("  client nat444 <ip> [--days N] [--active]")
                return
            self._emit(self.diag.nat444(plain[0], days=opts.get("days"),
                                        active_only="active" in flags))
        elif sub == "timeline":
            if not plain:
                print("  client timeline <ip|login> [--days N]")
                return
            data = self.diag.timeline(plain[0], days=opts.get("days"))
            rows = []
            for lane in data.get("lanes") or []:
                for bar in lane.get("bars") or []:
                    rows.append([lane["label"], bar.get("from"), bar.get("to"),
                                 bar.get("label") or ""])
            print(render(["oś", "od", "do", "wartość"], rows,
                         title=f"timeline {data.get('login') or data.get('ip')} "
                               f"({data.get('days')} dni)",
                         width=min(self.width, terminal_width())))
        else:
            print(render(["polecenie", "opis"], [
                ["client show <ip|login> [--days N] [--raw]", "pełna diagnostyka"],
                ["client history <ip|login> [--days N] [--limit N]", "radacct"],
                ["client nat444 <ip> [--days N] [--active]", "NAT444"],
                ["client timeline <ip|login> [--days N]", "oś czasu"],
            ], title="client", width=min(self.width, terminal_width())))

    # ------------------------------------------------------------------ pętla
    def _history(self):
        try:
            directory = os.path.dirname(self.history_path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            return FileHistory(self.history_path)
        except Exception as exc:                       # brak zapisu -> in-memory
            self.logger.display("e1", f"historia (fallback in-memory): {exc}", "SHELL")
            return InMemoryHistory()

    def _bar(self):
        try:
            sessions = self.ctx.cache.count()
            age = self.ctx.cache.age()
            jobs = self.ctx.jobs.size()
        except Exception:
            sessions, age, jobs = "?", "?", "?"
        label = getattr(self.ctx, "host_label", None) or "mpagr"
        left = f" {label}  MPAGR {self.ctx.status().get('version')} "
        right = f"sesje: {sessions}  cache: {age}s  jobs: {jobs}  orphan: " \
                f"{(self.ctx.cfg.get('pppoe') or {}).get('orphan_policy', 'report')} " \
                f"| ↑↓ historia  Ctrl-R szukaj  help "
        return HTML(f'<style bg="#005f87" fg="#ffffff">{_escape(left)}</style>'
                    f'<style bg="#0b4f6c" fg="#d7dbe0">{_escape(right)}</style>')

    def run(self, plain=False):
        version = self.ctx.status().get("version")
        print(banner([f"MPAGR {version}  —  MULTIPLAY AGR management",
                      f"{getattr(self.ctx, 'host_label', 'mpagr')}  |  "
                      f"{len(self.ctx.routers.routers)} router(ów)  |  verbose="
                      f"{self.ctx.cfg.get('verbose')}  dry_run={self.ctx.cfg.get('dry_run')}"]))
        print("wpisz help — Ctrl-C anuluje linię, exit kończy")

        if PromptSession is None or plain:
            return self._run_plain()

        completer = NestedCompleter.from_nested_dict({
            "help": None, "status": None, "clear": None, "exit": None, "log": None,
            "history": None, "refresh": None,
            "pppoe": {"stats": None,
                      "show": {"login": None, "ip": None, "client": None, "ip6": None,
                               "pd": None, "if": None, "mac": None, "band": None,
                               "state": None, "all": None},
                      "terminate": {"login": None, "ip": None, "client": None}},
            "client": {"show": None, "history": None, "nat444": None, "timeline": None},
        })
        style = Style.from_dict({"prompt": "bold ansicyan", ":": "ansicyan"})
        self._session = PromptSession(
            history=self._history(),
            completer=completer,
            auto_suggest=AutoSuggestFromHistory(),
            bottom_toolbar=self._bar,
            style=style,
            vi_mode=self.vi_mode,
            enable_history_search=False,
            complete_while_typing=True,
            mouse_support=False,
            reserve_space_for_menu=6,
        )
        while True:
            try:
                line = self._session.prompt([("class:prompt", "mpagr"),
                                             ("class:prompt", "> ")])
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
            self.execute(line)
        return 0

    def _run_plain(self):
        while True:
            try:
                line = input("mpagr> ")
            except (EOFError, KeyboardInterrupt):
                break
            self.execute(line)
        return 0


def _escape(text: str) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")