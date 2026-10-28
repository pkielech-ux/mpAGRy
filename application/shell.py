"""Konsola shell MPAGR (prompt_toolkit + PrettyTable) - wariant 1 z 2.

Użycie:  ./main.py shell
Polecenia: patrz `help` (pppoe stats/show/terminate, client show/nat444/history).
"""
from __future__ import annotations

import os
import shlex
import sys

from .client import human_bytes
from .paths import resolve

try:
    from prettytable import PrettyTable
except ImportError:                                   # pragma: no cover
    PrettyTable = None

try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.auto_suggest import AutoSuggestFromHistory
    from prompt_toolkit.completion import NestedCompleter
    from prompt_toolkit.formatted_text import HTML
    from prompt_toolkit.history import FileHistory
except ImportError:                                   # pragma: no cover
    PromptSession = None

HELP = """
  status                                   stan procesu, cache, routerów, DB
  refresh [router]                         odśwież cache sesji z routerów
  pppoe stats                              statystyki PPPoE (tabele)
  pppoe show <pole> <fraza> [router]       szukaj sesji (pole: ip|login|client|ip6|if|mac|band|state)
  pppoe terminate <pole> <fraza> [router] [--ssh] [--force]
                                           rozłącz sesje (domyślnie RADIUS Disconnect)
  client show <ip|login> [--days N] [--raw]  pełna diagnostyka: adresy, czasy, NAT444, historia
  client nat444 <ip> [--days N] [--active]   sesje NAT444 (public IP + porty)
  client history <ip|login> [N]            historia sesji RADIUS
  log [N]                                  ostatnie linie logu
  clear                                    wyczyść ekran
  help / exit
"""


class Shell:
    def __init__(self, ctx):
        self.ctx = ctx
        self.diag = ctx.diag
        self.logger = ctx.logger
        cfg = (ctx.cfg.get("shell") or {})
        self.history_path = os.path.expanduser(cfg.get("history", "~/.mpagr_history"))
        self.vi_mode = bool(cfg.get("vi_mode", True))
        self.width = int(cfg.get("width", 100))

    # ------------------------------------------------------------------ render
    def _print(self, data, raw_tables=False):
        if not isinstance(data, dict):
            print(data)
            return
        for block in data.get("kv", []) or []:
            title = block.get("title") or ""
            if title:
                print(f"\n\033[1m== {title} ==\033[0m")
            for label, value in block.get("items", []):
                print(f"  {label:<28}{value}")
        for table in data.get("tables", []) or []:
            title = table.get("title") or ""
            columns = table.get("columns") or []
            rows = table.get("rows") or []
            if title:
                print(f"\n\033[1m== {title} ==\033[0m")
            if not rows:
                print("  (brak danych)")
                continue
            if PrettyTable is None:
                print("  " + " | ".join(str(c) for c in columns))
                for row in rows:
                    print("  " + " | ".join("" if v is None else str(v) for v in row))
                continue
            tbl = PrettyTable()
            tbl.field_names = [str(c) for c in columns]
            for row in rows:
                tbl.add_row(["" if v is None else v for v in row])
            tbl.align = "l"
            numeric = {"sesje", "count", "minutes", "rx", "tx", "down [kbps]", "up [kbps]"}
            for col in columns:
                if str(col).lower() in numeric:
                    tbl.align[str(col)] = "r"
            tbl.max_width = max(20, self.width // max(1, len(columns)))
            print(tbl)
        if data.get("error"):
            print(f"\n\033[91m{data['error']}\033[0m")
        if data.get("count") is not None and not data.get("tables"):
            print(f"  wyników: {data['count']}")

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

    def _day_kwargs(self, flags, rest):
        kwargs = {}
        for i, token in enumerate(rest):
            if token == "--days" and i + 1 < len(rest):
                kwargs["days"] = self._int(rest[i + 1])
        return kwargs

    # ------------------------------------------------------------------ komendy
    def execute(self, line):
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            print(f"błąd składni: {exc}")
            return
        if not tokens:
            return
        cmd = tokens[0].lower()
        flags, rest = self._flags(tokens[1:])

        try:
            if cmd in ("exit", "quit"):
                raise SystemExit(0)
            elif cmd == "help":
                print(HELP)
            elif cmd == "clear":
                os.system("clear")
            elif cmd == "status":
                self._print(self.ctx.status())
            elif cmd == "refresh":
                router = rest[0] if rest else None
                self._print(self.ctx.diag_refresh(router))
            elif cmd == "log":
                limit = self._int(rest[0], 30) if rest else 30
                for line_ in self.logger.recent(limit):
                    print(line_)
            elif cmd == "pppoe":
                self._pppoe(rest, flags)
            elif cmd == "client":
                self._client(rest, flags)
            else:
                print(f"nieznane polecenie: {cmd} (wpisz help)")
        except SystemExit:
            raise
        except Exception as exc:
            self.logger.log("exception", f"shell: {exc}", "SHELL")
            print(f"\033[91mBŁĄD: {exc}\033[0m")

    def _pppoe(self, rest, flags):
        sub = rest[0].lower() if rest else "help"
        args = rest[1:]
        if sub == "stats":
            self._print(self.diag.stats())
        elif sub == "show":
            if len(args) < 2:
                print("  pppoe show <pole> <fraza> [router]")
                return
            field, match = args[0], args[1]
            router = args[2] if len(args) > 2 else None
            self._print(self.diag.show(field, match, router))
        elif sub == "terminate":
            if len(args) < 2:
                print("  pppoe terminate <pole> <fraza> [router] [--ssh] [--force]")
                return
            field, match = args[0], args[1]
            router = args[2] if len(args) > 2 and not args[2].startswith("--") else None
            method = "router" if "ssh" in flags else "radius"
            result = self.diag.terminate(field, match, router, method=method,
                                         force="force" in flags)
            self._print(result)
        else:
            print("  pppoe stats | show | terminate")

    def _client(self, rest, flags):
        sub = rest[0].lower() if rest else "help"
        args = rest[1:]
        if sub == "show":
            if not args:
                print("  client show <ip|login> [--days N] [--raw]")
                return
            days = None
            for i, token in enumerate(args):
                if token == "--days" and i + 1 < len(args):
                    days = self._int(args[i + 1])
            ident = args[0]
            include_raw = "raw" in flags
            data = self.diag.client(ident, days=days, include_raw=include_raw)
            if not data.get("found"):
                print(f"\n\033[93mBrak aktywnej sesji dla {ident} "
                      f"(cache) - poniżej historia, jeśli jest\033[0m")
            self._print(data)
        elif sub == "nat444":
            if not args:
                print("  client nat444 <ip> [--days N] [--active]")
                return
            days = None
            for i, token in enumerate(args):
                if token == "--days" and i + 1 < len(args):
                    days = self._int(args[i + 1])
            self._print(self.diag.nat444(args[0], days=days, active_only="active" in flags))
        elif sub == "history":
            if not args:
                print("  client history <ip|login> [N]")
                return
            limit = self._int(args[1]) if len(args) > 1 else None
            self._print(self.diag.history(args[0], limit=limit))
        else:
            print("  client show | nat444 | history")

    # ------------------------------------------------------------------ pętla
    def run(self):
        print(f"MPAGR {self.ctx.status().get('version')} shell - wpisz help")
        if PromptSession is None:
            return self._run_plain()

        completer = NestedCompleter.from_nested_dict({
            "help": None, "status": None, "clear": None, "exit": None, "log": None,
            "refresh": {"AGR34": None},
            "pppoe": {"stats": None,
                      "show": {"ip": None, "login": None, "client": None, "ip6": None,
                               "if": None, "mac": None, "band": None, "state": None},
                      "terminate": {"ip": None, "login": None, "client": None}},
            "client": {"show": None, "nat444": None, "history": None},
        })

        def toolbar():
            try:
                return HTML(
                    f"<b>cache:</b> {self.ctx.cache.count()} sesji "
                    f"({self.ctx.cache.age()}s) | <b>jobs:</b> {self.ctx.jobs.size()} "
                    f"| <b>last:</b> {self.ctx.ppp.last_summary or '-'}")
            except Exception:
                return ""

        session = PromptSession(history=FileHistory(self.history_path),
                                auto_suggest=AutoSuggestFromHistory(),
                                bottom_toolbar=toolbar, vi_mode=self.vi_mode)
        while True:
            try:
                line = session.prompt("mpagr> ")
            except KeyboardInterrupt:
                print("\n(Ctrl-C: wpisz exit aby wyjść)")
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