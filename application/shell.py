"""Konsola shell MPAGR - tabele ASCII, historia jak w bashu, prompt na dole,
audyt komend (TACACS accounting + log "kto co").

./main.py shell [--plain]
"""
from __future__ import annotations

import os
import re
import shlex
import sys

from .table import banner, render, terminal_width

PromptSession = None
AutoSuggestFromHistory = None
CompleteStyle = None
NestedCompleter = None
FormattedText = None
FileHistory = None
InMemoryHistory = None
Style = None
PROMPT_TOOLKIT = False
PROMPT_TOOLKIT_ERROR = None
MISSING = []


def _imp(dotted):
    module, _, symbol = dotted.rpartition(".")
    try:
        return getattr(__import__(module, fromlist=[symbol]), symbol)
    except Exception:
        MISSING.append(dotted)
        return None


PromptSession = _imp("prompt_toolkit.PromptSession")
AutoSuggestFromHistory = _imp("prompt_toolkit.auto_suggest.AutoSuggestFromHistory")
NestedCompleter = _imp("prompt_toolkit.completion.NestedCompleter")
FormattedText = _imp("prompt_toolkit.formatted_text.FormattedText")
FileHistory = _imp("prompt_toolkit.history.FileHistory")
InMemoryHistory = _imp("prompt_toolkit.history.InMemoryHistory")
Style = _imp("prompt_toolkit.styles.Style")
CompleteStyle = (_imp("prompt_toolkit.shortcuts.CompleteStyle")
                 or _imp("prompt_toolkit.completion.CompleteStyle"))

PROMPT_TOOLKIT = all(x is not None for x in (PromptSession, NestedCompleter,
                                             FormattedText, FileHistory,
                                             InMemoryHistory, Style))
PROMPT_TOOLKIT_ERROR = ", ".join(MISSING) or None

HELP_ROWS = [
    ["status", "stan procesu, cache, routerow, DB"],
    ["refresh [router]", "odswiez cache sesji z routerow"],
    ["pppoe stats", "statystyki (tabele + SUM)"],
    ["pppoe show <pole> <fraza> [router]", "szukaj sesji (ip|login|client|ip6|pd|if|mac|band|state)"],
    ["pppoe show all [router]", "wszystkie sesje z cache"],
    ["pppoe terminate <pole> <fraza> [router] [--ssh] [--force]", "rozlacz (domyslnie RADIUS)"],
    ["client show <ip|login> [--days N] [--raw]", "pelna diagnostyka"],
    ["client history <ip|login> [--days N] [--limit N] [--active]", "radacct"],
    ["client nat444 <ip> [--days N] [--active]", "NAT444 (public IP + porty)"],
    ["nat444 find <public_ip> <port> [czas]", "kto mial public_ip:port (MySQL nat444_find)"],
    ["nat444 lookup <public_ip> <port> [czas]", "wszystkie przypisania portu (MySQL nat444_lookup)"],
    ["nat444 session <Acct-Session-Id>", "przypisania portow jednej sesji"],
    ["client timeline <ip|login> [--days N]", "os czasu (sesje, adresacje, NAT)"],
    ["actions [N]", "lista akcji COA/Disconnect"],
    ["action <id>", "szczegoly jednej akcji"],
    ["router", "routery z config.json"],
    ["whoami", "kto korzysta z konsoli"],
    ["history [N] | !N | !! | log [N] | clear | help | exit", ""],
]

HISTORY_RE = re.compile(r"^!(?P<idx>\d*!?)$")

STYLE = None
if PROMPT_TOOLKIT:
    STYLE = Style.from_dict({
        "prompt": "bold ansicyan",
        "toolbar": "bg:#005f87 #ffffff",
        "toolbar.hint": "bg:#003f5f #c8e6f0",
    })


class Shell:
    def __init__(self, ctx, plain=False):
        self.ctx = ctx
        self.diag = ctx.diag
        self.logger = ctx.logger
        cfg = ctx.cfg.get("shell") or {}
        self.history_path = os.path.expanduser(cfg.get("history", "~/.mpagr_history"))
        self.vi_mode = bool(cfg.get("vi_mode", False))
        self.clear_on_start = bool(cfg.get("clear", True))
        self.width = int(cfg.get("width") or 0)
        self.plain = plain
        self.principal = None                       # v8: kto uzywa konsoli
        self.auth = getattr(ctx, "auth", None)
        self._commands = []
        self._session = None
        self._readline = None

    # ---------------------------------------------------------------- audyt
    def _audit(self, line, status="ok"):
        """Raport komendy: TACACS accounting + log 'kto co' (bez warunkowych przypisan)."""
        principal = getattr(self, "principal", None)
        auth = getattr(self, "auth", None)
        if principal is None or auth is None:
            return
        text = str(line or "").strip()
        if not text:
            return
        command, _sep, rest = text.partition(" ")
        handler = getattr(auth, "account_command", None)
        if not callable(handler):
            self.logger.display("1v", "audit: brak auth.account_command", "SHELL")
            return
        try:
            handler(principal, command, rest, status=status)
        except Exception as exc:
            self.logger.log("exception", "audit: %s" % exc, "SHELL")
    def who(self):
        principal = getattr(self, "principal", None)
        return principal.label() if principal is not None else "-"

    # ---------------------------------------------------------------- render
    def _width(self):
        return min(self.width or terminal_width(), terminal_width())

    def _emit(self, payload):
        if payload is None:
            return
        if not isinstance(payload, dict):
            print(payload)
            return
        for block in payload.get("kv") or []:
            print(render(["parametr", "wartosc"], block.get("items") or [],
                         title=block.get("title"), width=self._width(), header_align="l"))
        for table in payload.get("tables") or []:
            print(render(table.get("columns") or [], table.get("rows") or [],
                         align=table.get("align"), footer=table.get("footer"),
                         title=table.get("title"), width=self._width()))
            if table.get("note"):
                print("  \033[90m%s\033[0m" % table["note"])
        for note in payload.get("notes") or []:
            print("  \033[90m%s\033[0m" % note)
        if payload.get("show_count") and payload.get("count") is not None:
            print("  wynikow: %s" % payload["count"])
        if payload.get("error"):
            print("\n\033[91m%s\033[0m" % payload["error"])

    def _emit_flat(self, data, title="status"):
        print(render(["parametr", "wartosc"], [[k, v] for k, v in self._walk(data)],
                     title=title, width=self._width(), header_align="l"))

    def _walk(self, data, prefix=""):
        for key, value in (data or {}).items():
            name = "%s%s" % (prefix, key)
            if isinstance(value, dict):
                for item in self._walk(value, name + "."):
                    yield item
            elif isinstance(value, (list, tuple)):
                yield name, ", ".join(str(v) for v in value)
            elif isinstance(value, bool):
                yield name, "YES" if value else "NO"
            else:
                yield name, "" if value is None else value

    # ---------------------------------------------------------------- parsowanie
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
        opts, plain, index = {}, [], 0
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

    # ---------------------------------------------------------------- komendy
    def execute(self, line):
        line = (line or "").strip()
        if not line:
            return
        if line.startswith("!"):
            match = HISTORY_RE.match(line)
            if match:
                idx = (match.group("idx") or "").rstrip("!")
                if idx:
                    try:
                        line = self._commands[int(idx) - 1]
                    except IndexError:
                        print("brak polecenia %s w historii" % idx)
                        return
                elif self._commands:
                    line = self._commands[-1]
                    print("\033[90m%s\033[0m" % line)
                else:
                    print("pusta historia")
                    return
            else:
                print("uzycie: !N (numer z 'history') albo !! (ostatnie)")
                return

        self._commands.append(line)
        self._audit(line)

        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            print("blad skladni: %s" % exc)
            return
        if not tokens:
            return

        cmd = tokens[0].lower()
        try:
            if cmd in ("exit", "quit"):
                raise SystemExit(0)
            elif cmd == "help":
                print(render(["polecenie", "opis"], HELP_ROWS, title="MPAGR - pomoc",
                             width=self._width()))
            elif cmd == "whoami":
                self._emit({"kv": [{"title": "Konsola", "items": [
                    ["uzytkownik", self.who()],
                    ["metoda", getattr(self.principal, "method", "-")],
                    ["rola", getattr(self.principal, "role", "-")],
                    ["team", getattr(self.principal, "team", "-")],
                ]}], "tables": []})
            elif cmd == "nat444":
                self._nat444(tokens[1:])
            elif cmd == "clear":
                os.system("clear")
            elif cmd == "status":
                status = self.ctx.status()
                self._emit_flat(status, "status")
                print(render(["baza", "stan"],
                             [[k, "OK" if v else "FAIL"]
                              for k, v in (status.get("db") or {}).items()],
                             title="Bazy danych", width=self._width(),
                             align={"stan": "c"}))
            elif cmd == "refresh":
                self._emit(self.ctx.diag_refresh(tokens[1] if len(tokens) > 1 else None))
            elif cmd == "history":
                limit = self._int(tokens[1], 30) if len(tokens) > 1 else 30
                offset = max(0, len(self._commands) - limit)
                rows = [[offset + i + 1, text]
                        for i, text in enumerate(self._commands[-limit:])]
                print(render(["#", "polecenie"], rows, title="historia",
                             width=self._width(), align={"#": "r"}))
            elif cmd == "log":
                limit = self._int(tokens[1], 30) if len(tokens) > 1 else 30
                for text in self.logger.recent(limit):
                    print(text)
            elif cmd == "actions":
                limit = self._int(tokens[1], 100) if len(tokens) > 1 else 100
                self._emit(self.diag.actions_view(limit))
            elif cmd == "action":
                if len(tokens) < 2:
                    print("  action <id>   (id z 'actions')")
                    return
                self._emit(self.diag.action(tokens[1]))
            elif cmd == "pppoe":
                self._pppoe(tokens[1:])
            elif cmd == "client":
                self._client(tokens[1:])
            elif cmd == "router":
                rows = [[r["name"], r["host"], r["port"], "UP" if r["alive"] else "DOWN"]
                        for r in self.diag.routers()]
                print(render(["router", "host", "port", "stan"], rows,
                             title="routery (config.json)", width=self._width(),
                             align={"port": "r", "stan": "c"}))
            else:
                print("nieznane polecenie: %s (wpisz help)" % cmd)
        except SystemExit:
            raise
        except Exception as exc:
            self.logger.log("exception", "shell: %s" % exc, "SHELL")
            print("\033[91mBLAD: %s\033[0m" % exc)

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
            self._emit(self.diag.show(rest[0], rest[1], rest[2] if len(rest) > 2 else None))
        elif sub in ("terminate", "term", "kill", "disconnect"):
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
                ["pppoe terminate <pole> <fraza> [router] [--ssh]", "rozlacz"],
            ], title="pppoe", width=self._width()))

    @staticmethod
    def _join_time(tokens):
        """['2026-10-27','11:13:00'] -> '2026-10-27 11:13:00'; ['...T...'] -> jak jest."""
        tokens = [t for t in (tokens or []) if t]
        if not tokens:
            return None
        if len(tokens) >= 2 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", tokens[0]):
            return tokens[0] + " " + tokens[1]
        return tokens[0]

    def _nat444(self, args):
        flags, rest = self._flags(args)
        opts, plain = self._opts(rest)
        if not plain:
            print(render(["polecenie", "opis"], [
                ["nat444 <ip> [--days N] [--active]",
                 "przypisania portow klienta (FramedIPAddress)"],
                ["nat444 find <public_ip> <port> [czas]",
                 "kto mial port (funkcja MySQL nat444_find)"],
                ["nat444 lookup <public_ip> <port> [czas]",
                 "wszystkie przypisania portu (procedura MySQL)"],
                ["nat444 session <Acct-Session-Id>",
                 "przypisania portow jednej sesji"],
            ], title="nat444", width=self._width()))
            return

        action = plain[0].lower()
        if action in ("find", "lookup"):
            if len(plain) < 3:
                print("  nat444 %s <public_ip> <port> [YYYY-MM-DD HH:MM:SS]" % action)
                return
            self._emit(self.diag.nat444_port(
                plain[1], plain[2], self._join_time(plain[3:]),
                mode=action, limit=opts.get("limit") or 50))
            return

        if action == "session":
            if len(plain) < 2:
                print("  nat444 session <Acct-Session-Id>")
                return
            self._emit(self.diag.nat444_session(plain[1],
                                                limit=opts.get("limit") or 200))
            return

        self._emit(self.diag.nat444(plain[0], days=opts.get("days"),
                                    active_only="active" in flags))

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
            self._nat444(args[1:])

        elif sub == "timeline":
            if not plain:
                print("  client timeline <ip|login> [--days N]")
                return
            data = self.diag.timeline(plain[0], days=opts.get("days"))
            rows = [[lane["label"], bar.get("from"), bar.get("to"), bar.get("label") or ""]
                    for lane in data.get("lanes") or [] for bar in lane.get("bars") or []]
            print(render(["os", "od", "do", "wartosc"], rows,
                         title="timeline %s (%s dni)" % (data.get("login") or data.get("ip"),
                                                         data.get("days")),
                         width=self._width()))
            for note in data.get("notes") or []:
                print("  \033[90m%s\033[0m" % note)
        else:
            print(render(["polecenie", "opis"], [
                ["client show <ip|login> [--days N] [--raw]", "pelna diagnostyka"],
                ["client history <ip|login> [--days N] [--limit N]", "radacct"],
                ["client nat444 <ip> [--days N] [--active]", "NAT444"],
                ["client timeline <ip|login> [--days N]", "os czasu"],
            ], title="client", width=self._width()))

    # ---------------------------------------------------------------- historia
    def _history(self):
        try:
            directory = os.path.dirname(self.history_path)
            if directory:
                os.makedirs(directory, exist_ok=True)
            return FileHistory(self.history_path)
        except Exception as exc:
            self.logger.display("e1", "historia (fallback in-memory): %s" % exc, "SHELL")
            return InMemoryHistory()

    def _toolbar(self):
        if FormattedText is None:
            return ""
        try:
            sessions = self.ctx.cache.count()
            age = self.ctx.cache.age()
            jobs = self.ctx.jobs.size()
            summary = self.ctx.ppp.last_summary or "-"
        except Exception:
            sessions, age, jobs, summary = "?", "?", "?", "-"
        label = getattr(self.ctx, "host_label", None) or "mpagr"
        try:
            version = self.ctx.status().get("version") or "-"
        except Exception:
            version = "-"
        who = self.who()
        width = self._width()
        line1 = (" %s | MPAGR %s | %s | sesje %s | cache %ss | jobs %s | %s"
                 % (label, version, who, sessions, age, jobs, summary))
        line2 = " up/down historia   Ctrl-R szukaj   Tab dopelnia   help   exit "
        return FormattedText([
            ("class:toolbar", "\n" + line1[:width].ljust(width)),
            ("class:toolbar", "\n"),
            ("class:toolbar.hint", line2[:width].ljust(width)),
        ])

    def _completer(self):
        if NestedCompleter is None:
            return None
        routers = {r["name"]: None for r in self.diag.routers()} or None
        fields = {name: None for name in ("ip", "login", "username", "client", "ip6",
                                          "pd", "if", "mac", "band", "state", "all")}
        return NestedCompleter.from_nested_dict({
            "help": None, "status": None, "clear": None, "exit": None, "log": None,
            "history": None, "actions": None, "action": None, "router": None,
            "whoami": None, "refresh": routers,
            "nat444": {"find": None, "lookup": None, "session": None},
            "client": {"show": None, "history": None, "nat444":
                {"find": None, "lookup": None, "session": None},
                       "timeline": None},
            "pppoe": {"stats": None, "show": fields,
                      "terminate": {"login": None, "username": None, "ip": None,
                                    "client": None, "mac": None}},
        })

    def _welcome(self):
        version = "-"
        try:
            version = self.ctx.status().get("version")
        except Exception:
            pass
        lines = ["MPAGR %s  -  MULTIPLAY AGR management" % version]
        try:
            lines.append("%s  |  %s router(ow)  |  %s  |  verbose=%s  |  dry_run=%s"
                         % (getattr(self.ctx, "host_label", "mpagr"),
                            len(self.diag.routers()), self.who(),
                            self.ctx.cfg.get("verbose"), self.ctx.cfg.get("dry_run")))
        except Exception:
            pass
        print(banner(lines, width=self._width()))
        print("\033[90mup/down historia | Ctrl-R szukaj | Tab dopelnia | Ctrl-D/exit konczy\033[0m")

    # ---------------------------------------------------------------- petla
    def _make_session(self):
        options = {
            "history": self._history(),
            "completer": self._completer(),
            "bottom_toolbar": self._toolbar,
            "style": STYLE,
            "vi_mode": self.vi_mode,
            "complete_while_typing": True,
            "enable_history_search": False,
            "search_ignore_case": True,
            "reserve_space_for_menu": 10,
            "mouse_support": False,
            "prompt_continuation": "... ",
        }
        if AutoSuggestFromHistory is not None:
            options["auto_suggest"] = AutoSuggestFromHistory()
        if CompleteStyle is not None:
            options["complete_style"] = CompleteStyle.MULTI_COLUMN
        return PromptSession(**options)

    def run(self):
        interactive = bool(getattr(sys.stdin, "isatty", lambda: False)())
        if self.clear_on_start and not self.plain and interactive:
            os.system("clear")
        self._welcome()

        if not interactive:
            return self._run_plain()
        if not PROMPT_TOOLKIT:
            print("\033[93mprompt_toolkit niedostepny (%s) - tryb plain (readline).\033[0m"
                  % PROMPT_TOOLKIT_ERROR)
            print("\033[90mzainstaluj: %s -m pip install prompt_toolkit\033[0m" % sys.executable)
            return self._run_plain()
        if self.plain:
            return self._run_plain()

        self._session = self._make_session()
        while True:
            try:
                line = self._session.prompt([("class:prompt", "mpagr> ")])
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
            self.execute(line)
        return 0

    def _run_plain(self):
        try:
            import readline
            try:
                readline.read_history_file(self.history_path)
            except (FileNotFoundError, OSError):
                directory = os.path.dirname(self.history_path)
                if directory:
                    os.makedirs(directory, exist_ok=True)
            readline.set_history_length(1000)
            readline.parse_and_bind("tab: complete")
            self._readline = readline
        except ImportError:
            self._readline = None

        try:
            while True:
                try:
                    line = input("mpagr> ")
                except KeyboardInterrupt:
                    print()
                    continue
                except EOFError:
                    break
                self.execute(line)
        finally:
            if self._readline is not None:
                try:
                    self._readline.write_history_file(self.history_path)
                except OSError:
                    pass
        return 0