"""SSH do Huawei NE8000 + RouterPool (wiele AGR równolegle).

Wzięte z przekazanego ne8000.py; poprawki:
 * konfiguracja z data/config.json (bez czytania pliku w konstruktorze),
 * nazwa routera przekazywana do klientów (client.router),
 * reconnect + lock na połączenie (poll thread i API mogą pytać równolegle),
 * collect() zwraca też listę routerów, które NIE odpowiedziały (zabezpieczenie
   przed mass-disconnect przy awarii jednego AGR).
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time

import paramiko

from .client import ClientPPPoE
from .accel import AccelRouter
from .logger import Logger

PROMPT_RE = re.compile(r"[\r\n][<\[][^\r\n<>\[\]]+[>\]]\s*$")
MORE_RE = re.compile(r"-+\s*More\s*-+", re.IGNORECASE)
SEPARATOR_RE = re.compile(r"^\s*-{5,}\s*$")
PROMPT_LINE_RE = re.compile(r"^[<\[][^<>\[\]]+[>\]]")

SAFE_USERNAME_RE = re.compile(r"^[\w.@\-+]+$")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
COUNTER_RE = re.compile(r"\((\d+),(\d+)\)")
DIGITS_RE = re.compile(r"^\d+")


def split_kv(line):
    """'Klucz : wartość' - dzieli na pierwszym dwukropku poza nawiasami."""
    depth = 0
    for i, ch in enumerate(line):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            return line[:i].strip(), line[i + 1:].strip()
    return None


def _clean(value):
    if value is None:
        return None
    value = SUFFIX_RE.sub("", value).strip()
    return None if value in ("", "-") else value


def _int(value):
    match = DIGITS_RE.match(value or "")
    return int(match.group()) if match else None


def _counter(params, key):
    match = COUNTER_RE.search(params.get(key, ""))
    return (int(match.group(1)) << 32) + int(match.group(2)) if match else 0


def _hms_to_seconds(value):
    try:
        h, m, s = (int(x) for x in value.split(":"))
    except (AttributeError, ValueError):
        return None
    return h * 3600 + m * 60 + s


def _default_ip6_network(value):
    return str(ipaddress.ip_network(value, strict=False))


class AccessUsers(dict):
    """{user_name: {parametr: wartość}} z 'display access-user ... verbose'."""

    def __init__(self):
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        return self.get(username, {}).get(param, default)

    def column(self, param):
        return {user: params.get(param) for user, params in self.items()}

    def find(self, param, value):
        return [user for user, params in self.items() if params.get(param) == value]

    def parameters(self):
        names = {}
        for params in self.values():
            names.update(dict.fromkeys(params))
        return list(names)


class Router:
    def __init__(self, name, host, port=22, username=None, password=None,
                 key_file=None, timeout=30, command_timeout=300, logger=None):
        self.name = name
        self.host = host
        self.port = int(port or 22)
        self.username = username
        self.password = password or None
        self.key_file = key_file or None
        self.timeout = int(timeout or 30)
        self.command_timeout = int(command_timeout or 300)
        self.logger = logger or Logger()
        self._client = None
        self._chan = None
        self._lock = threading.RLock()
        self.kind = "huawei"          # huawei | accel (ustawia pula)
        self.group = "default"        # knu | opo | default
        self.mode = "enforce"         # enforce | monitor
        self.poll_interval = 0
        self.last_poll = 0.0
        self.last_error = None
        self.last_ok = None
        self.logger = logger or Logger()
        self._client = None
        self._chan = None
        self._lock = threading.RLock()
        self.last_error = None
        self.last_ok = None
        self.terminate_command = None          # np. "cut access-user username {username}"
        self.raw_exclude = set()               # parametry pomijane w client.raw
        self.terminate_config = None
        self.raw_exclude = set()

    @classmethod
    def from_config(cls, name, cfg, logger=None, raw_exclude=()):
        router = cls(
            name=name,
            host=cfg.get("host"),
            port=cfg.get("port", 22),
            username=cfg.get("username"),
            password=cfg.get("password"),
            key_file=cfg.get("key_file"),
            timeout=cfg.get("timeout", 30),
            command_timeout=cfg.get("command_timeout", 300),
            logger=logger,
        )
        router.radius_nas = (
                cfg.get("radius_nas")
                or cfg.get("nas_ip")
                or cfg.get("nasipaddress")
        )
        router.terminate_command = cfg.get("terminate_command")
        router.terminate_config = cfg.get("terminate") or (
            {"command": cfg["terminate_command"]} if cfg.get("terminate_command") else None)
        router.raw_exclude = set(raw_exclude or ())
        return router

    # ------------------------------------------------------------------ połączenie
    def connect(self):
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            key_filename=self.key_file,
            timeout=self.timeout,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=self.timeout,
        )
        self._chan = self._client.invoke_shell(width=512, height=1000)
        self._read_until_prompt(self.timeout)
        self.send_command("screen-length 0 temporary")
        self.logger.display("2v", f"connected {self.host}:{self.port}", self.name)
        return self

    def close(self):
        with self._lock:
            if self._chan:
                try:
                    self._chan.close()
                except Exception:
                    pass
            if self._client:
                try:
                    self._client.close()
                except Exception:
                    pass
            self._chan = self._client = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def alive(self) -> bool:
        if not self._chan or not self._client:
            return False
        transport = self._client.get_transport()
        return bool(transport and transport.is_active())

    def _ensure(self):
        if not self.alive():
            self.close()
            self.connect()

    # ------------------------------------------------------------------ niski poziom
    def _read_until_prompt(self, timeout):
        buf = ""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._chan.recv_ready():
                buf += self._chan.recv(65535).decode("utf-8", "replace")
                if MORE_RE.search(buf[-100:]):
                    self._chan.send(" ")
                    buf = MORE_RE.sub("", buf)
                if PROMPT_RE.search(buf):
                    return buf
            else:
                time.sleep(0.05)
        raise TimeoutError(f"{self.name}: brak promptu ({timeout}s)")

    def send_command(self, command, timeout=None):
        with self._lock:
            self._ensure()
            self._chan.send(command + "\n")
            return self._read_until_prompt(timeout or self.command_timeout)

    # ------------------------------------------------------------------ parser
    @staticmethod
    def parse_access_users(raw) -> AccessUsers:
        sessions = []
        current = None
        owners = None
        section = None

        for line in raw.splitlines():
            line = line.rstrip("\r")
            if not line.strip() or SEPARATOR_RE.match(line) or PROMPT_LINE_RE.match(line):
                continue
            if not line.startswith(" ") and line.rstrip().endswith(":"):
                section = line.rstrip()[:-1].strip()
                if section == "Basic":
                    current, owners = {}, {}
                    sessions.append(current)
                continue
            if current is None or section is None:
                continue
            kv = split_kv(line)
            if kv and kv[0]:
                key, value = kv
                if key in owners and owners[key] != section:
                    key = f"{section}/{key}"
                owners[key] = section
                current[key] = value

        result = AccessUsers()
        for session in sessions:
            name = session.get("User name")
            if not name:
                continue
            if name in result:
                result.duplicates.setdefault(name, []).append(session)
            else:
                result[name] = session
        return result

    # ------------------------------------------------------------------ komendy
    def display_access_users(self, username=None) -> AccessUsers:
        if username is None:
            cmd = "display access-user user-type pppoe verbose nop"
        else:
            if not SAFE_USERNAME_RE.match(username):
                raise ValueError(f"Niedozwolone znaki w nazwie użytkownika: {username!r}")
            cmd = f"display access-user user-type pppoe username {username} verbose nop"
        return self.parse_access_users(self.send_command(cmd))

    # v28: RX=download (Down), TX=upload (Up) - perspektywa klienta
    def to_pppoe_clients(self, users, client_cls=ClientPPPoE, ip6_network=None) -> dict:
        """AccessUsers -> {pppoe_ip: client_cls}; każdy klient dostaje PEŁNE raw params."""
        ip6_network = ip6_network or _default_ip6_network

        sessions = []
        for name, params in users.items():
            sessions.append(params)
            sessions.extend(users.duplicates.get(name, []))

        clients = {}
        for params in sessions:
            ip = _clean(params.get("User IP address"))
            if not ip:
                continue

            tmp = client_cls()
            tmp.iface = (params.get("User access interface") or "").lower()
            tmp.username = (params.get("User name") or "").lower()
            tmp.pppoe_ip = ip
            tmp.router = self.name
            tmp.src = self.name

            ip6 = _clean(params.get("User IPv6 NDRA Prefix"))
            ip6_dp = _clean(params.get("User IPv6 PD Prefix"))
            tmp.pppoe_ip6 = ip6_network(ip6.lower()) if ip6 else None
            tmp.pppoe_ip6_dp = ip6_network(ip6_dp.lower()) if (ip6 and ip6_dp) else None

            mac = params.get("Calling-station-id") or params.get("User MAC", "").replace("-", "")
            tmp.mac = (mac or "").lower()

            down = _int(params.get("Outbound cir"))
            up = _int(params.get("Inbound cir"))
            tmp.band = f"{down}/{up}" if down is not None and up is not None else None
            tmp.started = tmp.band != "64/64"

            state = (params.get("State") or "").lower()
            tmp.state = "active" if state == "used" else state

            tmp.rx_bytes = _counter(params, "Down bytes number(high,low)") + \
                           _counter(params, "IPV6 Down bytes number(high,low)")
            tmp.tx_bytes = _counter(params, "Up bytes number(high,low)") + \
                           _counter(params, "IPV6 Up bytes number(high,low)")
            tmp.rx_pkts = _counter(params, "Down packets number(high,low)") + \
                          _counter(params, "IPV6 Down packets number(high,low)")
            tmp.tx_pkts = _counter(params, "Up packets number(high,low)") + \
                          _counter(params, "IPV6 Up packets number(high,low)")
            tmp.uptime = _hms_to_seconds(params.get("Online time (h:min:sec)"))

            # ---- PEŁNE DANE: wszystko, co zwrócił router ----
            raw = {k: v for k, v in params.items() if k not in self.raw_exclude}
            raw["_router"] = self.name
            raw["_iface"] = tmp.iface
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = raw
            tmp.collected_at = time.time()

            tmp.apply_huawei_params(params)   # v7
            clients[tmp.pppoe_ip] = tmp
        return clients

    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None) -> dict:
        users = self.display_access_users()
        clients = self.to_pppoe_clients(users, client_cls, ip6_network)
        self.last_ok = time.time()
        self.last_error = None
        return clients


    TERMINATE_DEFAULT = {
        "enter": ["system-view", "aaa"],
        "command": "cut access-user username {username} all",
        "leave": ["return"],
    }

    def cut_access_user(self, username, terminate=None):
        """Huawei: <HUA> → system-view → aaa → cut access-user username X all → return."""
        if not SAFE_USERNAME_RE.match(str(username)):
            raise ValueError(f"Niedozwolone znaki w nazwie użytkownika: {username!r}")
        cfg = terminate or self.terminate_config or self.TERMINATE_DEFAULT
        enter = cfg.get("enter") or self.TERMINATE_DEFAULT["enter"]
        template = cfg.get("command") or self.TERMINATE_DEFAULT["command"]
        leave = cfg.get("leave") or self.TERMINATE_DEFAULT["leave"]
        command = template.format(username=username)

        steps, raw = [], ""
        try:
            for step in enter:
                self.send_command(step)
                steps.append(step)
            raw = self.send_command(command)
            steps.append(command)
        finally:
            for step in leave:
                try:
                    self.send_command(step)
                except Exception:
                    pass

        count = None
        match = re.search(r"Totally,\s*(\d+)\s+user", raw or "", re.IGNORECASE)
        if match:
            count = int(match.group(1))
        if count is None:
            status = "ok" if "Info:" in (raw or "") else "error"
        else:
            status = "ok" if count > 0 else "not_found"
        lines = [line.strip() for line in (raw or "").splitlines() if line.strip()]
        result = {"status": status, "cut": count, "steps": steps, "output": lines[-6:]}
        if status == "error":
            result["error"] = " | ".join(lines[-2:]) or "brak odpowiedzi urządzenia"
        return result

    def due(self, now=None):
        """Czy odpytywac router (monitor moze miec dluzszy poll_interval)."""
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def status(self):
        """Status ujednolicony z AccelRouter (kind/group/mode + stan)."""
        try:
            alive = bool(self.alive())
        except Exception:
            alive = False
        return {"name": self.name, "host": self.host, "port": self.port,
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.mode != "monitor", "alive": alive,
                "last_ok": self.last_ok, "last_error": self.last_error}

    def terminate_batch(self, sessions, reason=""):
        """Rozlaczenie po SSH (cut access-user); tryb monitor nic nie wysyla."""
        results = []
        if self.mode == "monitor":
            for session in (sessions or []):
                results.append(self._result(session, "reported", method="ssh",
                                            reason="monitor: bez cut access-user"))
            self.logger.display("e3", "tryb monitor - pomijam cut access-user (%d)"
                                % len(sessions or []), self.name)
            return results
        for session in (sessions or []):
            username = session.get("username")
            if not username:
                results.append(self._result(session, "error", method="ssh",
                                            error="brak username"))
                continue
            try:
                out = self.cut_access_user(username) or {}
                results.append(self._result(session, out.get("status", "ok"),
                                            method="ssh", output=out.get("output"),
                                            error=out.get("error"),
                                            cut=out.get("cut")))
            except Exception as exc:
                results.append(self._result(session, "error", method="ssh",
                                            error="%s: %s"
                                            % (type(exc).__name__, exc)))
        return results

    def _result(self, session, status, method="ssh", output=None, error=None,
                reason=None, cut=None):
        return {"login": session.get("username") or "",
                "username": session.get("username") or "",
                "ip": session.get("pppoe_ip") or "",
                "iface": session.get("iface") or "",
                "router": self.name, "router_kind": self.kind,
                "router_group": self.group, "method": method,
                "status": status, "output": output, "error": error,
                "reason": reason, "cut": cut}

    def __repr__(self):
        return f"<Router {self.name} {self.host}:{self.port}>"


class RouterPool:
    """Pula routerow: huawei (SSH) + soft accel-ppp (telnet), grupy i tryby.

    Routery z poll_interval > 0 (np. accel w trybie monitor) nie sa odpytywane
    w kazdym cyklu - ich ostatnie sesje zostaja w cache (bez falszywych "missing").
    """

    def __init__(self, config: dict, logger=None):
        self.logger = logger or Logger()
        self.routers = []
        self._last = {}
        cfg = config or {}
        raw_exclude = ((cfg.get("pppoe") or {}).get("raw_exclude") or [])

        for name, entry in (cfg.get("router") or {}).items():
            entry = dict(entry or {})
            kind = str(entry.get("type") or "huawei").lower()
            if kind == "accel":
                entry.setdefault("mode",
                                 (cfg.get("accel") or {}).get("mode") or "monitor")
                self.routers.append(AccelRouter(name, entry, self.logger))
                continue
            router = Router.from_config(name, entry, self.logger, raw_exclude)
            router.kind = "huawei"
            router.group = str(entry.get("group") or "default").lower()
            router.mode = str(entry.get("mode") or "enforce").lower()
            router.poll_interval = int(entry.get("poll_interval") or 0)
            self.routers.append(router)

        accel_cfg = cfg.get("accel") or {}
        if accel_cfg.get("enabled", False):
            template = accel_cfg.get("host_template") or "172.31.8.%s"
            alias = {"agr_knu_list": "knu", "agr_opo_list": "opo",
                     "agr_knu_opo": "opo", "agr_knu": "knu", "agr_opo": "opo"}
            known = {router.name for router in self.routers}
            for group_name, numbers in (accel_cfg.get("groups") or {}).items():
                group = alias.get(str(group_name).lower(), str(group_name).lower())
                for number in (numbers or []):
                    name = "agr%s" % number
                    if name in known:
                        continue
                    mode = accel_cfg.get("mode", "monitor")
                    monitor_interval = int(accel_cfg.get("monitor_interval") or 0)
                    entry = {
                        "number": int(number),
                        "host": template % number,
                        "port": int(accel_cfg.get("port", 55200)),
                        "ports": accel_cfg.get("ports"),
                        "username": accel_cfg.get("username"),
                        "password": accel_cfg.get("password"),
                        "timeout": accel_cfg.get("timeout", 10),
                        "command_timeout": accel_cfg.get("command_timeout", 60),
                        "terminate_prefer": accel_cfg.get("terminate_prefer", "ifname"),
                        "raw_exclude": raw_exclude,
                        "group": group,
                        "mode": mode,
                        "poll_interval": (monitor_interval
                                          if str(mode).lower() == "monitor" else 0),
                    }
                    entry.update((accel_cfg.get("overrides") or {}).get(name) or {})
                    self.routers.append(AccelRouter(name, entry, self.logger))
                    known.add(name)

        if not self.routers:
            self.logger.display("e1", "brak routerow w konfiguracji", "ROUTER")

    # -------------------------------------------------------------- dostep
    def get(self, name):
        for router in self.routers:
            if router.name == name:
                return router
        return None

    def by_kind(self, kind):
        return [r for r in self.routers if getattr(r, "kind", "") == kind]

    def by_group(self, group):
        wanted = str(group or "").lower()
        return [r for r in self.routers
                if str(getattr(r, "group", "")).lower() == wanted]

    def names(self):
        return [r.name for r in self.routers]

    # -------------------------------------------------------------- odczyt
    def collect(self, client_cls=ClientPPPoE, ip6_network=None, only=None,
                force=False):
        """Sesje ze wszystkich routerow; niektore moga byc pomijane (due())."""
        clients, failed, skipped = {}, [], []
        now = time.time()
        for router in self.routers:
            if only and router.name not in only:
                continue
            due = True
            if not force:
                checker = getattr(router, "due", None)
                if callable(checker):
                    due = checker(now)
            if not due:
                cached = self._last.get(router.name) or {}
                clients.update(cached)
                skipped.append(router.name)
                self.logger.display("2v", "odpytywanie pominięte (interwał %ss), "
                                          "sesje z cache: %s"
                                    % (getattr(router, "poll_interval", 0),
                                       len(cached)), router.name)
                continue
            try:
                part = router.read_clients(client_cls, ip6_network)
                self._last[router.name] = part
                clients.update(part)
                self.logger.display("2v", "%s sesji PPPoE [%s/%s]"
                                    % (len(part), getattr(router, "group", "-"),
                                       getattr(router, "mode", "-")), router.name)
            except Exception as exc:
                failed.append(router.name)
                router.last_error = str(exc)
                self.logger.display("err", "odczyt sesji: %s" % exc, router.name)
                cached = self._last.get(router.name) or {}
                clients.update(cached)
                if getattr(router, "kind", "") == "huawei":
                    try:
                        router.close()
                    except Exception:
                        pass
        if skipped:
            self.logger.display("2v", "routery pominięte w tym cyklu: %s"
                                % ", ".join(skipped), "ROUTER")
        return clients, failed

    def poll_all(self, client_cls=ClientPPPoE, ip6_network=None):
        """Wymuszone odpytywanie wszystkich (przycisk 'odswiez cache')."""
        return self.collect(client_cls, ip6_network, force=True)

    # -------------------------------------------------------------- status
    def status(self):
        result = []
        for router in self.routers:
            getter = getattr(router, "status", None)
            info = {}
            if callable(getter):
                try:
                    info = getter() or {}
                except Exception:
                    info = {}
            result.append({
                "name": info.get("name", router.name),
                "host": info.get("host", getattr(router, "host", "")),
                "port": info.get("port", getattr(router, "port", "")),
                "kind": info.get("kind", getattr(router, "kind", "huawei")),
                "group": info.get("group", getattr(router, "group", "default")),
                "mode": info.get("mode", getattr(router, "mode", "enforce")),
                "enforce": info.get("enforce",
                                    getattr(router, "mode", "enforce") != "monitor"),
                "alive": bool(info.get("alive", False)),
                "last_ok": info.get("last_ok", getattr(router, "last_ok", None)),
                "last_error": info.get("last_error",
                                       getattr(router, "last_error", None)),
                "poll_interval": info.get("poll_interval",
                                          getattr(router, "poll_interval", 0)),
                "last_poll": info.get("last_poll",
                                      getattr(router, "last_poll", 0)),
            })
        return result

    def close(self):
        for router in self.routers:
            close = getattr(router, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass