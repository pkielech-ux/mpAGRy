"""SSH do Huawei NE8000 + RouterPool (huawei + accel).

Tryby odczytu (fetch_mode): bulk | interface | cid | telemetry | auto
  ssh_fetch_mode - tryb SSH uzywany, gdy gNMI nie ma swiezych danych.
  access_telemetry_max_age - po jakim wieku telemetria jest "stara" (default 900s).
  gNMI warmup - jesli store jest w okresie warmup, NIE schodzimy na SSH.
"""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
import time

import paramiko

from .accel import AccelRouter
from .client import (ClientPPPoE, clean_ip4, extract_session_id, iface_vlan,
                     norm_prefix, parse_bytes_value)
from .logger import Logger

PROMPT_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]\s*$")
PROMPT_ANY_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]")
PROMPT_NAME_RE = re.compile(r"[<\[][~\*]?([^\r\n<>\[\]]+)[>\]]\s*$")
MORE_RE = re.compile(r"-+\s*More\s*-+", re.IGNORECASE)
SEPARATOR_RE = re.compile(r"^\s*-{5,}\s*$")
PROMPT_LINE_RE = re.compile(r"^[<\[][^<>\[\]]+[>\]]")

SAFE_USERNAME_RE = re.compile(r"^[\w.@\-+]+$")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
COUNTER_RE = re.compile(r"\((\d+),(\d+)\)")
DIGITS_RE = re.compile(r"^\d+")

IFACE_EXPAND_RULES = (
    (re.compile(r"^VE(?=\d)", re.I), "Virtual-Ethernet"),
    (re.compile(r"^GE(?=\d)", re.I), "GigabitEthernet"),
    (re.compile(r"^XGE(?=\d)", re.I), "XGigabitEthernet"),
    (re.compile(r"^FE(?=\d)", re.I), "FastEthernet"),
    (re.compile(r"^ET(?=\d)", re.I), "Eth-Trunk"),
)

IFACE_TOKEN_RE = re.compile(
    r"^(?:VE|Virtual-Ethernet|PW-VE|Global-VE|Eth-Trunk|ET|GE|GigabitEthernet|"
    r"XGE|XGigabitEthernet|FE|FastEthernet|400GE|100GE|50GE|40GE|25GE|10GE)\d\S*",
    re.I,
)


def normalize_huawei_interface(iface: str) -> str:
    text = str(iface or "").strip()
    if not text:
        return text
    for rx, full_prefix in IFACE_EXPAND_RULES:
        if rx.match(text):
            return rx.sub(full_prefix, text, count=1)
    return text


def split_kv(line):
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
    value = SUFFIX_RE.sub("", str(value)).strip()
    return None if value in ("", "-") else value


def _int(value):
    match = DIGITS_RE.match(str(value or ""))
    return int(match.group()) if match else None


def _counter(params, key):
    match = COUNTER_RE.search(str((params or {}).get(key, "")))
    return (int(match.group(1)) << 32) + int(match.group(2)) if match else 0


def _hms_to_seconds(value):
    try:
        h, m, s = (int(x) for x in str(value).split(":"))
    except (AttributeError, ValueError):
        return None
    return h * 3600 + m * 60 + s


def _default_ip6_network(value):
    return norm_prefix(value)


# ------------------------------------------------------------------ parsery
def parse_cid_table(raw):
    collecting, parts = False, []
    for line in (raw or "").splitlines():
        stripped = line.strip()
        if not collecting:
            if "the used cid table are" in stripped.lower():
                collecting = True
                if ":" in stripped:
                    parts.append(stripped.split(":", 1)[1])
            continue
        if not stripped or SEPARATOR_RE.match(stripped) or PROMPT_LINE_RE.match(stripped):
            break
        parts.append(stripped)
    joined = re.sub(r"\s+", "", "".join(parts))
    if not joined:
        return []
    cids = set()
    for token in joined.split(","):
        if not token:
            continue
        if "-" in token:
            left, _, right = token.partition("-")
            if left.isdigit() and right.isdigit() and int(left) <= int(right):
                cids.update(range(int(left), int(right) + 1))
        elif token.isdigit():
            cids.add(int(token))
    return sorted(cids)


def parse_pppoe_brief(raw):
    """-> (lista_CID, lista_unikalnych_interfejsow, total)."""
    cids, ifaces = [], []
    seen_cids, seen_ifaces = set(), set()
    in_table, total = False, None

    for line in (raw or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if ("userid" in low or "cid" in low or "index" in low) and (
                "username" in low or "interface" in low or "ip" in low):
            in_table = True
            continue
        if SEPARATOR_RE.match(stripped) or PROMPT_LINE_RE.match(stripped):
            continue
        match_total = re.match(r"^total\s+(\d+)", low)
        if match_total:
            total = int(match_total.group(1))
            if in_table:
                break
            continue
        if low.startswith(("info:", "error:")):
            continue
        match = re.match(r"^\s{0,6}(\d+)\s+(\S+)", line)
        if not match:
            continue
        tokens = line.split()
        if not (in_table or ("@" in match.group(2) and len(tokens) >= 4)):
            continue
        if len(tokens) < 4:
            continue
        cid = int(match.group(1))
        if cid not in seen_cids:
            seen_cids.add(cid)
            cids.append(cid)
        for token in tokens[2:]:
            if IFACE_TOKEN_RE.match(token):
                full = normalize_huawei_interface(token)
                if full not in seen_ifaces:
                    seen_ifaces.add(full)
                    ifaces.append(full)
                break
    return cids, ifaces, total


class AccessUsers(dict):
    def __init__(self):
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        return self.get(username, {}).get(param, default)

    def column(self, param):
        return {user: params.get(param) for user, params in self.items()}

    def find(self, param, value):
        return [user for user, params in self.items() if params.get(param) == value]


class Router:
    kind = "huawei"

    def __init__(self, name, host, port=22, username=None, password=None,
                 key_file=None, timeout=30, command_timeout=300, logger=None):
        self.name = name
        self.app_config = {}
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
        self._prompt_name = None
        self._lock = threading.RLock()
        self.group = "default"
        self.mode = "enforce"
        self.poll_interval = 0
        self.last_poll = 0.0
        self.last_error = None
        self.last_ok = None
        self.radius_nas = None
        self.terminate_command = None
        self.terminate_config = None
        self.raw_exclude = set()
        self.fetch_mode = "auto"
        self.ssh_fetch_mode = "interface"
        self.access_telemetry_max_age = 900
        self.cid_workers = 1
        self.cid_batch_size = 4
        self.cid_batch_timeout = 30.0
        self.cid_log_every = 500
        self.telemetry_store = None
        self.ip6_network = norm_prefix
        self.client_cls = ClientPPPoE

    @classmethod
    def from_config(cls, name, cfg, logger=None, raw_exclude=(),
                    telemetry_store=None, default_fetch_mode="auto",
                    default_ssh_mode="interface"):
        router = cls(name=name, host=cfg.get("host"), port=cfg.get("port", 22),
                     username=cfg.get("username"), password=cfg.get("password"),
                     key_file=cfg.get("key_file"), timeout=cfg.get("timeout", 30),
                     command_timeout=cfg.get("command_timeout", 300), logger=logger)
        raw_nas = (cfg.get("radius_nas") or cfg.get("nas_ip") or cfg.get("nas")
                   or cfg.get("coa_nas") or cfg.get("radius_host")
                   or cfg.get("nasipaddress"))
        router.radius_nas = str(raw_nas).strip() if raw_nas not in (None, "") else None
        router.terminate_command = cfg.get("terminate_command")
        router.terminate_config = cfg.get("terminate") or (
            {"command": cfg["terminate_command"]} if cfg.get("terminate_command") else None)
        router.raw_exclude = set(raw_exclude or ())
        router.fetch_mode = str(cfg.get("fetch_mode") or default_fetch_mode or "auto").lower()
        router.ssh_fetch_mode = str(cfg.get("ssh_fetch_mode")
                                    or (router.fetch_mode
                                        if router.fetch_mode in ("cid", "interface", "bulk")
                                        else default_ssh_mode)).lower()
        router.access_telemetry_max_age = int(cfg.get("access_telemetry_max_age")
                                              or 900)
        router.cid_workers = max(1, int(cfg.get("cid_workers", 1)))
        router.cid_batch_size = max(1, int(cfg.get("cid_batch_size", 4)))
        router.cid_batch_timeout = float(cfg.get("cid_batch_timeout", 30.0))
        router.cid_log_every = max(50, int(cfg.get("cid_log_every", 500)))
        router.telemetry_store = telemetry_store
        return router

    # ------------------------------------------------------------------ polaczenie
    def connect(self):
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._client.connect(hostname=self.host, port=self.port,
                             username=self.username, password=self.password,
                             key_filename=self.key_file, timeout=self.timeout,
                             look_for_keys=False, allow_agent=False,
                             banner_timeout=self.timeout)
        self._chan = self._client.invoke_shell(width=512, height=1000)
        banner = self._read_until_prompt(self.timeout)
        match = PROMPT_NAME_RE.search(banner or "")
        self._prompt_name = match.group(1) if match else None
        self.send_command("screen-length 0 temporary")
        self.logger.display("2v", "connected %s:%s" % (self.host, self.port), self.name)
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
            self._prompt_name = None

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

    def _prompt_counter_regex(self):
        if self._prompt_name:
            return re.compile(r"(?:^|[\r\n])[<\[]" + re.escape(self._prompt_name) + r"[>\]]")
        return PROMPT_ANY_RE

    def _recv_chunk(self, wait_timeout):
        self._chan.settimeout(wait_timeout)
        try:
            chunk = self._chan.recv(65535)
        except socket.timeout:
            return None
        if not chunk:
            raise ConnectionError("%s: polaczenie SSH zamkniete" % self.name)
        return chunk

    def _read_until_prompt(self, timeout):
        buf = ""
        deadline = time.time() + float(timeout)
        while time.time() < deadline:
            chunk = self._recv_chunk(min(0.25, max(0.05, deadline - time.time())))
            if chunk is None:
                continue
            buf += chunk.decode("utf-8", "replace")
            if MORE_RE.search(buf[-100:]):
                self._chan.send(" ")
                buf = MORE_RE.sub("", buf)
            if PROMPT_RE.search(buf):
                return buf
        raise TimeoutError("%s: brak promptu (%ss)" % (self.name, timeout))

    def _read_until_n_prompts(self, count, timeout):
        buf = ""
        deadline = time.time() + float(timeout)
        prompt_rx = self._prompt_counter_regex()
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError("%s: brak %d promptow w %ss"
                                   % (self.name, count, timeout))
            chunk = self._recv_chunk(min(0.25, remaining))
            if chunk is None:
                continue
            buf += chunk.decode("utf-8", "replace")
            if MORE_RE.search(buf[-100:]):
                self._chan.send(" ")
                buf = MORE_RE.sub("", buf)
            if PROMPT_RE.search(buf) and len(prompt_rx.findall(buf)) >= count:
                return buf

    def send_command(self, command, timeout=None):
        with self._lock:
            self._ensure()
            self._chan.send(command + "\n")
            return self._read_until_prompt(timeout or self.command_timeout)

    def send_commands_batch(self, commands, timeout=None):
        if not commands:
            return ""
        if len(commands) == 1:
            return self.send_command(commands[0], timeout=timeout)
        with self._lock:
            self._ensure()
            self._chan.send("\n".join(commands) + "\n")
            return self._read_until_n_prompts(
                len(commands), timeout or self.cid_batch_timeout)

    # ------------------------------------------------------------------ parser
    @staticmethod
    def parse_access_users(raw):
        sessions, current, owners, section = [], None, None, None
        for line in (raw or "").splitlines():
            line = line.rstrip("\r")
            if not line.strip():
                continue
            if PROMPT_LINE_RE.match(line):
                if current and section is None:
                    sessions.append(current)
                    current = None
                continue
            if SEPARATOR_RE.match(line):
                continue
            if not line.startswith(" ") and line.rstrip().endswith(":"):
                section = line.rstrip()[:-1].strip()
                if section == "Basic":
                    current, owners = {}, {}
                    sessions.append(current)
                continue
            kv = split_kv(line)
            if kv and kv[0]:
                key, value = kv
                if key == "User access index" and section is None:
                    if current:
                        sessions.append(current)
                    current, owners = {}, {}
                elif current is None:
                    continue
                if section is not None:
                    if key in owners and owners[key] != section:
                        key = "%s/%s" % (section, key)
                    owners[key] = section
                current[key] = value
        if current and section is None:
            sessions.append(current)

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

    # ------------------------------------------------------------------ pobieranie
    def display_access_users(self, username=None):
        mode = self.fetch_mode
        if mode in ("telemetry", "auto") and self.telemetry_store is not None:
            age = self.telemetry_store.age(self.name)
            params = self.telemetry_store.param_list(self.name)
            fresh = (params and age is not None
                     and age <= self.access_telemetry_max_age)
            if fresh:
                self.logger.display("2v", "gNMI: %d sesji (wiek %ss, limit %ss)"
                                    % (len(params), age, self.access_telemetry_max_age),
                                    self.name)
                users = AccessUsers()
                for item in params:
                    name = str(item.get("User name") or "").lower()
                    if not name:
                        continue
                    if name in users:
                        users.duplicates.setdefault(name, []).append(item)
                    else:
                        users[name] = item
                return users
            warmup = getattr(self.telemetry_store, "warmup_left", lambda _r: 0)(self.name)
            if mode == "telemetry" or (warmup and not params):
                self.logger.display("i", "[gNMI] warmup (%ss left) - czekam, bez SSH"
                                    % warmup if warmup else
                                    "[gNMI] brak danych - bez SSH", self.name)
                return AccessUsers()
            self.logger.display("2v", "[gNMI] age=%ss > %ss -> SSH (%s)"
                                % (age, self.access_telemetry_max_age,
                                   self.ssh_fetch_mode), self.name)
            mode = self.ssh_fetch_mode

        if username is not None:
            if not SAFE_USERNAME_RE.match(username):
                raise ValueError("Niedozwolone znaki w nazwie uzytkownika: %r" % username)
            return self.parse_access_users(self.send_command(
                "display access-user user-type pppoe username %s verbose nop" % username))

        if mode == "cid":
            return self._fetch_cids()
        if mode == "interface":
            return self._fetch_interface()
        return self.parse_access_users(
            self.send_command("display access-user user-type pppoe verbose nop"))

    def _collect_cids(self, raw=None):
        if raw is None:
            raw = self.send_command("display access-user user-type pppoe")
        cids, ifaces, total = parse_pppoe_brief(raw)
        if cids:
            self.logger.display("2v", "brief: %d CID, %d interfejsow (Total=%s)"
                                % (len(cids), len(ifaces), total or len(cids)), self.name)
            return cids, ifaces
        summary = self.send_command("display access-user")
        cids = parse_cid_table(summary)
        self.logger.display("2v", "CID table (summary): %d ID" % len(cids), self.name)
        return cids, []

    def _merge(self, target, parsed):
        for name, params in parsed.items():
            if name in target:
                target.duplicates.setdefault(name, []).append(params)
            else:
                target[name] = params
        for name, dups in parsed.duplicates.items():
            for params in dups:
                if name in target:
                    target.duplicates.setdefault(name, []).append(params)
                else:
                    target[name] = params

    def _fetch_cids(self):
        cids, _ = self._collect_cids()
        if not cids:
            return AccessUsers()
        combined = AccessUsers()
        commands = ["display access-user user-id %d" % cid for cid in cids]
        self._ensure()
        for index, command in enumerate(commands, 1):
            try:
                self._merge(combined, self.parse_access_users(self.send_command(command)))
            except Exception as exc:
                self.logger.display("e3", "CID %s: %s" % (command.rsplit(" ", 1)[-1], exc),
                                    self.name)
            if index % self.cid_log_every == 0:
                self.logger.display("2v", "CID: %d/%d | sesje=%d"
                                    % (index, len(commands), len(combined)), self.name)
        return combined

    def _fetch_interface(self):
        cids, ifaces = self._collect_cids()
        if not ifaces:
            if not cids:
                return AccessUsers()
            self.logger.display("e3", "brak interfejsow -> CID", self.name)
            return self._fetch_cids()
        commands = list(dict.fromkeys(
            "display access-user interface %s user-type pppoe verbose nop" % iface
            for iface in ifaces))
        combined = AccessUsers()
        self._ensure()
        for index, command in enumerate(commands, 1):
            try:
                part = self.parse_access_users(self.send_command(command))
            except Exception as exc:
                self.logger.display("e3", "%s: %s" % (command.split()[3], exc), self.name)
                continue
            self._merge(combined, part)
            self.logger.display("2v", "iface %d/%d %s: %d sesji"
                                % (index, len(commands), command.split()[3],
                                   len(part)), self.name)
        self.logger.display("1v", "IFACE: %d/%d | sesji=%d"
                            % (len(commands), len(commands), len(combined)), self.name)
        return combined

    # ------------------------------------------------------------------ build
    def to_pppoe_clients(self, users, client_cls=ClientPPPoE, ip6_network=None):
        ip6_network = ip6_network or norm_prefix
        sessions = []
        for name, params in users.items():
            sessions.append(params)
            sessions.extend(users.duplicates.get(name, []))

        clients = {}
        for params in sessions:
            ip = clean_ip4(_clean(params.get("User IP address")))
            if not ip:
                continue
            tmp = client_cls()
            iface = (params.get("User access interface") or "").strip().lower()
            tmp.iface = iface
            tmp.uplink_iface = iface or None
            tmp.vlan = None
            pe_ce = params.get("User access PeVlan/CeVlan") or ""
            pevlan = str(pe_ce).split("/")[0].strip()
            if pevlan.isdigit():
                tmp.vlan = int(pevlan)
            tmp.username = (params.get("User name") or "").lower()
            tmp.session_id = extract_session_id(params)
            tmp.pppoe_ip = ip
            tmp.router = self.name
            tmp.router_kind = self.kind
            tmp.router_group = self.group
            tmp.router_mode = self.mode
            tmp.src = self.kind
            tmp.pppoe_ip6 = ip6_network(_clean(params.get("User IPv6 NDRA Prefix")))
            tmp.pppoe_ip6_dp = ip6_network(_clean(params.get("User IPv6 PD Prefix")))
            mac = params.get("Calling-station-id") or params.get("User MAC", "")
            tmp.mac = re.sub(r"[^0-9a-f]", "", str(mac).lower()) or ""
            down = _int(params.get("Outbound cir"))
            up = _int(params.get("Inbound cir"))
            tmp.band = "%s/%s" % (down, up) if down is not None and up is not None else None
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
            raw = {k: v for k, v in params.items() if k not in self.raw_exclude}
            raw["_router"] = self.name
            raw["_iface"] = tmp.iface
            raw["_session_id"] = tmp.session_id
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = raw
            tmp.collected_at = time.time()
            tmp.apply_huawei_params(params)
            clients[tmp.pppoe_ip] = tmp.normalize()
        return clients

    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        users = self.display_access_users()
        clients = self.to_pppoe_clients(users, client_cls, ip6_network)
        if clients:
            self.last_ok = time.time()
            self.last_error = None
        return clients

    # ------------------------------------------------------------------ terminate SSH
    TERMINATE_DEFAULT = {"enter": ["system-view", "aaa"],
                         "command": "cut access-user username {username} all",
                         "leave": ["return"]}

    def cut_access_user(self, username, terminate=None):
        if not SAFE_USERNAME_RE.match(str(username)):
            raise ValueError("Niedozwolone znaki w nazwie uzytkownika: %r" % username)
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
            result["error"] = " | ".join(lines[-2:]) or "brak odpowiedzi urzadzenia"
        return result

    def due(self, now=None):
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def status(self):
        try:
            alive = bool(self.alive())
        except Exception:
            alive = False
        return {"name": self.name, "host": self.host, "port": self.port,
                "radius_nas": self.radius_nas, "fetch_mode": self.fetch_mode,
                "ssh_fetch_mode": self.ssh_fetch_mode,
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.mode != "monitor", "alive": alive,
                "last_ok": self.last_ok, "last_error": self.last_error,
                "poll_interval": self.poll_interval, "last_poll": self.last_poll}

    def terminate_batch(self, sessions, reason=""):
        results = []
        if self.mode == "monitor":
            for session in (sessions or []):
                results.append(self._result(session, "reported", method="ssh",
                                            reason="monitor: bez cut access-user"))
            self.logger.display("e3", "monitor - pomijam cut access-user (%d)"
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
                                            error=out.get("error"), cut=out.get("cut")))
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
                "uplink_iface": session.get("uplink_iface") or "",
                "router": self.name, "router_kind": self.kind,
                "router_group": self.group, "method": method,
                "status": status, "output": output, "error": error,
                "reason": reason, "cut": cut}

    def __repr__(self):
        return "<Router %s %s:%s>" % (self.name, self.host, self.port)


# ------------------------------------------------------------------ pula
class RouterPool:
    def __init__(self, config, logger=None, telemetry_store=None):
        self.logger = logger or Logger()
        self.routers = []
        self._last = {}
        self.telemetry_store = telemetry_store
        cfg = config or {}
        pppoe = (cfg.get("pppoe") or {})
        raw_exclude = pppoe.get("raw_exclude") or []
        default_fetch = pppoe.get("fetch_mode") or "auto"
        default_ssh = pppoe.get("ssh_fetch_mode") or "interface"

        for name, entry in (cfg.get("router") or {}).items():
            entry = dict(entry or {})
            kind = str(entry.get("type") or "huawei").lower()
            if kind == "accel":
                entry.setdefault("mode", (cfg.get("accel") or {}).get("mode") or "monitor")
                self.routers.append(AccelRouter(name, entry, self.logger))
                continue
            router = Router.from_config(name, entry, self.logger, raw_exclude,
                                        telemetry_store=telemetry_store,
                                        default_fetch_mode=default_fetch,
                                        default_ssh_mode=default_ssh)
            router.app_config = cfg
            router.group = str(entry.get("group") or "default").lower()
            router.mode = str(entry.get("mode") or "enforce").lower()
            router.poll_interval = int(entry.get("poll_interval") or 0)
            if router.telemetry_store is None:
                router.telemetry_store = telemetry_store
            self.routers.append(router)

        accel_cfg = cfg.get("accel") or {}
        if accel_cfg.get("enabled", False):
            template = accel_cfg.get("host_template") or "172.31.8.%s"
            alias = {"agr_knu_list": "knu", "agr_opo_list": "opo",
                     "agr_knu_opo": "opo", "agr_knu": "knu", "agr_opo": "opo"}
            known = {r.name for r in self.routers}
            for group_name, numbers in (accel_cfg.get("groups") or {}).items():
                group = alias.get(str(group_name).lower(), str(group_name).lower())
                for number in (numbers or []):
                    name = "agr%s" % number
                    if name in known:
                        continue
                    mode = accel_cfg.get("mode", "monitor")
                    monitor_interval = int(accel_cfg.get("monitor_interval") or 0)
                    entry = {"number": int(number), "host": template % number,
                             "port": int(accel_cfg.get("port", 55200)),
                             "ports": accel_cfg.get("ports"),
                             "username": accel_cfg.get("username"),
                             "password": accel_cfg.get("password"),
                             "timeout": accel_cfg.get("timeout", 10),
                             "command_timeout": accel_cfg.get("command_timeout", 60),
                             "terminate_prefer": accel_cfg.get("terminate_prefer", "ifname"),
                             "raw_exclude": raw_exclude, "group": group, "mode": mode,
                             "poll_interval": (monitor_interval
                                               if str(mode).lower() == "monitor" else 0)}
                    entry.update((accel_cfg.get("overrides") or {}).get(name) or {})
                    self.routers.append(AccelRouter(name, entry, self.logger))
                    known.add(name)

        if not self.routers:
            self.logger.display("e1", "brak routerow w konfiguracji", "ROUTER")

    def get(self, name):
        if not name:
            return None
        target = str(name).strip().lower()
        for router in self.routers:
            if router.name.lower() == target:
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

    def collect(self, client_cls=ClientPPPoE, ip6_network=None, only=None, force=False):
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
                continue
            try:
                part = router.read_clients(client_cls, ip6_network)
                if not part:
                    # gNMI warmup albo chwilowy pusty odczyt — zachowaj stary cache
                    cached = self._last.get(router.name) or {}
                    if cached:
                        clients.update(cached)
                    # nie nadpisuj self._last[router.name] pustym
                    self.logger.display("2v",
                                        "0 sesji [%s/%s/%s] -> zostawiam cache %d"
                                        % (getattr(router, "group", "-"),
                                           getattr(router, "mode", "-"),
                                           getattr(router, "fetch_mode", "-"),
                                           len(cached)), router.name)
                    continue
                self._last[router.name] = part
                clients.update(part)
                if part:
                    self.logger.display("2v", "%s sesji PPPoE [%s/%s/%s]"
                                        % (len(part), getattr(router, "group", "-"),
                                           getattr(router, "mode", "-"),
                                           getattr(router, "fetch_mode", "-")),
                                        router.name)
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
            self.logger.display("2v", "routery pominiete w tym cyklu: %s"
                                % ", ".join(skipped), "ROUTER")
        return clients, failed

    def poll_all(self, client_cls=ClientPPPoE, ip6_network=None):
        return self.collect(client_cls, ip6_network, force=True)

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
                "radius_nas": info.get("radius_nas", getattr(router, "radius_nas", None)),
                "fetch_mode": info.get("fetch_mode", getattr(router, "fetch_mode", "-")),
                "ssh_fetch_mode": info.get("ssh_fetch_mode",
                                           getattr(router, "ssh_fetch_mode", "-")),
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
                "last_poll": info.get("last_poll", getattr(router, "last_poll", 0)),
            })
        return result

    def close(self):
        for router in self.routers:
            closer = getattr(router, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception:
                    pass


# ------------------------------------------------------------------ CLI
def _cli(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="RouterPool: podglad / probe")
    parser.add_argument("--probe", metavar="ROUTER")
    parser.add_argument("--config", default=None)
    args = parser.parse_args(argv)

    from .config import ConfigLoader
    cfg = ConfigLoader(args.config).getConfig()
    logger = Logger(cfg)
    store = None
    try:
        from .gnmi_dialin import STORE
        store = STORE
    except Exception:
        store = None

    pool = RouterPool(cfg, logger, telemetry_store=store)
    if not args.probe:
        rows = [[r["name"], r["kind"], "%s:%s" % (r["host"], r["port"]), r["group"],
                 r["mode"], r["fetch_mode"], "ok" if r["alive"] else "-",
                 (r["last_error"] or "-")[:40]] for r in pool.status()]
        print("%-8s %-7s %-17s %-8s %-8s %-8s %-6s %s"
              % ("name", "kind", "host", "group", "mode", "fetch", "config", "error"))
        for row in rows:
            print("%-8s %-7s %-17s %-8s %-8s %-8s %-6s %s" % tuple(row))
        print("\nrouterow: %d" % len(rows))
        return 0

    router = pool.get(args.probe)
    if router is None:
        print("nieznany router: %s" % args.probe)
        return 2
    try:
        clients = router.read_clients(ClientPPPoE, norm_prefix)
    except Exception as exc:
        print("%s: BLAD %s: %s" % (args.probe, type(exc).__name__, exc))
        return 1
    source = getattr(router, "fetch_mode", "-")
    print("%s: ok, %d sesji, zrodlo=%s" % (args.probe, len(clients), source))
    return 0 if clients else 1


if __name__ == "__main__":
    import sys
    sys.exit(_cli())