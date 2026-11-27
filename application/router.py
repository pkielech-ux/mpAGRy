"""Huawei NE8000 (SSH/gNMI) + pula routerów huawei/accel."""
from __future__ import annotations

import ipaddress
import re
import threading
import time

import paramiko

from .accel import AccelRouter
from .client import ClientPPPoE, extract_session_id
from .logger import Logger

PROMPT_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]\s*$")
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


def split_kv(line):
    depth = 0
    for index, char in enumerate(line):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == ":" and depth == 0:
            return line[:index].strip(), line[index + 1:].strip()
    return None


def normalize_huawei_interface(iface):
    text = str(iface or "").strip()
    if not text:
        return text
    for regex, prefix in IFACE_EXPAND_RULES:
        if regex.match(text):
            return regex.sub(prefix, text, count=1)
    return text


def _clean(value):
    if value is None:
        return None
    value = SUFFIX_RE.sub("", str(value)).strip()
    return None if value in ("", "-") else value


def _int(value):
    match = DIGITS_RE.match(str(value or ""))
    return int(match.group()) if match else None


def _counter(params, key):
    value = (params or {}).get(key)
    if value is None:
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                try:
                    return (int(value[high]) << 32) + int(
                        value.get("low", value.get("Low", 0)) or 0
                    )
                except (TypeError, ValueError):
                    return 0
        for sub in ("value", "bytes", "packets", "count"):
            if sub in value:
                return _counter({"x": value[sub]}, "x")
        return 0
    match = COUNTER_RE.search(str(value))
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    match = DIGITS_RE.match(str(value))
    return int(match.group()) if match else 0


def _hms_to_seconds(value):
    try:
        hours, minutes, seconds = (int(x) for x in str(value).split(":"))
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


def _default_ip6_network(value):
    return str(ipaddress.ip_network(str(value), strict=False))


def parse_cid_table(raw):
    collecting = False
    parts = []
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
    cids = set()
    for token in joined.split(","):
        if not token:
            continue
        if "-" in token:
            start, end = token.split("-", 1)
            if start.isdigit() and end.isdigit() and int(start) <= int(end):
                cids.update(range(int(start), int(end) + 1))
        elif token.isdigit():
            cids.add(int(token))
    return sorted(cids)


def parse_pppoe_brief_cids(raw):
    cids, ifaces, seen_ifaces = [], [], set()
    seen_cids = set()
    in_table = False
    total_reported = None

    for line in (raw or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if ("userid" in low or "cid" in low or "index" in low) and (
            "username" in low or "interface" in low or "ip" in low
        ):
            in_table = True
            continue
        if SEPARATOR_RE.match(stripped) or PROMPT_LINE_RE.match(stripped):
            continue
        match_total = re.match(r"^total\s+(\d+)", low)
        if match_total:
            total_reported = int(match_total.group(1))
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
                expanded = normalize_huawei_interface(token)
                if expanded not in seen_ifaces:
                    seen_ifaces.add(expanded)
                    ifaces.append(expanded)
                break

    return cids, ifaces, total_reported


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

    def parameters(self):
        names = {}
        for params in self.values():
            names.update(dict.fromkeys(params))
        return list(names)


class Router:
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
        self._lock = threading.RLock()
        self.kind = "huawei"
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
        self.cid_workers = 1
        self.cid_batch_size = 4
        self.cid_batch_timeout = 45.0
        self.cid_log_every = 500
        self.cid_source = "pppoe"
        self.cid_filter_type = "pppoe"
        self.telemetry_store = None

    @classmethod
    def from_config(cls, name, cfg, logger=None, raw_exclude=(),
                    telemetry_store=None, default_fetch_mode="auto"):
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
        raw_nas = (
            cfg.get("radius_nas") or cfg.get("nas_ip") or cfg.get("nas")
            or cfg.get("coa_nas") or cfg.get("radius_host")
            or cfg.get("nasipaddress")
        )
        router.radius_nas = str(raw_nas).strip() if raw_nas not in (None, "") else None
        router.terminate_command = cfg.get("terminate_command")
        router.terminate_config = cfg.get("terminate") or (
            {"command": cfg["terminate_command"]}
            if cfg.get("terminate_command") else None
        )
        router.raw_exclude = set(raw_exclude or ())
        router.fetch_mode = str(cfg.get("fetch_mode") or default_fetch_mode or "auto").lower()
        router.ssh_fetch_mode = str(cfg.get("ssh_fetch_mode") or "interface").lower()
        router.cid_workers = max(1, int(cfg.get("cid_workers", 1)))
        router.cid_batch_size = max(1, int(cfg.get("cid_batch_size", 4)))
        router.cid_batch_timeout = float(cfg.get("cid_batch_timeout", 45.0))
        router.cid_log_every = max(50, int(cfg.get("cid_log_every", 500)))
        router.cid_source = str(cfg.get("cid_source") or "pppoe").lower()
        router.cid_filter_type = str(cfg.get("cid_filter_type", "pppoe") or "").lower()
        router.telemetry_store = telemetry_store
        return router

    # -------------------------------------------------------------- SSH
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
        self.logger.display("2v", "connected %s:%s" % (self.host, self.port), self.name)
        return self

    def close(self):
        with self._lock:
            for obj in (self._chan, self._client):
                try:
                    obj.close()
                except Exception:
                    pass
            self._chan = self._client = None

    def alive(self):
        if not self._chan or not self._client:
            return False
        transport = self._client.get_transport()
        return bool(transport and transport.is_active())

    def _ensure(self):
        if not self.alive():
            self.close()
            self.connect()

    def _read_until_prompt(self, timeout):
        from .huawei_access import read_until_prompt
        return read_until_prompt(self._chan, timeout, self.logger, self.name)

    def send_command(self, command, timeout=None):
        with self._lock:
            self._ensure()
            self._chan.send(command + "\n")
            return self._read_until_prompt(timeout or self.command_timeout)

    # -------------------------------------------------------------- parser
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
            if not kv or not kv[0]:
                continue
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

    def _merge_user(self, target, name, params):
        if self.cid_filter_type:
            access_type = (params.get("User access type") or "").strip().lower()
            if access_type and self.cid_filter_type not in access_type:
                return
        if name in target:
            target.duplicates.setdefault(name, []).append(params)
        else:
            target[name] = params

    def _collect_cids_list(self):
        if self.cid_source != "summary":
            raw = self.send_command("display access-user user-type pppoe brief")
            cids, ifaces, total = parse_pppoe_brief_cids(raw)
            if cids:
                self.logger.display(
                    "2v",
                    "brief PPPoE: %d CID, %d interfejsow (Total=%s)"
                    % (len(cids), len(ifaces), total or len(cids)),
                    self.name,
                )
                return cids, ifaces
        raw = self.send_command("display access-user")
        cids = parse_cid_table(raw)
        self.logger.display("2v", "CID table (summary): %d ID" % len(cids), self.name)
        return cids, []

    def _fetch_cids_chunked(self):
        cids, _ = self._collect_cids_list()
        combined = AccessUsers()
        started = time.time()
        for index, cid in enumerate(cids, 1):
            try:
                raw = self.send_command("display access-user user-id %s" % cid)
            except Exception as exc:
                self.logger.display("e3", "CID %s: %s" % (cid, exc), self.name)
                continue
            for name, params in self.parse_access_users(raw).items():
                self._merge_user(combined, name, params)
            for name, params in self.parse_access_users(raw).duplicates.items():
                for dup in params:
                    self._merge_user(combined, name, dup)
            if index % self.cid_log_every == 0 or index == len(cids):
                elapsed = max(0.1, time.time() - started)
                self.logger.display(
                    "2v",
                    "CID: %d/%d (%.0f%%) | pppoe=%d | %.1f cmd/s"
                    % (index, len(cids), index * 100.0 / len(cids),
                       len(combined), index / elapsed),
                    self.name,
                )
        return combined

    def _fetch_interfaces_chunked(self):
        cids, ifaces = self._collect_cids_list()
        if not ifaces:
            self.logger.display("e3", "brak listy interfejsow -> CID", self.name)
            if not cids:
                return AccessUsers()
            return self._fetch_cids_chunked()

        combined = AccessUsers()
        for index, iface in enumerate(ifaces, 1):
            command = "display access-user interface %s user-type pppoe verbose nop" % iface
            try:
                raw = self.send_command(command)
            except Exception as exc:
                self.logger.display("e3", "%s: %s" % (iface, exc), self.name)
                continue
            for name, params in self.parse_access_users(raw).items():
                self._merge_user(combined, name, params)
            for name, params in self.parse_access_users(raw).duplicates.items():
                for dup in params:
                    self._merge_user(combined, name, dup)
            self.logger.display(
                "2v", "iface %d/%d %s: %d sesji"
                % (index, len(ifaces), iface, len(combined)),
                self.name,
            )
        return combined

    def display_access_users(self, username=None):
        if username is not None:
            if not SAFE_USERNAME_RE.match(username):
                raise ValueError("Niedozwolone znaki w nazwie użytkownika: %r" % username)
            raw = self.send_command(
                "display access-user user-type pppoe username %s verbose nop" % username
            )
            return self.parse_access_users(raw)

        mode = self.fetch_mode
        if mode in ("auto", "telemetry") and self.telemetry_store is not None:
            users, fresh = self.telemetry_store.get_access_users(self.name)
            if fresh and len(users) > 0:
                self.logger.display("2v", "gNMI: %d sesji" % len(users), self.name)
                return users
            if mode == "telemetry":
                return users
            self.logger.display(
                "2v",
                "gNMI: brak/stare dane -> SSH (%s)" % self.ssh_fetch_mode,
                self.name,
            )
            mode = self.ssh_fetch_mode

        if mode == "cid":
            return self._fetch_cids_chunked()
        if mode == "interface":
            return self._fetch_interfaces_chunked()
        raw = self.send_command("display access-user user-type pppoe verbose nop")
        return self.parse_access_users(raw)

    def to_pppoe_clients(self, users, client_cls=ClientPPPoE, ip6_network=None):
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
            tmp.session_id = extract_session_id(params)
            tmp.pppoe_ip = ip
            tmp.router = self.name
            tmp.router_kind = self.kind
            tmp.router_group = self.group
            tmp.router_mode = self.mode
            tmp.src = self.name

            ip6 = _clean(params.get("User IPv6 NDRA Prefix"))
            ip6_dp = _clean(params.get("User IPv6 PD Prefix"))
            tmp.pppoe_ip6 = ip6_network(ip6.lower()) if ip6 else None
            tmp.pppoe_ip6_dp = ip6_network(ip6_dp.lower()) if ip6_dp else None

            mac = params.get("Calling-station-id") or params.get("User MAC", "").replace("-", "")
            tmp.mac = (mac or "").lower()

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

            raw = {key: value for key, value in params.items()
                   if key not in self.raw_exclude}
            raw["_router"] = self.name
            raw["_iface"] = tmp.iface
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = raw
            tmp.collected_at = time.time()
            tmp.apply_huawei_params(params)
            clients[tmp.pppoe_ip] = tmp
        return clients

    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        source = str(
            ((self.app_config.get("router") or {}).get(self.name) or {})
            .get("access_source")
            or (self.app_config.get("pppoe") or {}).get("access_source")
            or "auto"
        ).lower()
        max_age = float(
            (self.app_config.get("pppoe") or {})
            .get("access_telemetry_max_age", 900)
        )

        if source in ("auto", "telemetry") and self.telemetry_store is not None:
            params = self.telemetry_store.param_list(self.name)
            age = self.telemetry_store.age(self.name)

            if params and (age is None or age <= max_age):
                from .huawei_access import build_clients
                clients = build_clients(
                    params, client_cls, ip6_network, self.name, "gnmi",
                    self.raw_exclude,
                )
                if clients:
                    self.logger.display(
                        "2v", "gNMI: %d sesji (wiek %ss)"
                        % (len(clients), age if age is not None else "?"),
                        self.name,
                    )
                    self.last_ok = time.time()
                    self.last_error = None
                    return clients

            # Brak pierwszego kompletnego odczytu: NIE idziemy na SSH.
            if age is None:
                self.logger.display(
                    "e3", "gNMI: pierwszy odczyt jeszcze trwa - czekam", self.name
                )
                if source == "telemetry":
                    return {}
                return {}

            if source == "telemetry":
                return {}

            self.logger.display(
                "e3", "gNMI: dane stare (age=%ss > %ss) -> SSH"
                % (age, max_age), self.name,
            )

        from .huawei_access import AccessCollector
        cfg = self.app_config.get("pppoe") or {}
        collector = AccessCollector(
            self,
            client_cls,
            ip6_network,
            mode=str(cfg.get("access_mode") or self.ssh_fetch_mode or "interface"),
            logger=self.logger,
            bulk_timeout=int(cfg.get("access_bulk_timeout") or 600),
            iface_timeout=int(cfg.get("access_iface_timeout") or 180),
            brief_timeout=int(cfg.get("access_brief_timeout") or 90),
            dump=int(cfg.get("access_dump") or 0),
            bulk_cmd=str(cfg.get("access_cmd_bulk") or
                         "display access-user user-type pppoe verbose nop"),
            brief_cmd=str(cfg.get("access_cmd_brief") or
                          "display access-user user-type pppoe brief"),
            iface_cmd=str(cfg.get("access_cmd_iface") or
                          "display access-user interface {iface} verbose nop"),
            cid_cmd=str(cfg.get("access_cmd_cid") or
                        "display access-user user-id {cid} verbose nop"),
            raw_exclude=self.raw_exclude,
        )
        clients = collector.collect()
        self.last_ok = time.time()
        self.last_error = None
        return clients

    # -------------------------------------------------------------- terminate/status
    TERMINATE_DEFAULT = {
        "enter": ["system-view", "aaa"],
        "command": "cut access-user username {username} all",
        "leave": ["return"],
    }

    def cut_access_user(self, username, terminate=None):
        if not SAFE_USERNAME_RE.match(str(username)):
            raise ValueError("Niedozwolone znaki w nazwie użytkownika: %r" % username)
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

        match = re.search(r"Totally,\s*(\d+)\s+user", raw or "", re.IGNORECASE)
        count = int(match.group(1)) if match else None
        if count is None:
            status = "ok" if "Info:" in (raw or "") else "error"
        else:
            status = "ok" if count > 0 else "not_found"
        lines = [line.strip() for line in (raw or "").splitlines() if line.strip()]
        result = {"status": status, "cut": count, "steps": steps,
                  "output": lines[-6:]}
        if status == "error":
            result["error"] = " | ".join(lines[-2:]) or "brak odpowiedzi urządzenia"
        return result

    def due(self, now=None):
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return now - (self.last_poll or 0.0) >= self.poll_interval

    def status(self):
        try:
            alive = bool(self.alive())
        except Exception:
            alive = False
        return {
            "name": self.name, "host": self.host, "port": self.port,
            "radius_nas": self.radius_nas, "fetch_mode": self.fetch_mode,
            "kind": self.kind, "group": self.group, "mode": self.mode,
            "enforce": self.mode != "monitor", "alive": alive,
            "last_ok": self.last_ok, "last_error": self.last_error,
        }

    def terminate_batch(self, sessions, reason=""):
        results = []
        if self.mode == "monitor":
            for session in sessions or []:
                results.append(self._result(
                    session, "reported", method="ssh",
                    reason="monitor: bez cut access-user",
                ))
            return results
        for session in sessions or []:
            username = session.get("username")
            if not username:
                results.append(self._result(
                    session, "error", method="ssh", error="brak username"
                ))
                continue
            try:
                out = self.cut_access_user(username) or {}
                results.append(self._result(
                    session, out.get("status", "ok"),
                    method="ssh", output=out.get("output"),
                    error=out.get("error"), cut=out.get("cut"),
                ))
            except Exception as exc:
                results.append(self._result(
                    session, "error", method="ssh",
                    error="%s: %s" % (type(exc).__name__, exc),
                ))
        return results

    def _result(self, session, status, method="ssh", output=None, error=None,
                reason=None, cut=None):
        return {
            "login": session.get("username") or "",
            "username": session.get("username") or "",
            "ip": session.get("pppoe_ip") or "",
            "iface": session.get("iface") or "",
            "router": self.name, "router_kind": self.kind,
            "router_group": self.group, "method": method,
            "status": status, "output": output, "error": error,
            "reason": reason, "cut": cut,
        }


class RouterPool:
    def __init__(self, config: dict, logger=None, telemetry_store=None):
        self.logger = logger or Logger()
        self.routers = []
        self._last = {}
        cfg = config or {}
        raw_exclude = ((cfg.get("pppoe") or {}).get("raw_exclude") or [])
        default_fetch = ((cfg.get("pppoe") or {}).get("fetch_mode") or "auto")

        for name, entry in (cfg.get("router") or {}).items():
            entry = dict(entry or {})
            kind = str(entry.get("type") or "huawei").lower()
            if kind == "accel":
                entry.setdefault(
                    "mode", (cfg.get("accel") or {}).get("mode") or "monitor"
                )
                self.routers.append(AccelRouter(name, entry, self.logger))
                continue
            router = Router.from_config(
                name, entry, self.logger, raw_exclude,
                telemetry_store=telemetry_store,
                default_fetch_mode=default_fetch,
            )
            router.app_config = cfg
            router.telemetry_store = telemetry_store
            router.kind = "huawei"
            router.group = str(entry.get("group") or "default").lower()
            router.mode = str(entry.get("mode") or "enforce").lower()
            router.poll_interval = int(entry.get("poll_interval") or 0)
            self.routers.append(router)

        accel_cfg = cfg.get("accel") or {}
        if accel_cfg.get("enabled", False):
            template = accel_cfg.get("host_template") or "172.31.8.%s"
            alias = {
                "agr_knu_list": "knu", "agr_opo_list": "opo",
                "agr_knu_opo": "opo", "agr_knu": "knu", "agr_opo": "opo",
            }
            known = {router.name for router in self.routers}
            for group_name, numbers in (accel_cfg.get("groups") or {}).items():
                group = alias.get(str(group_name).lower(), str(group_name).lower())
                for number in numbers or []:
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
                        "poll_interval": (
                            monitor_interval if str(mode).lower() == "monitor" else 0
                        ),
                    }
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
        return [router.name for router in self.routers]

    def collect(self, client_cls=ClientPPPoE, ip6_network=None, only=None,
                force=False):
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
                clients.update(self._last.get(router.name) or {})
                skipped.append(router.name)
                continue
            try:
                part = router.read_clients(client_cls, ip6_network)
                for client in part.values():
                    client.router = router.name
                    client.router_kind = getattr(router, "kind", "huawei")
                    client.router_group = getattr(router, "group", "default")
                    client.router_mode = getattr(router, "mode", "enforce")
                    client.src = getattr(router, "kind", "huawei")
                self._last[router.name] = part
                clients.update(part)
                self.logger.display(
                    "2v", "%s sesji PPPoE [%s/%s/%s]"
                    % (len(part), getattr(router, "group", "-"),
                       getattr(router, "mode", "-"),
                       getattr(router, "fetch_mode", "-")),
                    router.name,
                )
            except Exception as exc:
                failed.append(router.name)
                router.last_error = str(exc)
                self.logger.display("err", "odczyt sesji: %s" % exc, router.name)
                clients.update(self._last.get(router.name) or {})
                if getattr(router, "kind", "") == "huawei":
                    try:
                        router.close()
                    except Exception:
                        pass
        if skipped:
            self.logger.display(
                "2v", "routery pominięte w tym cyklu: %s" % ", ".join(skipped),
                "ROUTER",
            )
        return clients, failed

    def poll_all(self, client_cls=ClientPPPoE, ip6_network=None):
        return self.collect(client_cls, ip6_network, force=True)

    def status(self):
        result = []
        for router in self.routers:
            getter = getattr(router, "status", None)
            info = getter() if callable(getter) else {}
            result.append({
                "name": info.get("name", router.name),
                "host": info.get("host", getattr(router, "host", "")),
                "port": info.get("port", getattr(router, "port", "")),
                "radius_nas": info.get("radius_nas",
                                       getattr(router, "radius_nas", None)),
                "fetch_mode": info.get("fetch_mode",
                                       getattr(router, "fetch_mode", "auto")),
                "kind": info.get("kind", getattr(router, "kind", "huawei")),
                "group": info.get("group", getattr(router, "group", "default")),
                "mode": info.get("mode", getattr(router, "mode", "enforce")),
                "enforce": info.get(
                    "enforce", getattr(router, "mode", "enforce") != "monitor"
                ),
                "alive": bool(info.get("alive", False)),
                "last_ok": info.get("last_ok", getattr(router, "last_ok", None)),
                "last_error": info.get("last_error",
                                       getattr(router, "last_error", None)),
                "poll_interval": info.get(
                    "poll_interval", getattr(router, "poll_interval", 0)
                ),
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