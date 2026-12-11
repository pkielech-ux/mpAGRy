"""Huawei NE8000: gNMI -> SSH (bulk / interface / cid) + RouterPool.

Kolejnosc:
  1. gNMI/telemetria,
  2. SSH interface (fallback),
  3. SSH bulk (jesli brief nie da interfejsow).

Dla accel uzywany jest AccelRouter (telnet).
"""
from __future__ import annotations

import argparse
import ipaddress
import queue
import re
import socket
import threading
import time

from .huawei_access import parse_interface_brief_up
from .netnorm import AccessUsers

import paramiko

from .accel import AccelRouter
from .client import (
    ClientPPPoE,
    clean_ip4,
    extract_session_id,
    norm_prefix,
    parse_bytes_value,
)
from .logger import Logger


PROMPT_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]\s*$")
PROMPT_ANY_RE = re.compile(r"(?:^|[\r\n])[<\[][^\r\n<>\[\]]+[>\]]")
PROMPT_NAME_RE = re.compile(r"[<\[][~\*]?([^\r\n<>\[\]]+)[>\]]\s*$")
MORE_RE = re.compile(r"-+\s*More\s*-+", re.I)
SEPARATOR_RE = re.compile(r"^\s*-{5,}\s*$")
PROMPT_LINE_RE = re.compile(r"^[<\[][^<>\[\]]+[>\]]")
SAFE_USERNAME_RE = re.compile(r"^[\w.@\-+:]+$")
SUFFIX_RE = re.compile(r"\([^()]*\)\s*$")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
DIGITS_RE = re.compile(r"^\s*(\d+)")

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


def normalize_huawei_interface(value):
    """VE0/1/2.2925 -> Virtual-Ethernet0/1/2.2925; reszta bez zmian."""
    text = str(value or "").strip()
    if not text:
        return text
    for regex, full_name in IFACE_EXPAND_RULES:
        if regex.match(text):
            return regex.sub(full_name, text, count=1)
    return text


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


def _clean(value):
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def _int(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = DIGITS_RE.match(str(value))
    return int(match.group(1)) if match else None


def _counter(params, key):
    value = (params or {}).get(key)
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                try:
                    return (int(value[high]) << 32) + int(
                        value.get("low") or value.get("Low") or 0
                    )
                except (TypeError, ValueError):
                    return 0
        for name in ("value", "bytes", "packets", "count"):
            if name in value:
                return _counter({"v": value[name]}, "v")
        return 0
    text = str(value).strip()
    match = COUNTER_RE.search(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    match = DIGITS_RE.match(text)
    return int(match.group(1)) if match else 0


def _hms_to_seconds(value):
    if value is None:
        return None
    try:
        hours, minutes, seconds = (
            int(part) for part in str(value).split(":")
        )
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


class AccessUsers(dict):
    """{login: {parametr: wartosc} + duplikaty sesji tego samego loginu."""

    def __init__(self):
        super().__init__()
        self.duplicates = {}

    def get_param(self, username, param, default=None):
        return self.get(username, {}).get(param, default)

    def column(self, param):
        return {user: values.get(param) for user, values in self.items()}

    def find(self, param, value):
        return [
            user for user, values in self.items()
            if values.get(param) == value
        ]

    def parameters(self):
        names = {}
        for values in self.values():
            names.update(dict.fromkeys(values))
        return list(names)

    def param_list(self):
        result = []
        for name, values in self.items():
            result.append(values)
            result.extend(self.duplicates.get(name, []))
        return result


def parse_access_users(raw) -> AccessUsers:
    """Parsuje 'display access-user ... verbose [nop]' i 'user-id N'."""
    sessions = []
    current = None
    owners = None
    section = None

    for original in (raw or "").splitlines():
        line = original.rstrip("\r")
        if not line.strip():
            continue
        stripped = line.strip()

        if PROMPT_LINE_RE.match(stripped):
            if current and section is None:
                sessions.append(current)
                current = None
            continue
        if SEPARATOR_RE.match(line):
            continue

        if not line.startswith(" ") and stripped.endswith(":"):
            section = stripped[:-1].strip()
            if section.lower() == "basic":
                current, owners = {}, {}
                sessions.append(current)
            continue

        values = split_kv(line)
        if not values or not values[0]:
            continue
        key, value = values

        if key == "User access index" and section is None:
            if current:
                sessions.append(current)
            current, owners = {}, {}
        elif current is None:
            continue

        if section is not None and owners is not None:
            if key in owners and owners[key] != section:
                key = "%s/%s" % (section, key)
            owners[key] = section
        current[key] = value

    if current and section is None:
        sessions.append(current)

    result = AccessUsers()
    for params in sessions:
        name = params.get("User name")
        if not name:
            continue
        if name in result:
            result.duplicates.setdefault(name, []).append(params)
        else:
            result[name] = params
    return result


def parse_pppoe_brief(raw):
    """CID + unikalne interfejsy z krotkiej tabeli PPPoE.

    Format jest tolerancyjny na rozne wersje NE8000 i na rekordy wielowierszowe:
      CID username
      interface
      ipv4
      ipv6
      mac
      vlan
    """
    cids = []
    ifaces = []
    seen_cids = set()
    seen_ifaces = set()
    total = None

    for original in (raw or "").splitlines():
        stripped = original.strip()
        if not stripped:
            continue

        low = stripped.lower()
        if low.startswith("total users"):
            match = re.search(r"(\d+)\s*$", low)
            if match:
                total = int(match.group(1))
            continue

        if (
            "userid" in low
            or low.startswith("interface")
            or low.startswith("ip address")
            or low.startswith("ipv6 address")
            or low.startswith("mac")
            or low.startswith("vlan")
        ):
            continue
        if SEPARATOR_RE.match(stripped) or PROMPT_LINE_RE.match(stripped):
            continue
        if low.startswith(("info:", "error:")):
            continue

        match = re.match(r"^(\d+)\s+(\S+)\s*$", stripped)
        if not match:
            continue

        username = match.group(2)
        tokens = stripped.split()
        if len(tokens) < 2 or "@" not in username:
            continue

        cid = int(match.group(1))
        if cid not in seen_cids:
            seen_cids.add(cid)
            cids.append(cid)

        # Interfejs moze byc w tym samym wierszu albo w kolejnych.
        for token in tokens[2:]:
            if IFACE_TOKEN_RE.match(token):
                iface = normalize_huawei_interface(token)
                if iface not in seen_ifaces:
                    seen_ifaces.add(iface)
                    ifaces.append(iface)
                break

    return cids, ifaces, total


def parse_pppoe_brief_cids(raw):
    """Alias zgodnosciowy dla starszych wersji kodu."""
    return parse_pppoe_brief(raw)


def parse_cid_table(raw):
    """Parsuje 'The used CID table are :' z 'display access-user'."""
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
        if not stripped or SEPARATOR_RE.match(stripped) \
                or PROMPT_LINE_RE.match(stripped):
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
            left, right = token.split("-", 1)
            if left.isdigit() and right.isdigit():
                start, end = int(left), int(right)
                if start <= end:
                    cids.update(range(start, end + 1))
        elif token.isdigit():
            cids.add(int(token))
    return sorted(cids)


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
        self._prompt_name = None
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
        self.access_source = "auto"
        self.access_telemetry_max_age = 900.0
        self.access_telemetry_warmup = 60.0
        self.telemetry_store = None

        self.cid_workers = 1
        self.cid_batch_size = 1
        self.cid_batch_timeout = 30.0
        self.cid_log_every = 500
        self.cid_source = "pppoe"
        self.cid_filter_type = "pppoe"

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
            cfg.get("radius_nas")
            or cfg.get("nas_ip")
            or cfg.get("nas")
            or cfg.get("coa_nas")
            or cfg.get("radius_host")
            or cfg.get("nasipaddress")
        )
        router.radius_nas = str(raw_nas).strip() if raw_nas not in (None, "") else None
        router.terminate_command = cfg.get("terminate_command")
        router.terminate_config = cfg.get("terminate") or (
            {"command": cfg["terminate_command"]}
            if cfg.get("terminate_command") else None
        )
        router.raw_exclude = set(raw_exclude or ())

        router.fetch_mode = str(
            cfg.get("fetch_mode") or default_fetch_mode or "auto"
        ).lower()
        router.ssh_fetch_mode = str(
            cfg.get("ssh_fetch_mode")
            or cfg.get("access_mode")
            or "interface"
        ).lower()
        router.access_source = str(
            cfg.get("access_source") or router.fetch_mode
        ).lower()
        router.access_telemetry_max_age = float(
            cfg.get("access_telemetry_max_age") or 900
        )
        router.access_telemetry_warmup = float(
            cfg.get("access_telemetry_warmup") or 60
        )

        router.cid_workers = max(1, int(cfg.get("cid_workers", 1)))
        router.cid_batch_size = max(1, int(cfg.get("cid_batch_size", 1)))
        router.cid_batch_timeout = float(cfg.get("cid_batch_timeout", 30))
        router.cid_log_every = max(50, int(cfg.get("cid_log_every", 500)))
        router.cid_source = str(cfg.get("cid_source") or "pppoe").lower()
        router.cid_filter_type = str(
            cfg.get("cid_filter_type", "pppoe") or ""
        ).lower()
        router.telemetry_store = telemetry_store
        return router

    def _clone_worker(self):
        worker = Router(
            name=self.name,
            host=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            key_file=self.key_file,
            timeout=self.timeout,
            command_timeout=self.command_timeout,
            logger=self.logger,
        )
        worker.kind = self.kind
        worker.group = self.group
        worker.mode = self.mode
        worker.cid_workers = self.cid_workers
        worker.cid_batch_size = self.cid_batch_size
        worker.cid_batch_timeout = self.cid_batch_timeout
        worker.cid_log_every = self.cid_log_every
        worker.cid_source = self.cid_source
        worker.cid_filter_type = self.cid_filter_type
        return worker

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
        banner = self._read_until_prompt(self.timeout)
        match = PROMPT_NAME_RE.search(banner or "")
        self._prompt_name = match.group(1) if match else None
        self.send_command("screen-length 0 temporary")
        self.logger.display("2v", "connected %s:%s" % (self.host, self.port),
                            self.name)
        return self

    def close(self):
        with self._lock:
            for obj in (self._chan, self._client):
                try:
                    if obj:
                        obj.close()
                except Exception:
                    pass
            self._chan = self._client = None
            self._prompt_name = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def alive(self):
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
            return re.compile(
                r"(?:^|[\r\n])[<\[]" + re.escape(self._prompt_name) + r"[>\]]"
            )
        return PROMPT_ANY_RE

    def _recv_chunk(self, wait_timeout):
        self._chan.settimeout(wait_timeout)
        try:
            chunk = self._chan.recv(65535)
        except socket.timeout:
            return None
        if not chunk:
            raise ConnectionError(
                "%s: polaczenie SSH zamkniete przez urzadzenie" % self.name
            )
        return chunk

    def _read_until_prompt(self, timeout):
        from .huawei_access import read_until_prompt
        return read_until_prompt(self._chan, timeout, self.logger, self.name)

    def _read_until_n_prompts(self, count, timeout):
        buffer = ""
        deadline = time.time() + float(timeout)
        prompt_rx = self._prompt_counter_regex()
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(
                    "%s: brak %d promptow w %ss" % (self.name, count, timeout)
                )
            chunk = self._recv_chunk(min(0.25, remaining))
            if chunk is None:
                continue
            buffer += chunk.decode("utf-8", "replace")
            if MORE_RE.search(buffer[-100:]):
                self._chan.send(" ")
                buffer = MORE_RE.sub("", buffer)
            if PROMPT_RE.search(buffer) and len(prompt_rx.findall(buffer)) >= count:
                return buffer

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
                len(commands),
                timeout or self.cid_batch_timeout or self.command_timeout,
            )

    def _telemetry_clients(self):
        """Zwraca AccessUsers z gNMI, NIE gotowe ClientPPPoE."""
        store = self.telemetry_store
        if store is None:
            try:
                from .gnmi_dialin import STORE
                store = STORE
            except Exception:
                store = None
        if store is None:
            return None

        try:
            age = store.age(self.name)
            users = store.users(self.name)
        except Exception as exc:
            self.logger.display("e3", "gNMI store: %s" % exc, self.name)
            return None

        if not users:
            self.logger.display(
                "2v", "gNMI: brak danych dla %s" % self.name, self.name
            )
            return None

        max_age = self.access_telemetry_max_age
        if age is not None and age > max_age:
            self.logger.display(
                "e3", "gNMI: brak/stare dane (age=%ss > %ss)"
                % (age, max_age), self.name,
            )
            return None

        self.logger.display(
            "2v", "gNMI: %d sesji (wiek %ss)" % (len(users), age),
            self.name,
        )
        return users

    def _collect_cids_list(self):
        """Zwraca CID i interfejsy z brief PPPoE oraz brief DHCP."""
        if self.cid_source != "summary":
            all_cids = []
            all_ifaces = []
            all_totals = []

            for user_type in ("pppoe", "dhcp"):
                raw = self.send_command(
                    "display access-user user-type %s" % user_type
                )
                cids, ifaces, total = parse_pppoe_brief(raw)

                all_cids.extend(cids)
                all_ifaces.extend(ifaces)
                if total is not None:
                    all_totals.append(total)

                self.logger.display(
                    "2v",
                    "brief %s: %d CID, %d interfejsow (Total=%s)"
                    % (
                        user_type,
                        len(cids),
                        len(ifaces),
                        total if total is not None else len(cids),
                    ),
                    self.name,
                )

            unique_cids = sorted(set(all_cids))
            unique_ifaces = sorted(set(all_ifaces))

            if unique_cids:
                return unique_cids, unique_ifaces

        raw = self.send_command("display access-user")
        cids = parse_cid_table(raw)
        self.logger.display(
            "2v",
            "CID table (summary): %d ID" % len(cids),
            self.name,
        )
        return cids, []

    def _merge_user(self, target, name, params):
        from .client import normalize_access_type

        if self.cid_filter_type:
            expected = normalize_access_type(self.cid_filter_type)
            actual = normalize_access_type(params.get("User access type"))

            if expected and actual != expected:
                return

        if name in target:
            target.duplicates.setdefault(name, []).append(params)
        else:
            target[name] = params


    def _run_queue_workers(self, commands, total_label):
        combined = AccessUsers()
        if not commands:
            return combined

        started = time.time()
        errors = []
        done = 0
        next_log = self.cid_log_every
        batch_size = max(1, int(self.cid_batch_size or 1))

        for start in range(0, len(commands), batch_size):
            batch = commands[start:start + batch_size]
            chunks = []

            try:
                if len(batch) > 1:
                    try:
                        chunks.append(
                            self.send_commands_batch(
                                batch,
                                timeout=self.cid_batch_timeout,
                            )
                        )
                    except Exception as exc:
                        self.logger.display(
                            "e3", "batch=%d fallback->1 (%s)"
                            % (len(batch), exc), self.name,
                        )
                        for command in batch:
                            chunks.append(self.send_command(command))
                else:
                    chunks.append(self.send_command(batch[0]))
            except Exception as exc:
                errors.append(str(exc))
                continue

            for chunk in chunks:
                parsed = parse_access_users(chunk)
                for name, params in parsed.items():
                    self._merge_user(combined, name, params)
                for name, duplicates in parsed.duplicates.items():
                    for params in duplicates:
                        self._merge_user(combined, name, params)

            done += len(batch)
            if done >= next_log or done >= len(commands):
                elapsed = max(0.1, time.time() - started)
                self.logger.display(
                    "2v",
                    "%s: %d/%d (%d%%) | pppoe=%d | %.1f cmd/s (%.1fs)"
                    % (
                        total_label,
                        done,
                        len(commands),
                        done * 100 // len(commands),
                        len(combined),
                        done / elapsed,
                        elapsed,
                    ),
                    self.name,
                )
                next_log += self.cid_log_every

        if not combined and errors:
            raise RuntimeError("; ".join(errors))
        return combined

    def _fetch_cids_chunked(self):
        cids, _ = self._collect_cids_list()
        if not cids:
            return AccessUsers()
        return self._run_queue_workers(
            ["display access-user user-id %s" % cid for cid in cids],
            "CID",
        )

    def _fetch_interfaces_chunked(self) -> AccessUsers:
        raw = self.send_command(
            getattr(
                self,
                "iface_list_cmd",
                "display interface brief Virtual-Ethernet",
            ),
            timeout=getattr(self, "brief_timeout", self.command_timeout),
        )

        ifaces = parse_interface_brief_up(raw)
        self.logger.display(
            "2v",
            "interface brief: %d aktywnych VE (index /2)" % len(ifaces),
            self.name,
        )

        if not ifaces:
            self.logger.display(
                "e3",
                "brak aktywnych VE /2 -> CID (bez bulk verbose)",
                self.name,
            )
            return self._fetch_cids_chunked()

        commands = [
            "display access-user interface %s verbose nop" % iface
            for iface in dict.fromkeys(ifaces)
        ]
        return self._run_queue_workers(commands, total_label="IFACE")


    def display_access_users(self, username=None):
        source = str(
            self.access_source or self.fetch_mode or "auto"
        ).lower()

        if source in ("auto", "telemetry", "gnmi"):
            users = self._telemetry_clients()
            if users is not None:
                return users

            if source == "telemetry":
                return AccessUsers()

            self.logger.display(
                "e3",
                "gNMI: pierwszy odczyt jeszcze trwa - czekam",
                self.name,
            )

        return self._ssh_access_users(username)

    def _ssh_access_users(self, username=None):
        if username is not None:
            if not SAFE_USERNAME_RE.match(username):
                raise ValueError(
                    "Niedozwolone znaki w nazwie uzytkownika: %r" % username
                )

            merged = AccessUsers()

            for user_type in ("pppoe", "dhcp"):
                command = (
                        "display access-user user-type %s username %s verbose nop"
                        % (user_type, username)
                )
                parsed = parse_access_users(
                    self.send_command(command)
                )

                for name, params in parsed.items():
                    self._merge_user(merged, name, params)

                for name, duplicates in parsed.duplicates.items():
                    for params in duplicates:
                        self._merge_user(merged, name, params)

            return merged

        mode = str(self.ssh_fetch_mode or "interface").lower()
        if mode == "cid":
            return self._fetch_cids_chunked()
        if mode == "interface":
            return self._fetch_interfaces_chunked()

        return parse_access_users(
            self.send_command(
                "display access-user user-type pppoe verbose nop"
            )
        )


    def to_pppoe_clients(self, users, client_cls=ClientPPPoE, ip6_network=None):
        ip6_network = ip6_network or norm_prefix

        sessions = []
        if isinstance(users, AccessUsers):
            sessions = users.param_list()
        elif isinstance(users, dict):
            duplicates = getattr(users, "duplicates", {}) or {}
            for name, params in users.items():
                sessions.append(params)
                sessions.extend(duplicates.get(name, []))
        else:
            sessions = list(users or [])

        clients = {}
        for params in sessions:
            if not isinstance(params, dict):
                continue

            ip = clean_ip4(params.get("User IP address"))
            if not ip:
                continue

            from .client import normalize_access_type

            access_type = normalize_access_type(
                params.get("User access type")
            )
            if access_type not in ("pppoe", "ipoe"):
                continue

            # IP klienta moze byc puste w czesci rekordow (np. placeholder).
            if not ip:
                continue

            tmp = client_cls()
            tmp.access_type = access_type


            tmp = client_cls()
            tmp.iface = str(
                params.get("User access interface") or ""
            ).lower()
            tmp.username = str(params.get("User name") or "").lower()
            tmp.session_id = extract_session_id(params)
            tmp.pppoe_ip = ip
            tmp.router = self.name
            tmp.router_kind = self.kind
            tmp.router_group = self.group
            tmp.router_mode = self.mode
            tmp.src = self.name

            ip6 = _clean(params.get("User IPv6 NDRA Prefix"))
            ip6_dp = _clean(params.get("User IPv6 PD Prefix"))
            tmp.pppoe_ip6 = ip6_network(ip6) if ip6 else None
            tmp.pppoe_ip6_dp = ip6_network(ip6_dp) if ip6_dp else None

            mac = (
                params.get("Calling-station-id")
                or params.get("User MAC", "")
            )
            tmp.mac = str(mac or "").lower().replace("-", "")

            down = _int(params.get("Outbound cir"))
            up = _int(params.get("Inbound cir"))
            tmp.band = (
                "%s/%s" % (down, up)
                if down is not None and up is not None else None
            )
            tmp.started = tmp.band != "64/64"

            state = str(params.get("State") or "").lower()
            tmp.state = (
                "active"
                if state in ("used", "active", "up", "")
                else state
            )

            tmp.rx_bytes = (
                _counter(params, "Down bytes number(high,low)")
                + _counter(params, "IPV6 Down bytes number(high,low)")
            )
            tmp.tx_bytes = (
                _counter(params, "Up bytes number(high,low)")
                + _counter(params, "IPV6 Up bytes number(high,low)")
            )
            tmp.rx_pkts = (
                _counter(params, "Down packets number(high,low)")
                + _counter(params, "IPV6 Down packets number(high,low)")
            )
            tmp.tx_pkts = (
                _counter(params, "Up packets number(high,low)")
                + _counter(params, "IPV6 Up packets number(high,low)")
            )
            tmp.uptime = _hms_to_seconds(
                params.get("Online time (h:min:sec)")
            )

            raw = {
                key: value for key, value in params.items()
                if key not in self.raw_exclude
            }
            raw["_router"] = self.name
            raw["_iface"] = tmp.iface
            raw["_session_id"] = tmp.session_id
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = raw
            tmp.collected_at = time.time()

            apply = getattr(tmp, "apply_huawei_params", None)
            if callable(apply):
                try:
                    apply(params)
                except Exception as exc:
                    self.logger.display(
                        "e3", "apply_huawei_params: %s" % exc,
                        self.name,
                    )
            apply = getattr(tmp, "apply_huawei_params", None)
            if callable(apply):
                try:
                    apply(params)
                except Exception as exc:
                    self.logger.display(
                        "e3", "apply_huawei_params: %s" % exc,
                        self.name,
                    )

            # Po zapisaniu RAW normalizujemy klienta takze przy budowie
            # nowego obiektu, a nie tylko przy odtwarzaniu go z cache.
            backfill = getattr(tmp, "backfill_from_raw", None)
            if callable(backfill):
                backfill()

            clients[ip] = tmp
        return clients

    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        users = self.display_access_users()
        clients = self.to_pppoe_clients(
            users,
            client_cls=client_cls,
            ip6_network=ip6_network,
        )
        self.last_ok = time.time()
        self.last_poll = self.last_ok
        self.last_error = None
        return clients

    TERMINATE_DEFAULT = {
        "enter": ["system-view", "aaa"],
        "command": "cut access-user username {username} all",
        "leave": ["return"],
    }

    def cut_access_user(self, username, terminate=None):
        if not SAFE_USERNAME_RE.match(str(username)):
            raise ValueError(
                "Niedozwolone znaki w nazwie uzytkownika: %r" % username
            )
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
        match = re.search(r"Totally,\s*(\d+)\s+user", raw or "", re.I)
        if match:
            count = int(match.group(1))
        if count is None:
            status = "ok" if "Info:" in (raw or "") else "error"
        else:
            status = "ok" if count > 0 else "not_found"

        lines = [
            line.strip() for line in (raw or "").splitlines() if line.strip()
        ]
        result = {
            "status": status,
            "cut": count,
            "steps": steps,
            "output": lines[-6:],
        }
        if status == "error":
            result["error"] = (
                " | ".join(lines[-2:]) or "brak odpowiedzi urzadzenia"
            )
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
        return {
            "name": self.name,
            "host": self.host,
            "port": self.port,
            "radius_nas": self.radius_nas,
            "fetch_mode": self.fetch_mode,
            "kind": self.kind,
            "group": self.group,
            "mode": self.mode,
            "enforce": self.mode != "monitor",
            "alive": alive,
            "last_ok": self.last_ok,
            "last_error": self.last_error,
        }

    def terminate_batch(self, sessions, reason=""):
        results = []
        if self.mode == "monitor":
            for session in sessions or []:
                results.append(self._result(
                    session,
                    "reported",
                    method="ssh",
                    reason="monitor: bez cut access-user",
                ))
            self.logger.display(
                "e3", "tryb monitor - pomijam cut access-user (%d)"
                % len(sessions or []), self.name,
            )
            return results

        for session in sessions or []:
            username = session.get("username")
            if not username:
                results.append(self._result(
                    session, "error", method="ssh", error="brak username",
                ))
                continue
            try:
                out = self.cut_access_user(username) or {}
                results.append(self._result(
                    session,
                    out.get("status", "ok"),
                    method="ssh",
                    output=out.get("output"),
                    error=out.get("error"),
                    cut=out.get("cut"),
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
            "router": self.name,
            "router_kind": self.kind,
            "router_group": self.group,
            "method": method,
            "status": status,
            "output": output,
            "error": error,
            "reason": reason,
            "cut": cut,
        }

    def __repr__(self):
        return "<Router %s %s:%s>" % (self.name, self.host, self.port)


class RouterPool:
    """Pula huawei (gNMI/SSH) + accel (telnet), z cache ostatnich odczytow."""

    def __init__(self, config, logger=None, telemetry_store=None):
        self.logger = logger or Logger()
        self.routers = []
        self._last = {}
        cfg = config or {}
        raw_exclude = ((cfg.get("pppoe") or {}).get("raw_exclude") or [])
        default_fetch = (cfg.get("pppoe") or {}).get("fetch_mode") or "auto"
        self.telemetry_store = telemetry_store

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
                name,
                entry,
                self.logger,
                raw_exclude,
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

        self._add_accel(cfg, raw_exclude)

        if not self.routers:
            self.logger.display("e1", "brak routerow w konfiguracji", "ROUTER")

    def _add_accel(self, cfg, raw_exclude):
        accel_cfg = cfg.get("accel") or {}
        if not accel_cfg.get("enabled", False):
            return

        template = accel_cfg.get("host_template") or "172.31.8.%s"
        aliases = {
            "agr_knu_list": "knu",
            "agr_opo_list": "opo",
            "agr_knu_opo": "opo",
            "agr_knu": "knu",
            "agr_opo": "opo",
        }
        known = {router.name.lower() for router in self.routers}

        for group_name, numbers in (accel_cfg.get("groups") or {}).items():
            group = aliases.get(
                str(group_name).lower(),
                str(group_name).lower(),
            )
            for number in numbers or []:
                name = "agr%s" % number
                if name.lower() in known:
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
                    "terminate_prefer": accel_cfg.get(
                        "terminate_prefer", "ifname"
                    ),
                    "raw_exclude": raw_exclude,
                    "group": group,
                    "mode": mode,
                    "poll_interval": (
                        monitor_interval
                        if str(mode).lower() == "monitor" else 0
                    ),
                }
                entry.update(
                    (accel_cfg.get("overrides") or {}).get(name) or {}
                )
                self.routers.append(AccelRouter(name, entry, self.logger))
                known.add(name.lower())

    def get(self, name):
        if not name:
            return None
        target = str(name).strip().lower()
        for router in self.routers:
            if router.name.lower() == target:
                return router
        return None

    def by_kind(self, kind):
        return [
            router for router in self.routers
            if getattr(router, "kind", "") == kind
        ]

    def by_group(self, group):
        wanted = str(group or "").lower()
        return [
            router for router in self.routers
            if str(getattr(router, "group", "")).lower() == wanted
        ]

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
                cached = self._last.get(router.name) or {}
                clients.update(cached)
                skipped.append(router.name)
                continue

            try:
                part = router.read_clients(client_cls, ip6_network)

                previous_clients = self._last.get(router.name) or {}

                for ip, client in part.items():
                    previous = previous_clients.get(ip)
                    if previous is None:
                        continue

                    previous_raw = dict(getattr(previous, "raw", {}) or {})
                    current_raw = dict(getattr(client, "raw", {}) or {})
                    current_raw_keys = set(current_raw)

                    # Nowe wartosci maja pierwszenstwo, ale brakujace pola
                    # sa uzupelniane z poprzedniego odczytu.
                    client.raw = {**previous_raw, **current_raw}

                    # Brak realtime w nowym odczycie nie moze kasowac starego
                    # pomiaru. Obecnosc zera jest natomiast poprawna wartoscia.
                    has_realtime = any(
                        str(key).startswith((
                            "Ipv4 Realtime speed",
                            "Ipv6 Realtime speed",
                            "ip4-acct-up-flw",
                            "ip4-acct-dn-flw",
                            "ip6-acct-up-flw",
                            "ip6-acct-dn-flw",
                        ))
                        for key in current_raw_keys
                    )
                    if not has_realtime:
                        client.rates = dict(
                            getattr(previous, "rates", {}) or {}
                        )

                    # Po scaleniu RAW ponownie wyznacz liczniki i realtime.
                    backfill = getattr(client, "backfill_from_raw", None)
                    if callable(backfill):
                        backfill()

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
                    % (
                        len(part),
                        getattr(router, "group", "-"),
                        getattr(router, "mode", "-"),
                        getattr(router, "fetch_mode", "-"),
                    ),
                    router.name,
                )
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
            self.logger.display(
                "2v", "routery pominiete w tym cyklu: %s"
                % ", ".join(skipped), "ROUTER",
            )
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
                "radius_nas": info.get(
                    "radius_nas", getattr(router, "radius_nas", None)
                ),
                "fetch_mode": info.get(
                    "fetch_mode", getattr(router, "fetch_mode", "auto")
                ),
                "kind": info.get("kind", getattr(router, "kind", "huawei")),
                "group": info.get("group", getattr(router, "group", "default")),
                "mode": info.get("mode", getattr(router, "mode", "enforce")),
                "enforce": info.get(
                    "enforce",
                    getattr(router, "mode", "enforce") != "monitor",
                ),
                "alive": bool(info.get("alive", False)),
                "last_ok": info.get("last_ok", getattr(router, "last_ok", None)),
                "last_error": info.get(
                    "last_error", getattr(router, "last_error", None)
                ),
                "poll_interval": info.get(
                    "poll_interval", getattr(router, "poll_interval", 0)
                ),
                "last_poll": info.get(
                    "last_poll", getattr(router, "last_poll", 0)
                ),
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


def _main():
    parser = argparse.ArgumentParser(description="Huawei/accel router probe")
    parser.add_argument("--config", default="data/config.json")
    parser.add_argument("--probe", metavar="NAME", help="nazwa routera z configu")
    args = parser.parse_args()

    from .config import ConfigLoader

    cfg = ConfigLoader(args.config).getConfig()
    pool = RouterPool(cfg)

    if not args.probe:
        print("%-8s %-7s %-16s %-6s %-8s %-9s %-9s %-7s %s" % (
            "name", "kind", "host", "port", "group", "mode", "fetch", "error"
        ))
        for info in pool.status():
            print("%-8s %-7s %-16s %-6s %-8s %-9s %-9s %-7s %s" % (
                info["name"], info["kind"], info["host"], info["port"],
                info["group"], info["mode"], info["fetch_mode"],
                "OK" if not info["last_error"] else "FAIL",
                info["last_error"] or "-",
            ))
        print("\nrouterow: %d, z bledem konfiguracji: %d" % (
            len(pool.routers),
            sum(1 for item in pool.status() if item["last_error"]),
        ))
        return 0

    router = pool.get(args.probe)
    if router is None:
        print("nie ma routera %r w konfiguracji" % args.probe)
        return 2
    try:
        clients = router.read_clients()
    except Exception as exc:
        print("%s: BLAD %s: %s" % (args.probe, type(exc).__name__, exc))
        return 1
    print("%s: ok, %d sesji" % (args.probe, len(clients)))
    for ip in list(sorted(clients))[:3]:
        client = clients[ip]
        print("  %s %s band=%s sid=%s" % (
            ip, client.username, client.band, client.session_id
        ))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())