"""SSH do Huawei NE8000 + tryby odczytu (bulk / cid / interface / telemetry / auto) + RouterPool."""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
import time

import paramiko

from .accel import AccelRouter
from .client import ClientPPPoE, extract_session_id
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

def normalize_huawei_interface(iface: str) -> str:
    text = str(iface or "").strip()
    if not text:
        return text
    for rx, full_prefix in IFACE_EXPAND_RULES:
        if rx.match(text):
            return rx.sub(full_prefix, text, count=1)
    return text

def _clean(value):
    if value is None:
        return None
    value = SUFFIX_RE.sub("", str(value)).strip()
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


def parse_cid_table(raw: str) -> list[int]:
    """Parsuje 'The used CID table are :' z 'disp access-user'."""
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
    if not joined:
        return []

    cids = set()
    for token in joined.split(","):
        if not token:
            continue
        if "-" in token:
            a, b = token.split("-", 1)
            if a.isdigit() and b.isdigit():
                start, end = int(a), int(b)
                if start <= end:
                    cids.update(range(start, end + 1))
        elif token.isdigit():
            cids.add(int(token))
    return sorted(cids)


def parse_pppoe_brief_cids(raw: str) -> tuple[list[int], list[str], int | None]:
    """Parsuje krótką tabelę 'display access-user user-type pppoe'.

    Zwraca: (lista_aktywnych_CID, lista_unikalnych_interfejsów, total_z_podsumowania).
    Daje dokładną listę sesji PPPoE bez pustych zakresów z 'The used CID table'.
    """
    cids: list[int] = []
    ifaces: list[str] = []
    seen_cids: set[int] = set()
    seen_ifaces: set[str] = set()
    in_table = False
    total_reported: int | None = None

    for line in (raw or "").splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        if ("userid" in low or "cid" in low or "index" in low) and (
            "username" in low or "interface" in low or "ip" in low
        ):
            in_table = True
            continue
        if SEPARATOR_RE.match(s) or PROMPT_LINE_RE.match(s):
            continue
        m_tot = re.match(r"^total\s+(\d+)", low)
        if m_tot:
            total_reported = int(m_tot.group(1))
            if in_table:
                break
            continue
        if low.startswith(("info:", "error:")):
            continue

        # CID stoi zawsze na początku linii wiersza tabeli + co najmniej kilka kolumn
        m = re.match(r"^\s{0,6}(\d+)\s+(\S+)", line)
        if not m:
            continue
        tokens = line.split()
        if not (in_table or ("@" in m.group(2) and len(tokens) >= 4)):
            continue
        if len(tokens) < 4:
            continue

        cid = int(m.group(1))
        if cid not in seen_cids:
            seen_cids.add(cid)
            cids.append(cid)

        for tok in tokens[2:]:
            if IFACE_TOKEN_RE.match(tok):
                if tok not in seen_ifaces:
                    tok2=normalize_huawei_interface(tok)
                    seen_ifaces.add(tok2)
                    ifaces.append(tok2)
                break

    return cids, ifaces, total_reported


class AccessUsers(dict):
    """{user_name: {parametr: wartość}} z 'display access-user ...'."""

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

        # Tryby pobierania: bulk | cid | interface | telemetry | auto
        self.fetch_mode = "bulk"
        self.ssh_fetch_mode = "bulk"
        self.cid_workers = 2
        self.cid_batch_size = 5
        self.cid_batch_timeout = 15.0
        self.cid_log_every = 500
        self.cid_source = "pppoe"      # pppoe | summary
        self.cid_filter_type = "pppoe"
        self.telemetry_store = None

    @classmethod
    def from_config(cls, name, cfg, logger=None, raw_exclude=(),
                    telemetry_store=None, default_fetch_mode="bulk"):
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
            {"command": cfg["terminate_command"]} if cfg.get("terminate_command") else None
        )
        router.raw_exclude = set(raw_exclude or ())
        router.fetch_mode = str(cfg.get("fetch_mode") or default_fetch_mode or "bulk").lower()
        router.ssh_fetch_mode = str(cfg.get("ssh_fetch_mode") or (
            router.fetch_mode if router.fetch_mode in ("cid", "interface", "bulk") else "bulk"
        )).lower()
        router.cid_workers = max(1, int(cfg.get("cid_workers", 2)))
        router.cid_batch_size = max(1, int(cfg.get("cid_batch_size", 5)))
        router.cid_batch_timeout = float(cfg.get("cid_batch_timeout", 15.0))
        router.cid_log_every = max(50, int(cfg.get("cid_log_every", 500)))
        router.cid_source = str(cfg.get("cid_source") or "pppoe").lower()
        router.cid_filter_type = str(cfg.get("cid_filter_type", "pppoe") or "").lower()
        router.telemetry_store = telemetry_store
        return router

    def _clone_worker(self):
        return Router(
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
        banner = self._read_until_prompt(self.timeout)
        m = PROMPT_NAME_RE.search(banner or "")
        self._prompt_name = m.group(1) if m else None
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

    # ------------------------------------------------------------------ niski poziom
    def _prompt_counter_regex(self):
        if self._prompt_name:
            return re.compile(r"(?:^|[\r\n])[<\[]" + re.escape(self._prompt_name) + r"[>\]]")
        return PROMPT_ANY_RE

    def _recv_chunk(self, wait_timeout: float) -> bytes | None:
        self._chan.settimeout(wait_timeout)
        try:
            chunk = self._chan.recv(65535)
        except socket.timeout:
            return None
        if not chunk:
            raise ConnectionError(f"{self.name}: połączenie SSH zamknięte przez urządzenie")
        return chunk

    def _read_until_prompt(self, timeout):
        from .huawei_access import read_until_prompt
        return read_until_prompt(self._chan, timeout, self.logger, self.name)

    def _read_until_n_prompts(self, count: int, timeout: float) -> str:
        buf = ""
        deadline = time.time() + float(timeout)
        prompt_rx = self._prompt_counter_regex()
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"{self.name}: brak {count} promptów w {timeout}s")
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

    def send_commands_batch(self, commands: list[str], timeout=None) -> str:
        if not commands:
            return ""
        if len(commands) == 1:
            return self.send_command(commands[0], timeout=timeout)
        with self._lock:
            self._ensure()
            payload = "\n".join(commands) + "\n"
            self._chan.send(payload)
            return self._read_until_n_prompts(
                len(commands),
                timeout or self.cid_batch_timeout or self.command_timeout,
            )

    # ------------------------------------------------------------------ parsery
    @staticmethod
    def parse_access_users(raw) -> AccessUsers:
        """Parsuje wyjście zarówno z 'verbose' (Basic:), jak i z 'user-id <N>'."""
        sessions = []
        current = None
        owners = None
        section = None

        for line in raw.splitlines():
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
                        key = f"{section}/{key}"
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

    # ------------------------------------------------------------------ pobieranie kawałkami
    def _merge_user(self, target: AccessUsers, name: str, params: dict):
        if self.cid_filter_type:
            atype = (params.get("User access type") or "").strip().lower()
            if atype and self.cid_filter_type not in atype:
                return
        if name in target:
            target.duplicates.setdefault(name, []).append(params)
        else:
            target[name] = params

    def _collect_cids_list(self) -> tuple[list[int], list[str]]:
        """Zwraca (lista_CID, lista_interfejsów) wyłącznie dla aktywnych sesji."""
        if self.cid_source != "summary":
            brief_raw = self.send_command("display access-user user-type pppoe")
            cids, ifaces, total = parse_pppoe_brief_cids(brief_raw)
            if cids:
                self.logger.display(
                    "2v",
                    f"brief PPPoE: {len(cids)} CID, {len(ifaces)} interfejsów (Total={total or len(cids)})",
                    self.name,
                )
                return cids, ifaces

        summary_raw = self.send_command("display access-user")
        cids = parse_cid_table(summary_raw)
        self.logger.display("2v", f"CID table (summary): {len(cids)} ID", self.name)
        return cids, []

    def _run_queue_workers(self, commands: list[str], total_label: str) -> AccessUsers:
        """Wykonuje listę komend na puli 1..N workerów SSH (worker 0 = self)."""
        combined = AccessUsers()
        if not commands:
            return combined

        started = time.time()
        work_q: queue.Queue[list[str]] = queue.Queue()
        batch_size = max(1, self.cid_batch_size)
        for i in range(0, len(commands), batch_size):
            work_q.put(commands[i:i + batch_size])

        lock = threading.Lock()
        done_cmds = 0
        next_log = self.cid_log_every
        active_workers = 0
        errors: list[str] = []

        def run_with_conn(worker_id: int, conn: Router):
            nonlocal done_cmds, next_log, active_workers
            local_batch = batch_size
            try:
                while True:
                    try:
                        batch = work_q.get_nowait()
                    except queue.Empty:
                        break

                    raw_chunks = []
                    if local_batch > 1 and len(batch) > 1:
                        try:
                            raw_chunks.append(
                                conn.send_commands_batch(batch, timeout=self.cid_batch_timeout)
                            )
                        except Exception as exc:
                            self.logger.display(
                                "e3",
                                f"worker#{worker_id} batch={len(batch)} fallback->1 ({exc})",
                                self.name,
                            )
                            local_batch = 1
                            try:
                                conn.close()
                                conn.connect()
                            except Exception as rec_exc:
                                errors.append(f"worker#{worker_id} reconnect: {rec_exc}")
                                break
                            for cmd in batch:
                                raw_chunks.append(conn.send_command(cmd))
                    else:
                        for cmd in batch:
                            raw_chunks.append(conn.send_command(cmd))

                    parsed_list = [self.parse_access_users(chunk) for chunk in raw_chunks]
                    with lock:
                        for parsed in parsed_list:
                            for name, params in parsed.items():
                                self._merge_user(combined, name, params)
                            for name, dups in parsed.duplicates.items():
                                for params in dups:
                                    self._merge_user(combined, name, params)
                        done_cmds += len(batch)
                        if done_cmds >= next_log or done_cmds >= len(commands):
                            elapsed = max(0.1, time.time() - started)
                            rate = done_cmds / elapsed
                            self.logger.display(
                                "2v",
                                f"{total_label}: {done_cmds}/{len(commands)} "
                                f"({done_cmds * 100 // len(commands)}%) | "
                                f"pppoe={len(combined)} | {rate:.1f} cmd/s ({elapsed:.1f}s)",
                                self.name,
                            )
                            next_log += self.cid_log_every
            except Exception as exc:
                with lock:
                    errors.append(f"worker#{worker_id}: {exc}")

        def extra_worker(worker_id: int):
            nonlocal active_workers
            conn = self._clone_worker()
            try:
                conn.connect()
            except Exception as exc:
                self.logger.display(
                    "e1",
                    f"worker#{worker_id} brak połączenia (limit VTY na routerze?): {exc}",
                    self.name,
                )
                return
            with lock:
                active_workers += 1
            try:
                run_with_conn(worker_id, conn)
            finally:
                conn.close()

        self._ensure()
        active_workers = 1
        threads: list[threading.Thread] = []
        extra_count = min(self.cid_workers - 1, max(0, work_q.qsize() - 1))
        for wid in range(1, extra_count + 1):
            th = threading.Thread(
                target=extra_worker, args=(wid,), name=f"{self.name}-w{wid}", daemon=True
            )
            th.start()
            threads.append(th)
            time.sleep(0.15)  # nie zalewa TACACS/AAA jednocześnie

        run_with_conn(0, self)
        for th in threads:
            th.join()

        if len(combined) == 0 and errors:
            raise RuntimeError("; ".join(errors))
        return combined

    def _fetch_cids_chunked(self) -> AccessUsers:
        cids, _ifaces = self._collect_cids_list()
        if not cids:
            return AccessUsers()
        cmds = [f"display access-user user-id {cid}" for cid in cids]
        return self._run_queue_workers(cmds, total_label="CID")

    def _fetch_interfaces_chunked(self) -> AccessUsers:
        cids, ifaces = self._collect_cids_list()
        if not ifaces:
            self.logger.display("e3", "brak listy interfejsów -> przełączam na CID", self.name)
            if not cids:
                return AccessUsers()
            return self._run_queue_workers(
                [f"display access-user user-id {cid}" for cid in cids],
                total_label="CID",
            )
        cmds = [f"display access-user interface {ifc} user-type pppoe verbose nop" for ifc in ifaces]
        cmds=list(set(cmds))
        #print(cmds)
        return self._run_queue_workers(cmds, total_label="IFACE")

    def display_access_users(self, username=None) -> AccessUsers:
        """Pobiera użytkowników PPPoE wg fetch_mode (bulk | cid | interface | telemetry | auto)."""
        mode = self.fetch_mode

        if mode in ("telemetry", "auto") and self.telemetry_store is not None:
            age = self.telemetry_store.age(self.name)
            params = self.telemetry_store.param_list(self.name)
            if params and age is not None:
                result = AccessUsers()
                for item in params:
                    name = (item.get("User name") or "").strip().lower()
                    if not name:
                        continue
                    if username and username.strip().lower() != name:
                        continue
                    if name in result:
                        result.duplicates.setdefault(name, []).append(item)
                    else:
                        result[name] = item
                self.logger.display(
                    "2v", f"telemetria gNMI: {len(result)} sesji (wiek {age}s)",
                    self.name)
                return result
            if mode == "telemetry":
                self.logger.display(
                    "e1", "brak świeżej telemetrii gNMI (bez fallbacku)", self.name)
                return AccessUsers()
            self.logger.display(
                "2v", f"telemetria nieświeża -> fallback SSH ({self.ssh_fetch_mode})",
                self.name)
            mode = self.ssh_fetch_mode

        if username is not None:
            if not SAFE_USERNAME_RE.match(username):
                raise ValueError(f"Niedozwolone znaki w nazwie użytkownika: {username!r}")
            cmd = f"display access-user user-type pppoe username {username} verbose nop"
            return self.parse_access_users(self.send_command(cmd))

        if mode == "cid":
            return self._fetch_cids_chunked()
        if mode == "interface":
            return self._fetch_interfaces_chunked()

        cmd = "display access-user user-type pppoe verbose nop"
        return self.parse_access_users(self.send_command(cmd))

    def to_pppoe_clients(self, users, client_cls=ClientPPPoE, ip6_network=None) -> dict:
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

            raw = {k: v for k, v in params.items() if k not in self.raw_exclude}
            raw["_router"] = self.name
            raw["_iface"] = tmp.iface
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = raw
            tmp.collected_at = time.time()

            tmp.apply_huawei_params(params)
            clients[tmp.pppoe_ip] = tmp
        return clients

    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None) -> dict:
        from .huawei_access import collect_for_router
        clients = collect_for_router(self, None, client_cls, ip6_network)
        self.last_ok = time.time()
        self.last_error = None
        self.last_source = None
        return clients

    TERMINATE_DEFAULT = {
        "enter": ["system-view", "aaa"],
        "command": "cut access-user username {username} all",
        "leave": ["return"],
    }

    def cut_access_user(self, username, terminate=None):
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
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.mode != "monitor", "alive": alive,
                "last_ok": self.last_ok, "last_error": self.last_error}

    def terminate_batch(self, sessions, reason=""):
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
    """Pula routerow: huawei (SSH / telemetry) + soft accel-ppp (telnet)."""

    def __init__(self, config: dict, logger=None, telemetry_store=None):
        self.logger = logger or Logger()
        self.routers = []
        self._last = {}
        cfg = config or {}
        raw_exclude = ((cfg.get("pppoe") or {}).get("raw_exclude") or [])
        default_fetch = ((cfg.get("pppoe") or {}).get("fetch_mode") or "bulk")

        for name, entry in (cfg.get("router") or {}).items():
            entry = dict(entry or {})
            kind = str(entry.get("type") or "huawei").lower()
            if kind == "accel":
                entry.setdefault("mode",
                                 (cfg.get("accel") or {}).get("mode") or "monitor")
                self.routers.append(AccelRouter(name, entry, self.logger))
                continue
            router = Router.from_config(
                name, entry, self.logger, raw_exclude,
                telemetry_store=telemetry_store,
                default_fetch_mode=default_fetch,
            )
            router.app_config = cfg
            router.telemetry_store = getattr(self, "telemetry_store", None)
            router.kind = "huawei"
            router.group = str(entry.get("group") or "default").lower()
            router.mode = str(entry.get("mode") or "enforce").lower()
            router.poll_interval = int(entry.get("poll_interval") or 0)
            self.routers.append(router)

        accel_cfg = cfg.get("accel") or {}
        if accel_cfg.get("enabled", False):
            template = str(accel_cfg.get("host_template")
                           or "172.31.8.%s").strip() or "172.31.8.%s"
            alias = {"agr_knu_list": "knu", "agr_opo_list": "opo",
                     "agr_knu_opo": "opo", "agr_knu": "knu", "agr_opo": "opo"}
            known = {router.name for router in self.routers}

            for group_name, numbers in (accel_cfg.get("groups") or {}).items():
                group = alias.get(str(group_name).lower(), str(group_name).lower())
                for raw_number in (numbers or []):
                    try:
                        number = int(raw_number)
                    except (TypeError, ValueError):
                        self.logger.display("e1", "accel: zly numer %r w grupie %s"
                                            % (raw_number, group_name), "ROUTER")
                        continue

                    name = "agr%s" % number
                    if name in known:
                        continue

                    mode = str(accel_cfg.get("mode") or "monitor").lower()
                    monitor_interval = int(accel_cfg.get("monitor_interval") or 0)

                    try:
                        host = template % number
                    except (TypeError, ValueError):
                        host = ""

                    entry = {
                        "number": number,
                        "host": host,
                        "host_template": template,  # <-- jawne przekazanie
                        "port": int(accel_cfg.get("port", 55200)),
                        "ports": accel_cfg.get("ports"),
                        "username": accel_cfg.get("username"),
                        "password": accel_cfg.get("password"),
                        "timeout": accel_cfg.get("timeout", 10),
                        "command_timeout": accel_cfg.get("command_timeout", 60),
                        "terminate_prefer": accel_cfg.get("terminate_prefer",
                                                          "ifname"),
                        "raw_exclude": raw_exclude,
                        "group": group,
                        "mode": mode,
                        "poll_interval": (monitor_interval
                                          if mode == "monitor" else 0),
                    }

                    # overrides moga nadpisac host - jesli nadpisza pustym,
                    # wracamy do template (nigdy pusty host)
                    overrides = (accel_cfg.get("overrides") or {}).get(name) or {}
                    entry.update(overrides)

                    if not str(entry.get("host") or "").strip():
                        try:
                            entry["host"] = template % number
                        except (TypeError, ValueError):
                            entry["host"] = ""

                    router = AccelRouter(name, entry, self.logger)
                    self.routers.append(router)
                    known.add(name)

                    self.logger.display(
                        "2v", "accel %s -> %s:%s [%s/%s]"
                              % (name, router.host or "BRAK HOSTA", router.port,
                                 router.group, router.mode), "ROUTER")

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

    def collect(self, client_cls=ClientPPPoE, ip6_network=None, only=None,
                force=False):
        """Sesje ze wszystkich routerow; bledy per router, nie globalnie."""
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

                src = getattr(router, "last_source", None) or "-"
                self.logger.display(
                    "2v", "%s sesji PPPoE [%s/%s/%s -> %s]"
                    % (len(part), getattr(router, "group", "-"),
                       getattr(router, "mode", "-"),
                       getattr(router, "fetch_mode", "-"), src),
                    router.name)
            except Exception as exc:
                router.last_error = str(exc)
                clients.update(self._last.get(router.name) or {})

                if getattr(router, "config_error", None):
                    # zla konfiguracja (np. accel bez host) - nie blokuje akcji
                    skipped.append(router.name)
                    self.logger.display("e1", "konfiguracja: %s" % exc,
                                        router.name)
                else:
                    failed.append(router.name)
                    self.logger.display("err", "odczyt sesji: %s" % exc,
                                        router.name)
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
                "fetch_mode": info.get("fetch_mode", getattr(router, "fetch_mode", "bulk")),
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