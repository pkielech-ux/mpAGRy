"""application/accel.py

Soft-routery accel-ppp: klient telnet + router w modelu MPAGR.

Poprawki (v32):
  * parse_sessions(): puste komorki (ip6 / ip6-dp / rate-limit) NIE przesuwaja
    kolumn - sesja z samym IPv4 jest poprawnie importowana.
  * licznik "telnet: N sesji, M pominietych (bez IPv4)"
  * inbound_if (vlanXXXX) zapisywany w modelu -> statystyki per interfejs
  * "Address cannot be empty": host z host/host_template/number/nazwy (agr30),
    brak hosta = czytelny blad per router, pula dziala dalej
  * fetch_mode / fetch_source = "telnet" (widoczne w statusie)
  * uptime "58.12:41:32" -> sekundy; liczniki z *-raw

CLI:
  python3 -m application.accel --probe 172.31.8.30 [--dump]
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import socket
import sys
import time

from .client import ClientPPPoE, normalize_ip6_prefix, normalize_ip4
from .logger import Logger

IAC = 0xFF
DEFAULT_PORTS = (55200, 2001)
PROMPT_RE = re.compile(r"(?m)^[^\s>#]*[>#]\s*$")
LOGIN_RE = re.compile(r"(?i)(username|login)\s*:\s*$")
PASSWORD_RE = re.compile(r"(?i)password\s*:\s*$")
CONFIRM_RE = re.compile(
    r"(?i)\[y/n\]|\(y/n\)|\(yes/no\)|are you sure|continue\?|proceed\?|confirm")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

FIELD_ALIASES = {
    "ifname": "ifname", "interface": "ifname", "if": "ifname", "intf": "ifname",
    "inbound-if": "inbound_if", "inbound_if": "inbound_if", "in-if": "inbound_if",
    "username": "username", "user": "username", "login": "username",
    "name": "username",
    "calling-sid": "mac", "calling_sid": "mac", "callingstationid": "mac",
    "calling-station-id": "mac", "calling_id": "mac", "cid": "mac",
    "ip": "ip", "ip4": "ip", "ipv4": "ip", "framed-ip": "ip",
    "framed-ip-address": "ip", "framedipaddress": "ip",
    "ip6": "ip6", "ipv6": "ip6", "ipv6-prefix": "ip6", "ip6-prefix": "ip6",
    "framed-ipv6-prefix": "ip6", "framedipv6prefix": "ip6",
    "pd": "ip6_dp", "ip6-dp": "ip6_dp", "ip6_dp": "ip6_dp", "ipv6-dp": "ip6_dp",
    "ip6dp": "ip6_dp", "delegated-ipv6-prefix": "ip6_dp",
    "delegatedipv6prefix": "ip6_dp",
    "rate-limit": "band", "rate_limit": "band", "rate": "band",
    "state": "state", "uptime": "uptime", "type": "type", "sid": "sid",
    "rx-bytes-raw": "rx_bytes_raw", "tx-bytes-raw": "tx_bytes_raw",
    "rx_bytes_raw": "rx_bytes_raw", "tx_bytes_raw": "tx_bytes_raw",
    "rx-octets-raw": "rx_bytes_raw", "tx-octets-raw": "tx_bytes_raw",
    "rx-bytes": "rx_bytes", "tx-bytes": "tx_bytes", "rx_bytes": "rx_bytes",
    "tx_bytes": "tx_bytes",
    "rx-pkts": "rx_pkts", "tx-pkts": "tx_pkts", "rx_packets": "rx_pkts",
    "tx_packets": "tx_pkts", "comp": "comp",
}


class AccelError(Exception):
    pass


# ------------------------------------------------------------------ pomoc
def strip_telnet(data: bytes) -> bytes:
    out = bytearray()
    index, size = 0, len(data)
    while index < size:
        byte = data[index]
        if byte == IAC and index + 1 < size:
            command = data[index + 1]
            if command == IAC:
                out.append(IAC)
                index += 2
            elif command in (251, 252, 253, 254):
                index += 3
            else:
                index += 2
            continue
        out.append(byte)
        index += 1
    return bytes(out)


def parse_rate(value):
    numbers = re.findall(r"\d+", str(value or ""))
    if len(numbers) >= 2:
        return "%s/%s" % (numbers[0], numbers[1])
    if len(numbers) == 1:
        return "%s/%s" % (numbers[0], numbers[0])
    return None


def parse_uptime(value):
    """accel: '58.12:41:32' = 58 dni 12:41:32 -> sekundy."""
    text = str(value or "").strip()
    if not text or text in ("-", "n/a", "unknown"):
        return None

    match = re.match(r"^(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})$", text)
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.match(r"^(\d+)\s*d(?:ay)?s?[, ]\s*(\d{1,2}):(\d{1,2}):(\d{1,2})$",
                     text, re.I)
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.match(r"^(\d{1,4}):(\d{1,2}):(\d{1,2})$", text)
    if match:
        hours, minutes, seconds = (int(x) for x in match.groups())
        return hours * 3600 + minutes * 60 + seconds

    match = re.match(r"^(\d{1,4}):(\d{1,2})$", text)
    if match:
        minutes, seconds = (int(x) for x in match.groups())
        return minutes * 60 + seconds

    match = re.match(r"^(\d+)$", text)
    return int(match.group(1)) if match else None


def _number(value):
    text = str(value or "").replace(" ", "")
    match = re.search(r"\d+", text)
    return int(match.group()) if match else 0


def _raw_counter(row, raw_key, plain_key):
    row = row or {}

    def canonical(name):
        return str(name).strip().lower().replace("-", "_").replace(" ", "_")

    values = {}
    for key, value in row.items():
        values.setdefault(canonical(key), value)

    for key in (raw_key, plain_key):
        value = values.get(canonical(key))
        if value is None:
            continue
        text = str(value).strip().replace(" ", "")
        if text.lower() in ("", "-", "none", "n/a", "null"):
            continue
        try:
            return int(text, 0)
        except ValueError:
            pass
        match = re.search(r"\d+", text)
        if match:
            return int(match.group())
    return 0


# ------------------------------------------------------------------ parser (v32)
def _split_row(line):
    """Dzieli wiersz tabeli accel zachowujac PUSTE komorki (kluczowe!).

    ' ppp1 | user | mac | 10.0.0.1 |  |  | 512/512 | active |'
        -> ['ppp1', 'user', 'mac', '10.0.0.1', '', '', '512/512', 'active']
    Wczesniejsze filtrowanie pustych komorek przesuwalo kolumny i sesje
    bez IPv6 trafialy do zlych pol albo wypadaly z importu.
    """
    parts = [cell.strip() for cell in str(line).split("|")]
    if parts and parts[0] == "":
        parts = parts[1:]
    if parts and parts[-1] == "":
        parts = parts[:-1]
    return parts


def parse_sessions(text):
    rows, header = [], None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if "|" not in line:
            continue
        cells = _split_row(line)
        if not cells:
            continue
        lowered = [cell.lower() for cell in cells]
        if "ifname" in lowered and ("username" in lowered or "user" in lowered):
            header = [FIELD_ALIASES.get(cell, cell) for cell in lowered]
            continue
        if header:
            if len(cells) == len(header):
                rows.append(dict(zip(header, cells)))
            else:
                parsed = _parse_positional(cells)
                if parsed:
                    rows.append(parsed)
            continue
        parsed = _parse_positional(cells)
        if parsed:
            rows.append(parsed)
    return rows


def _parse_positional(cells):
    """Fallback dla wydruku bez naglowka (stare accel-ppp)."""
    if not cells:
        return None
    if not cells[0].lower().startswith(("ppp", "ipoe", "if", "tun", "l2tp")):
        return None
    count = len(cells)
    if count >= 14:
        keys = ["ifname", "inbound_if", "username", "mac", "ip", "ip6", "ip6_dp",
                "band", "state", "rx_bytes_raw", "tx_bytes_raw", "rx_pkts",
                "tx_pkts", "uptime"]
    elif count == 13:
        keys = ["ifname", "username", "mac", "ip", "ip6", "ip6_dp", "band",
                "state", "rx_bytes_raw", "tx_bytes_raw", "rx_pkts", "tx_pkts",
                "uptime"]
    elif count == 12:
        keys = ["ifname", "username", "mac", "ip", "ip6", "ip6_dp", "band",
                "state", "rx_bytes_raw", "tx_bytes_raw", "rx_pkts", "uptime"]
    elif count == 11:
        keys = ["ifname", "username", "ip", "ip6", "ip6_dp", "band", "state",
                "rx_bytes_raw", "tx_bytes_raw", "rx_pkts", "uptime"]
    elif count == 10:
        keys = ["ifname", "username", "ip", "ip6", "ip6_dp", "band", "state",
                "rx_bytes_raw", "tx_bytes_raw", "uptime"]
    elif count == 9:
        keys = ["ifname", "username", "ip", "band", "state", "rx_bytes_raw",
                "tx_bytes_raw", "rx_pkts", "uptime"]
    elif count == 8:
        keys = ["ifname", "username", "ip", "band", "state", "rx_bytes_raw",
                "tx_bytes_raw", "uptime"]
    else:
        keys = ["ifname", "username", "ip", "band", "uptime"][:count]
    return dict(zip(keys, cells))


# ------------------------------------------------------------------ klient
class AccelClient:
    def __init__(self, host, port=None, ports=None, username=None, password=None,
                 timeout=10.0, command_timeout=60.0, logger=None, name="accel"):
        if not host:
            raise AccelError("%s: brak adresu host (telnet)" % name)
        self.host = str(host).split(":")[0]
        candidates = []
        if ports:
            candidates.extend(int(p) for p in ports)
        if port:
            candidates.insert(0, int(port))
        if not candidates:
            candidates = list(DEFAULT_PORTS)
        self.ports = list(dict.fromkeys(candidates))
        self.port = self.ports[0]
        self.username = username or None
        self.password = password or None
        self.timeout = float(timeout)
        self.command_timeout = float(command_timeout)
        self.logger = logger
        self.name = name
        self._sock = None
        self.commands = 0
        self.banner = ""
        self.prompt = ""

    def connect(self):
        errors = []
        for port in self.ports:
            try:
                sock = socket.create_connection((self.host, int(port)),
                                                timeout=self.timeout)
            except OSError as exc:
                errors.append("%s:%s %s" % (self.host, port, exc))
                continue
            self._sock = sock
            self.port = int(port)
            try:
                sock.settimeout(self.timeout)
                banner = self._read(self.timeout)
            except AccelError as exc:
                errors.append("%s:%s %s" % (self.host, port, exc))
                self.close()
                continue
            self.banner = (banner or "").strip()
            self.prompt = self._last_prompt(self.banner)
            if LOGIN_RE.search(banner or ""):
                self._send(self.username or "")
                step = self._read(self.timeout)
                if PASSWORD_RE.search(step or ""):
                    self._send(self.password or "")
                    step = self._read(self.timeout)
                self.banner += "\n" + (step or "").strip()
            return self
        raise AccelError("brak polaczenia: " + "; ".join(errors or ["?"]))

    @staticmethod
    def _last_prompt(text):
        lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
        for line in reversed(lines):
            if PROMPT_RE.match(line + "\n"):
                return line
        return ""

    def close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def _send(self, line):
        try:
            self._sock.sendall((line + "\r\n").encode("utf-8", "replace"))
        except OSError as exc:
            raise AccelError("wysylka: %s" % exc)

    def _read(self, timeout, idle=0.30):
        deadline = time.time() + float(timeout)
        buffer = b""
        last = time.time()
        try:
            self._sock.settimeout(0.2)
        except OSError:
            raise AccelError("gniazdo zamkniete")
        while time.time() < deadline:
            try:
                chunk = self._sock.recv(65535)
            except socket.timeout:
                chunk = b""
            except OSError as exc:
                raise AccelError("odbior: %s" % exc)
            if chunk:
                buffer += strip_telnet(chunk)
                last = time.time()
                text = buffer.decode("utf-8", "replace")
                if PROMPT_RE.search(text.rstrip() + "\n"):
                    return text
            elif buffer and (time.time() - last) >= idle:
                return buffer.decode("utf-8", "replace")
        if buffer:
            return buffer.decode("utf-8", "replace")
        raise AccelError("%s:%s brak odpowiedzi (%ss)"
                         % (self.host, self.port, timeout))

    @staticmethod
    def _strip_echo(text, line):
        lines = (text or "").splitlines()
        if lines and line.strip() and line.strip() in lines[0]:
            lines = lines[1:]
        while lines and not lines[-1].strip():
            lines.pop()
        if lines and PROMPT_RE.match(lines[-1].strip() + "\n"):
            lines = lines[:-1]
        return "\n".join(lines)

    def command(self, line, confirm=True, timeout=None):
        if self._sock is None:
            raise AccelError("brak polaczenia (connect())")
        self._send(line)
        self.commands += 1
        raw = self._read(timeout or self.command_timeout)
        if confirm and CONFIRM_RE.search(raw or ""):
            self._send("y")
            raw += self._read(timeout or self.command_timeout)
        return self._strip_echo(raw, line)

    def show_sessions(self, verbose=False):
        return self.command("show sessions" + (" -v" if verbose else ""))

    def show_stat(self):
        return self.command("show stat")

    def terminate(self, value, kind="ifname"):
        command = ("terminate username %s" % value if kind == "username"
                   else "terminate if %s" % value)
        output = self.command(command)
        lowered = (output or "").lower()
        bad = ("denied" in lowered or "error" in lowered
               or "not found" in lowered or "no such" in lowered)
        return (not bad), output

    def shutdown_soft(self, delay=None):
        return self.command("shutdown soft" + (" %s" % delay if delay else ""))

    def shutdown_cancel(self):
        return self.command("shutdown cancel")


# ------------------------------------------------------------------ router
class AccelRouter:
    """Soft-router accel-ppp (interfejs jak Router huawei)."""

    kind = "accel"

    def __init__(self, name, cfg, logger=None):
        self.name = name
        self.cfg = cfg or {}
        self.logger = logger or Logger()
        self.raw_exclude = set(self.cfg.get("raw_exclude") or ())

        host = self.cfg.get("host") or self.cfg.get("address")
        number = self.cfg.get("number")
        shared = self.cfg.get("_shared") or {}
        template = (self.cfg.get("host_template")
                    or shared.get("host_template") or "172.31.8.%s")
        if not host and number is not None:
            host = template % number
        if not host:
            match = re.search(r"(\d+)\s*$", str(name))
            if match:
                host = template % match.group(1)
                number = int(match.group(1))
        if not host:
            self.logger.display(
                "err", "accel %s: brak host/host_template/number w konfiguracji"
                % name, name)
        self.host = str(host).split(":")[0] if host else ""
        self.number = number
        self.host_template = template

        ports = self.cfg.get("ports") or shared.get("ports")
        self.ports = [int(p) for p in ports] if ports else list(DEFAULT_PORTS)
        port = self.cfg.get("port") or shared.get("port")
        if port:
            self.ports = [int(port)] + [p for p in self.ports if p != int(port)]
        self.port = self.ports[0]

        self.username = self.cfg.get("username") or shared.get("username")
        self.password = self.cfg.get("password") or shared.get("password")
        self.timeout = float(self.cfg.get("timeout")
                             or shared.get("timeout") or 10)
        self.command_timeout = float(self.cfg.get("command_timeout")
                                     or shared.get("command_timeout") or 60)
        self.group = str(self.cfg.get("group") or "default").lower()
        self.mode = str(self.cfg.get("mode") or "monitor").lower()
        self.terminate_prefer = str(self.cfg.get("terminate_prefer") or "ifname")
        self.max_batch = int(self.cfg.get("max_batch", 5000))
        self.poll_interval = int(self.cfg.get("poll_interval") or 0)
        self.last_poll = 0.0
        self.last_ok = None
        self.last_error = None if self.host else "brak host"
        self.fetch_mode = "telnet"
        self.fetch_source = "telnet"

    @property
    def enforce(self):
        return self.mode != "monitor"

    @property
    def configured(self):
        return bool(self.host)

    def due(self, now=None):
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def __repr__(self):
        return "<AccelRouter %s %s:%s %s/%s>" % (self.name, self.host,
                                                 self.port, self.group,
                                                 self.mode)

    def client(self):
        if not self.host:
            raise AccelError("%s: brak host" % self.name)
        return AccelClient(self.host, None, self.ports, self.username,
                           self.password, self.timeout, self.command_timeout,
                           self.logger, self.name)

    # ------------------------------------------------ odczyt
    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        if not self.host:
            self.last_error = "brak host (accel.host_template/overrides?)"
            raise AccelError(self.last_error)

        try:
            with self.client() as accel:
                if accel.port not in (None, self.port):
                    self.port = accel.port
                raw = accel.show_sessions()
        except AccelError as exc:
            self.last_error = str(exc)
            self.logger.display("err", "%s" % exc, self.name)
            raise

        rows = parse_sessions(raw)
        clients, skipped = {}, 0
        for row in rows:
            state = str(row.get("state") or "").strip().lower()
            if state and state not in ("active", "established", "up", "used"):
                continue
            ip = normalize_ip4(row.get("ip"))
            if not ip:
                skipped += 1
                continue

            tmp = client_cls()
            tmp.iface = str(row.get("ifname") or "").strip().lower()
            tmp.inbound_if = str(row.get("inbound_if") or "").strip().lower() or None
            tmp.username = str(row.get("username") or "").strip().lower()
            tmp.pppoe_ip = ip
            tmp.mac = str(row.get("mac") or "").strip().lower()
            # brak IPv6 jest legalny - sesja ma byc w imporcie
            tmp.pppoe_ip6 = normalize_ip6_prefix(row.get("ip6"))
            tmp.pppoe_ip6_dp = normalize_ip6_prefix(row.get("ip6_dp"))
            tmp.band = parse_rate(row.get("band"))
            tmp.state = state or "active"
            tmp.started = tmp.band != "64/64"
            tmp.rx_bytes = _raw_counter(row, "rx_bytes_raw", "rx_bytes")
            tmp.tx_bytes = _raw_counter(row, "tx_bytes_raw", "tx_bytes")
            tmp.rx_pkts = _number(row.get("rx_pkts"))
            tmp.tx_pkts = _number(row.get("tx_pkts"))
            tmp.uptime = parse_uptime(row.get("uptime"))
            tmp.session_id = str(row.get("sid") or "").strip() or None
            tmp.router = self.name
            tmp.router_kind = self.kind
            tmp.router_group = self.group
            tmp.router_mode = self.mode
            tmp.src = self.kind

            raw_row = dict(row)
            raw_row["_router"] = self.name
            raw_row["_port"] = self.port
            raw_row["_uptime_seconds"] = tmp.uptime
            raw_row["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = {k: v for k, v in raw_row.items()
                       if k not in self.raw_exclude}
            tmp.collected_at = time.time()
            clients[tmp.pppoe_ip] = tmp

        self.logger.display(
            "1v", "telnet: %d sesji, %d pominietych (bez uzytecznego IPv4)"
            % (len(clients), skipped), self.name)

        self.last_ok = time.time()
        self.last_poll = time.time()
        self.last_error = None
        self.fetch_source = "telnet"
        return clients

    # ------------------------------------------------ rozlaczanie
    def terminate_batch(self, sessions, reason=""):
        sessions = list(sessions or [])[: self.max_batch]
        results = []
        if not self.enforce:
            for session in sessions:
                results.append(self._result(session, "reported", method="telnet",
                                            reason="monitor: nie wyslano terminate"))
            self.logger.display("2v", "tryb monitor - pomijam terminate (%d sesji)"
                                % len(sessions), self.name)
            return results
        try:
            with self.client() as accel:
                for session in sessions:
                    iface = str(session.get("iface") or session.get("ifname") or "")
                    username = str(session.get("username") or "")
                    if self.terminate_prefer == "username" or not iface:
                        if not username:
                            results.append(self._result(session, "error",
                                                        error="brak iface i username"))
                            continue
                        ok, output = accel.terminate(username, "username")
                        method = "username"
                    else:
                        ok, output = accel.terminate(iface, "ifname")
                        method = "ifname"
                    results.append(self._result(
                        session, "ok" if ok else "error", method=method,
                        output=(output or "").strip().splitlines()[:4],
                        error=None if ok else (output or "").strip()[:160]))
        except AccelError as exc:
            self.last_error = str(exc)
            for session in sessions:
                results.append(self._result(session, "error", error=str(exc)))
            self.logger.display("err", "terminate: %s" % exc, self.name)
            return results

        ok_count = len([r for r in results if r["status"] == "ok"])
        self.logger.display("p2", "terminate: %d/%d ok (jedno logowanie)"
                            % (ok_count, len(results)), self.name)
        return results

    def _result(self, session, status, method=None, output=None, error=None,
                reason=None):
        return {"login": session.get("username") or "",
                "username": session.get("username") or "",
                "ip": session.get("pppoe_ip") or "",
                "iface": session.get("iface") or session.get("ifname") or "",
                "router": self.name, "router_kind": self.kind,
                "router_group": self.group, "method": method or "telnet",
                "status": status, "output": output, "error": error,
                "reason": reason}

    def terminate_all(self, reason="router-mass"):
        if not self.enforce:
            return {"status": "reported", "router": self.name, "count": 0,
                    "error": "tryb monitor - brak akcji"}
        clients = self.read_clients()
        sessions = [{"username": c.username, "iface": c.iface,
                     "pppoe_ip": c.pppoe_ip} for c in clients.values()]
        results = self.terminate_batch(sessions, reason=reason)
        return {"status": "ok", "router": self.name, "count": len(results),
                "results": results}

    def cut_access_user(self, username, command=None):
        results = self.terminate_batch([{"username": username}], reason="cut")
        return results[0] if results else {"status": "error",
                                           "error": "brak sesji"}

    def status(self):
        return {"name": self.name, "host": self.host, "port": self.port,
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.enforce,
                "fetch_mode": self.fetch_mode,
                "fetch_source": self.fetch_source,
                "alive": self.last_error is None and self.last_ok is not None,
                "last_ok": self.last_ok, "last_error": self.last_error,
                "poll_interval": self.poll_interval,
                "last_poll": self.last_poll}

    def close(self):
        return None


# ------------------------------------------------------------------ CLI
def probe(host, ports=None, username=None, password=None, timeout=10.0,
          dump=False, limit=25, command_timeout=60.0):
    client = AccelClient(host, None, ports, username, password, timeout,
                         command_timeout)
    print("=> %s (porty: %s)" % (host, ", ".join(str(p) for p in client.ports)))
    try:
        client.connect()
    except AccelError as exc:
        print("<= BLAD: %s" % exc)
        return 2
    print("<= port %s | prompt %r" % (client.port, client.prompt))
    try:
        raw = client.show_sessions()
    except AccelError as exc:
        print("<= BLAD show sessions: %s" % exc)
        client.close()
        return 3
    rows = parse_sessions(raw)
    print("   show sessions: %d wierszy (sparsowane)" % len(rows))
    if rows:
        sample = rows[0]
        print("   przyklad: ifname=%r inbound_if=%r user=%r ip=%r ip6=%r "
              "ip6_dp=%r band=%r"
              % (sample.get("ifname"), sample.get("inbound_if"),
                 sample.get("username"), normalize_ip4(sample.get("ip")),
                 normalize_ip6_prefix(sample.get("ip6")),
                 normalize_ip6_prefix(sample.get("ip6_dp")),
                 parse_rate(sample.get("band"))))
        print("   uptime: %r -> %rs | rx_raw=%s tx_raw=%s"
              % (sample.get("uptime"), parse_uptime(sample.get("uptime")),
                 _raw_counter(sample, "rx_bytes_raw", "rx_bytes"),
                 _raw_counter(sample, "tx_bytes_raw", "tx_bytes")))
    if not rows or dump:
        lines = (raw or "(pusto)").splitlines()
        print("\n--- surowe show sessions (pierwsze %d / %d) ---"
              % (min(limit, len(lines)), len(lines)))
        for line in lines[:limit]:
            print("   " + line)
    client.close()
    return 0 if rows else 1


def _main(argv):
    parser = argparse.ArgumentParser(description="accel-ppp: probe / dump")
    parser.add_argument("--probe", metavar="HOST")
    parser.add_argument("--port", action="append", default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--dump", action="store_true")
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args(argv)
    if not args.probe:
        parser.print_help()
        print("\nprzyklad: python3 -m application.accel --probe 172.31.8.30 --dump")
        return 2
    return probe(args.probe, args.port, args.user, args.password, args.timeout,
                 args.dump, args.limit)


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))