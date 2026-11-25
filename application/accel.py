"""Soft-routery accel-ppp: klient telnet + router w modelu MPAGR.

v23:
  * uptime accel "58.12:41:32" (= 58 dni 12:41:32) -> sekundy; obsluguje tez
    "12:41:32", "1d 02:03:04", "3600"
  * liczniki z pol *-raw: rx-bytes-raw / tx-bytes-raw (fallback: rx-bytes,
    tx-bytes, rx_bytes, tx_bytes)
  * port CLI domyslnie 55200 (+ fallback 2001), brak logowania tolerowany
  * poll_interval / due(): routery w trybie monitor moga byc odpytywane rzadziej
  * parser "show sessions" po naglowku LUB pozycyjnie

CLI: python3 -m application.accel --probe HOST [--dump] [--port 55200]
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import socket
import sys
import time

from .client import ClientPPPoE
from .logger import Logger

IAC = 0xFF
DEFAULT_PORTS = (55200, 2001)
PROMPT_RE = re.compile(r"(?m)^[^\s>#]*[>#]\s*$")
LOGIN_RE = re.compile(r"(?i)(username|login)\s*:\s*$")
PASSWORD_RE = re.compile(r"(?i)password\s*:\s*$")
CONFIRM_RE = re.compile(r"(?i)\[y/n\]|\(y/n\)|\(yes/no\)|are you sure|continue\?|"
                        r"proceed\?|confirm")

# Lista pol dla 'accel-cmd show sessions <fields>' - mniejszy ruch niz pelne
# "show sessions", a zawiera inbound-if (glowny interfejs, np. vlan1426).
SESSION_FIELDS = ("ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,"
                  "rate-limit,state,rx-bytes-raw,tx-bytes-raw,"
                  "rx-pkts,tx-pkts,uptime")

FIELD_ALIASES = {
    "ifname": "ifname", "interface": "ifname", "if": "ifname", "intf": "ifname",
    "username": "username", "user": "username", "login": "username", "name": "username",
    "calling-sid": "mac", "calling_sid": "mac", "callingstationid": "mac",
    "calling-station-id": "mac", "calling_id": "mac", "cid": "mac",
    "ip": "ip", "ip4": "ip", "ipv4": "ip", "framed-ip": "ip", "peer-ip": "peer_ip",
    "framed-ip-address": "ip", "framedipaddress": "ip",
    "ip6": "ip6", "ipv6": "ip6", "ipv6-prefix": "ip6", "ip6-prefix": "ip6",
    "framed-ipv6-prefix": "ip6", "framedipv6prefix": "ip6", "pd": "ip6_dp",
    "ip6-dp": "ip6_dp", "ip6_dp": "ip6_dp", "ipv6-dp": "ip6_dp", "ip6dp": "ip6_dp",
    "delegated-ipv6-prefix": "ip6_dp", "delegatedipv6prefix": "ip6_dp",
    "rate-limit": "band", "rate_limit": "band", "rate": "band",
    "state": "state", "uptime": "uptime", "type": "type", "sid": "sid",
    # liczniki: surowe maja priorytet
    "rx-bytes-raw": "rx_bytes_raw", "tx-bytes-raw": "tx_bytes_raw",
    "rx_bytes_raw": "rx_bytes_raw", "tx_bytes_raw": "tx_bytes_raw",
    "rx-octets-raw": "rx_bytes_raw", "tx-octets-raw": "tx_bytes_raw",
    "rx-bytes": "rx_bytes", "tx-bytes": "tx_bytes", "rx_bytes": "rx_bytes",
    "tx_bytes": "tx_bytes",
    "inbound-if": "inbound_if", "inbound_if": "inbound_if",
    "main-if": "inbound_if",
    "rx-pkts": "rx_pkts", "tx-pkts": "tx_pkts", "rx_packets": "rx_pkts",
    "tx_packets": "tx_pkts", "comp": "comp",
}


# ------------------------------------------------------------------ pomoc
class AccelError(Exception):
    pass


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


def norm6(value):
    """'2001:db8::1/64' -> '2001:db8::/64' (zawsze postac sieci)."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("", "-", "::", "none", "0", "n/a"):
        return None
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        pass
    try:
        return str(ipaddress.ip_network(text + "/128", strict=False))
    except ValueError:
        return None


def norm4(value):
    if value is None:
        return None
    text = str(value).strip().split("/")[0]
    if text in ("", "-", "0.0.0.0", "n/a"):
        return None
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


def parse_rate(value):
    numbers = re.findall(r"\d+", str(value or ""))
    if len(numbers) >= 2:
        return "%s/%s" % (numbers[0], numbers[1])
    if len(numbers) == 1:
        return "%s/%s" % (numbers[0], numbers[0])
    return None


def parse_uptime(value):
    """accel: '58.12:41:32' = 58 dni 12h 41m 32s -> sekundy.

    Obslugiwane warianty: '58.12:41:32', '12:41:32', '1d 02:03:04', '3600',
    '1 day, 2:03:04', '00:01:11'.
    """
    text = str(value or "").strip()
    if not text or text in ("-", "n/a", "unknown"):
        return None

    # 58.12:41:32  (DD.HH:MM:SS)
    match = re.match(r"^(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})$", text)
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    # 1 day, 02:03:04 / 1d 02:03:04
    match = re.match(r"^(\d+)\s*d(?:ay)?s?[, ]\s*(\d{1,2}):(\d{1,2}):(\d{1,2})$",
                     text, re.I)
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    # HH:MM:SS (godziny moga przekraczac 24)
    match = re.match(r"^(\d{1,4}):(\d{1,2}):(\d{1,2})$", text)
    if match:
        hours, minutes, seconds = (int(x) for x in match.groups())
        return hours * 3600 + minutes * 60 + seconds

    # MM:SS
    match = re.match(r"^(\d{1,4}):(\d{1,2})$", text)
    if match:
        minutes, seconds = (int(x) for x in match.groups())
        return minutes * 60 + seconds

    # czyste sekundy
    match = re.match(r"^(\d+)$", text)
    if match:
        return int(match.group(1))
    return None


def _number(value):
    """'12345678' / '12 345' / '1.2G' -> int (0 gdy brak)."""
    text = str(value or "").replace(" ", "")
    match = re.search(r"\d+", text)
    return int(match.group()) if match else 0


def _raw_counter(row, raw_key, plain_key):
    """Czyta licznik raw z aliasami myślnik/podkreślenie i różną wielkością liter."""
    row = row or {}

    def canonical(name):
        return str(name).strip().lower().replace("-", "_").replace(" ", "_")

    values = {}
    for key, value in row.items():
        values.setdefault(canonical(key), value)

    raw_value = values.get(canonical(raw_key))
    plain_value = values.get(canonical(plain_key))

    for value in (raw_value, plain_value):
        if value is None:
            continue

        text = str(value).strip().replace(" ", "")
        if text.lower() in ("", "-", "none", "n/a", "null"):
            continue

        # Typowe wartości liczników: 1234567, 1,234,567 lub 0x...
        try:
            return int(text, 0)
        except ValueError:
            pass

        # Fallback dla wartości z opisem/jednostką.
        match = re.search(r"\d+", text)
        if match:
            return int(match.group())

    return 0
# ------------------------------------------------------------------ parser
def parse_sessions(text):
    """Parsuje 'show sessions' — zachowuje PUSTE komorki (ip6/ip6-dp)."""
    rows = []
    header = None

    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if "|" not in line:
            continue

        # WAZNE: nie usuwamy pustych komorek — inaczej wiersze bez IPv6
        # przesuwaja kolumny (mac zamiast ip) i sesja jest gubiona.
        cells = [c.strip() for c in line.split("|")]
        while cells and cells[0] == "":
            cells.pop(0)
        while cells and cells[-1] == "":
            cells.pop()
        if not cells:
            continue

        lowered = [c.lower() for c in cells]
        if "ifname" in lowered and "username" in lowered:
            header = [FIELD_ALIASES.get(c, c) for c in lowered]
            continue
        if header and len(cells) == len(header):
            rows.append(dict(zip(header, cells)))
            continue
        parsed = _parse_positional(cells)
        if parsed:
            rows.append(parsed)
    return rows


def _parse_positional(cells):
    count = len(cells)
    if not cells:
        return None
    if not cells[0].lower().startswith(("ppp", "ipoe", "if", "tun", "l2tp")):
        return None
    if count >= 13:
        keys = ["ifname", "username", "mac", "ip", "ip6", "ip6_dp", "band", "state",
                "rx_bytes_raw", "tx_bytes_raw", "rx_pkts", "tx_pkts", "uptime"]
    elif count == 12:
        keys = ["ifname", "username", "mac", "ip", "ip6", "ip6_dp", "band", "state",
                "rx_bytes_raw", "tx_bytes_raw", "rx_pkts", "uptime"]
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
        self.host = host
        self._no_inbound_if = False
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

    def _log(self, level, text):
        if self.logger:
            self.logger.display(level, "%s %s" % (self.name, text), "ACCEL")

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
        raise AccelError("%s:%s brak odpowiedzi (%ss)" % (self.host, self.port, timeout))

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

    SESSION_FIELDS = ("ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,"
                      "rate-limit,state,rx-bytes-raw,tx-bytes-raw,"
                      "rx-pkts,tx-pkts,uptime")

    def show_sessions(self, verbose=False, fields=None):
        """Preferuje liste pol (zawiera inbound-if).

        Niektore wersje accel-ppp nie znaja 'inbound-if' - wtedy cofa sie
        do domyslnego 'show sessions' i zapamietuje to w _no_inbound_if.
        """
        if verbose:
            return self.command("show sessions -v")
        if self._no_inbound_if:
            return self.command("show sessions")
        out = self.command("show sessions " + (fields or SESSION_FIELDS))
        if "inbound-if" not in (out or "").lower():
            self._no_inbound_if = True
            return self.command("show sessions")
        return out


    def show_stat(self):
        return self.command("show stat")

    def terminate(self, value, kind="ifname"):
        command = ("terminate username %s" % value if kind == "username"
                   else "terminate if %s" % value)
        output = self.command(command)
        lowered = (output or "").lower()
        bad = ("denied" in lowered or "error" in lowered or "not found" in lowered
               or "no such" in lowered)
        return (not bad), output

    def shutdown_soft(self, delay=None):
        return self.command("shutdown soft" + (" %s" % delay if delay else ""))

    def shutdown_cancel(self):
        return self.command("shutdown cancel")


# ------------------------------------------------------------------ router
class AccelRouter:
    """Soft-router accel-ppp w modelu MPAGR (interfejs jak Router huawei)."""

    kind = "accel"

    def __init__(self, name, cfg, logger=None):
        self.name = name
        self.cfg = cfg or {}
        self.logger = logger or Logger()

        # --- numer: jawne cfg.number -> cyfry z nazwy (agr30 -> 30)
        number = self.cfg.get("number")
        if number in (None, ""):
            match = re.search(r"(\d+)\s*$", str(name or ""))
            number = int(match.group(1)) if match else None
        else:
            try:
                number = int(number)
            except (TypeError, ValueError):
                number = None

        # --- host: jawne cfg.host -> cfg.host_template -> domyslny 172.31.8.%s
        template = (self.cfg.get("host_template")
                    or self.cfg.get("template") or "").strip()
        if not template:
            template = "172.31.8.%s"

        host = str(self.cfg.get("host") or "").strip()
        if not host and number is not None:
            try:
                host = template % int(number)
            except (TypeError, ValueError):
                host = ""

        self.host = host
        self.number = number
        self.host_template = template

        ports = self.cfg.get("ports")
        self.ports = [int(p) for p in ports] if ports else list(DEFAULT_PORTS)
        port = self.cfg.get("port")
        if port:
            try:
                self.ports = [int(port)] + [p for p in self.ports
                                            if p != int(port)]
            except (TypeError, ValueError):
                pass
        self.port = self.ports[0]

        self.username = self.cfg.get("username") or None
        self.password = self.cfg.get("password") or None
        self.timeout = float(self.cfg.get("timeout", 10))
        self.command_timeout = float(self.cfg.get("command_timeout", 60))
        self.group = str(self.cfg.get("group") or "default").lower()
        self.mode = str(self.cfg.get("mode") or "monitor").lower()
        self.terminate_prefer = str(self.cfg.get("terminate_prefer") or "ifname")
        self.max_batch = int(self.cfg.get("max_batch", 5000))
        self.raw_exclude = set(self.cfg.get("raw_exclude") or ())
        self.poll_interval = int(self.cfg.get("poll_interval") or 0)

        self.last_poll = 0.0
        self.last_ok = None
        self.last_error = None
        self.last_source = None
        self.config_error = None

        if not self.host:
            self.config_error = ('brak host: ustaw cfg.host albo cfg.number '
                                 'przy accel.host_template (teraz: %r)'
                                 % (template,))
            self.mode = "monitor"
            if self.logger is not None:
                self.logger.display("e1", "%s: %s" % (name, self.config_error),
                                    "ROUTER")
        elif self.logger is not None:
            self.logger.display("2v", "%s: accel -> %s:%s (%s)"
                                % (name, self.host, self.port,
                                   "telnet"), "ROUTER")

    # -------------------------------------------------------------- dostep
    @property
    def fetch_mode(self):
        return "telnet"

    @property
    def enforce(self):
        return self.mode != "monitor"

    def due(self, now=None):
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def __repr__(self):
        return "<AccelRouter %s %s:%s %s/%s>" % (self.name, self.host or "-",
                                                 self.port, self.group, self.mode)

    def client(self):
        if not self.host:
            raise AccelError("%s: pusty host accel (%s)"
                             % (self.name, self.config_error or "brak konfiguracji"))
        return AccelClient(self.host, None, self.ports, self.username,
                           self.password, self.timeout, self.command_timeout,
                           self.logger, self.name)

    # ------------------------------------------------ odczyt
    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        if self.config_error:
            raise RuntimeError("%s: %s" % (self.name, self.config_error))

        ip6_network = ip6_network or norm6
        try:
            with self.client() as accel:
                if accel.port not in (None, self.port):
                    self.port = accel.port
                rows = parse_sessions(accel.show_sessions())
        except AccelError as exc:
            self.last_error = str(exc)
            self.logger.display("err", "%s" % exc, self.name)
            raise

        clients = {}
        for row in rows:
            state = str(row.get("state") or "").lower()
            if state and state not in ("active", "established", "up"):
                continue
            ip = norm4(row.get("ip"))
            if not ip:
                continue

            tmp = client_cls()
            tmp.iface = str(row.get("ifname") or "").lower()
            tmp.username = str(row.get("username") or "").lower()
            tmp.pppoe_ip = ip
            tmp.mac = str(row.get("mac") or "").lower()
            tmp.pppoe_ip6 = ip6_network(row.get("ip6"))
            tmp.pppoe_ip6_dp = ip6_network(row.get("ip6_dp"))
            tmp.band = parse_rate(row.get("band"))
            tmp.state = state or "active"
            tmp.started = tmp.band != "64/64"
            tmp.rx_bytes = _raw_counter(row, "rx_bytes_raw", "rx_bytes")
            tmp.tx_bytes = _raw_counter(row, "tx_bytes_raw", "tx_bytes")
            tmp.rx_pkts = _number(row.get("rx_pkts"))
            tmp.tx_pkts = _number(row.get("tx_pkts"))
            tmp.uptime = parse_uptime(row.get("uptime"))
            tmp.router = self.name
            tmp.router_kind = self.kind
            tmp.router_group = self.group
            tmp.router_mode = self.mode
            tmp.src = self.name

            raw = dict(row)
            raw["_router"] = self.name
            raw["_port"] = self.port
            raw["_uptime_seconds"] = tmp.uptime
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = {k: v for k, v in raw.items()
                       if k not in self.raw_exclude}
            tmp.collected_at = time.time()

            clients[tmp.pppoe_ip] = tmp

        self.last_ok = time.time()
        self.last_poll = time.time()
        self.last_error = None
        self.last_source = "telnet"
        return clients

    # ------------------------------------------------ status
    def status(self):
        return {"name": self.name, "host": self.host, "port": self.port,
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.enforce,
                "fetch_mode": "telnet",
                "alive": self.last_error is None and self.last_ok is not None,
                "last_ok": self.last_ok, "last_error": self.last_error,
                "last_source": self.last_source,
                "config_error": self.config_error,
                "poll_interval": self.poll_interval,
                "last_poll": self.last_poll}

    def close(self):
        return None
    def __repr__(self):
        return "<AccelRouter %s %s:%s %s/%s>" % (self.name, self.host, self.port,
                                                 self.group, self.mode)
    def terminate_batch(self, sessions, reason=""):
        sessions = list(sessions or [])[: self.max_batch]
        results = []
        if not self.enforce:
            for session in sessions:
                results.append(self._result(session, "reported", method="telnet",
                                            reason="monitor: nie wyslano terminate"))
            self.logger.display("e3", "tryb monitor - pomijam terminate (%d sesji)"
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
        sessions = [{"username": c.username, "iface": c.iface, "pppoe_ip": c.pppoe_ip}
                    for c in clients.values()]
        results = self.terminate_batch(sessions, reason=reason)
        return {"status": "ok", "router": self.name, "count": len(results),
                "results": results}

    def cut_access_user(self, username, command=None):
        results = self.terminate_batch([{"username": username}], reason="cut")
        return results[0] if results else {"status": "error", "error": "brak sesji"}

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
    print("   banner: %s" % (client.banner.splitlines()[0] if client.banner else "-"))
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
        print("   przyklad: ifname=%r user=%r ip=%r ip6=%r ip6_dp=%r band=%r"
              % (sample.get("ifname"), sample.get("username"), sample.get("ip"),
                 norm6(sample.get("ip6")), norm6(sample.get("ip6_dp")),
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