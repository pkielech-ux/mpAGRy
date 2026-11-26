"""Soft-routery accel-ppp: klient telnet + router w modelu MPAGR.

Poprawki v2:
  * parse_sessions NIE wyrzuca pustych komorek - sesje bez IPv6 / bez PD
    (puste 'ip6' i 'ip6-dp') maja teraz wlasciwe kolumny; wczesniej wiersz
    mial 12 zamiast 14 komorek i wszystko przesuwalo sie o 1-2 pola,
  * norm6 przyjmuje wylacznie wartosci z ':' (IPv4 nigdy nie trafi do ip6),
  * norm4 odrzuca MAC-i ('aa:bb:..') i adresy nieuzywalne (0.0.0.0,
    255.255.255.255),
  * 'inbound-if' (vlanXXX) -> client.parent_iface (statystyki per VLAN),
    'ifname' (pppXXX) -> client.iface,
  * ND i PD czytane NIEZALEZNIE (klient moze miec tylko PD bez ND),
  * zabezpieczenia: wiersz krotszy od naglowka jest dopelniany pustymi,
    wiersz dluzszy (wartosc z '|') sklejany w ostatniej komorce,
  * \x00 i \r usuwane z telnetu, 'sid' -> session_id.

CLI:
  python3 -m application.accel --selftest
  python3 -m application.accel --probe 172.31.8.31 --limit 55
  python3 -m application.accel --probe 172.31.8.31 --dump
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
SEPARATOR_RE = re.compile(r"^\s*[-+]+\s*(\+\s*[-+]*\s*)*$")

FIELD_ALIASES = {
    "ifname": "ifname", "interface": "ifname", "if": "ifname", "intf": "ifname",
    "inbound-if": "inbound_if", "inbound_if": "inbound_if", "inboundif": "inbound_if",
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
    "state": "state", "uptime": "uptime", "type": "type",
    "sid": "session_id", "session-id": "session_id",
    "rx-bytes-raw": "rx_bytes_raw", "tx-bytes-raw": "tx_bytes_raw",
    "rx_bytes_raw": "rx_bytes_raw", "tx_bytes_raw": "tx_bytes_raw",
    "rx-octets-raw": "rx_bytes_raw", "tx-octets-raw": "tx_bytes_raw",
    "rx-bytes": "rx_bytes", "tx-bytes": "tx_bytes", "rx_bytes": "rx_bytes",
    "tx_bytes": "tx_bytes",
    "rx-pkts": "rx_pkts", "tx-pkts": "tx_pkts", "rx_packets": "rx_pkts",
    "tx_packets": "tx_pkts", "comp": "comp",
}

# najpierw liczniki raw + inbound-if; potem wersja bez raw; na koncu plain
SESSION_COLUMNS_RAW = ("ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,"
                       "rate-limit,state,rx-bytes-raw,tx-bytes-raw,rx-pkts,tx-pkts,uptime")
SESSION_COLUMNS = ("ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,"
                   "rate-limit,state,rx-bytes,tx-bytes,rx-pkts,tx-pkts,uptime")

_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$", re.I)


class AccelError(Exception):
    pass


# ------------------------------------------------------------------ telnet
def strip_telnet(data: bytes) -> bytes:
    """Usuwa negocjacje TELNET, \x00 (banner) i \r."""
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
        if byte == 0x00:
            index += 1
            continue
        out.append(byte)
        index += 1
    return bytes(out)


# ------------------------------------------------------------------ normalizacja
def norm6(value):
    """'2001:db8::1/64' -> '2001:db8::/64'. Tylko IPv6 - IPv4 daje None."""
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in ("", "-", "::", "none", "0", "n/a"):
        return None
    if ":" not in text:                    # '178.219.142.203' to NIE jest IPv6
        return None
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        try:
            network = ipaddress.ip_network(text + "/128", strict=False)
        except ValueError:
            return None
    if network.prefixlen == 0:             # gNMI dla leasingu 'Released' daje /0
        return None
    return str(network)


def norm4(value):
    """Poprawny IPv4 albo None (MAC, 0.0.0.0, 255.255.255.255 sa odrzucane)."""
    if value is None:
        return None
    text = str(value).strip().split("/")[0]
    if text in ("", "-", "0.0.0.0", "255.255.255.255", "n/a"):
        return None
    if ":" in text or _MAC_RE.match(text):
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
    """accel: '85.06:13:44' = 85 dni 06:13:44 -> sekundy."""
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
    for value in (values.get(canonical(raw_key)), values.get(canonical(plain_key))):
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


# ------------------------------------------------------------------ parser
def _split_row(line):
    """Dzieli wiersz tabeli po '|' ZACHOWUJAC puste komorki."""
    cells = [c.strip() for c in line.split("|")]
    while cells and cells[0] == "" and line.lstrip().startswith("|"):
        cells.pop(0)
    while cells and cells[-1] == "":
        cells.pop()
    return cells


def _is_header(cells):
    lowered = [c.lower() for c in cells]
    return "ifname" in lowered and "username" in lowered


def parse_sessions(text):
    """Tabela 'show sessions ...' -> lista dictow (puste komorki zachowane)."""
    rows, header = [], None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip() or SEPARATOR_RE.match(line):
            continue
        if PROMPT_RE.match(line.strip() + "\n") and "|" not in line:
            continue
        if "|" not in line:
            continue

        cells = _split_row(line)
        if not cells:
            continue

        if _is_header(cells):
            header = [FIELD_ALIASES.get(c.lower(), c.lower()) for c in cells]
            continue

        if header:
            if len(cells) == len(header):
                rows.append(dict(zip(header, cells)))
                continue
            if len(cells) < len(header):
                # uciety ogon (dlugi uptime / waski terminal): dopelnij pustymi
                rows.append(dict(zip(header, cells + [""] * (len(header) - len(cells)))))
                continue
            # za duzo komorek: wartosc zawierala '|' - sklej ogon w ostatniej
            head = cells[:len(header) - 1]
            tail = "|".join(cells[len(header) - 1:])
            rows.append(dict(zip(header, head + [tail])))
            continue

        parsed = _parse_positional(cells)
        if parsed:
            rows.append(parsed)
    return rows


def _parse_positional(cells):
    """Awaryjnie: brak naglowka (np. plain 'show sessions')."""
    count = len(cells)
    if not cells:
        return None
    if not cells[0].lower().startswith(("ppp", "ipoe", "if", "tun", "l2tp")):
        return None
    if count >= 14:
        keys = ["ifname", "inbound_if", "username", "mac", "ip", "ip6", "ip6_dp",
                "band", "state", "rx_bytes_raw", "tx_bytes_raw", "rx_pkts",
                "tx_pkts", "uptime"]
    elif count == 13:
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
        buffer, last = b"", time.time()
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
                if PROMPT_RE.search(buffer.decode("utf-8", "replace").rstrip() + "\n"):
                    return buffer.decode("utf-8", "replace")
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

    def show_sessions(self):
        """Najpierw liczniki raw + inbound-if, potem bez raw, na koncu plain."""
        for columns in (SESSION_COLUMNS_RAW, SESSION_COLUMNS):
            try:
                output = self.command("show sessions " + columns)
            except AccelError:
                continue
            rows = parse_sessions(output)
            if rows:
                return output
        return self.command("show sessions")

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


# ------------------------------------------------------------------ router
class AccelRouter:
    """Soft-router accel-ppp w modelu MPAGR (interfejs jak Router huawei)."""

    kind = "accel"

    def __init__(self, name, cfg, logger=None):
        self.name = name
        self.cfg = cfg or {}
        self.logger = logger or Logger()
        number = self.cfg.get("number")
        host = self.cfg.get("host")
        if not host and number is not None:
            host = (self.cfg.get("host_template") or "172.31.8.%s") % number
        self.host = host or name
        ports = self.cfg.get("ports")
        self.ports = [int(p) for p in ports] if ports else list(DEFAULT_PORTS)
        port = self.cfg.get("port")
        if port:
            self.ports = [int(port)] + [p for p in self.ports if p != int(port)]
        self.port = self.ports[0]
        self.username = self.cfg.get("username") or None
        self.password = self.cfg.get("password") or None
        self.timeout = float(self.cfg.get("timeout", 10))
        self.command_timeout = float(self.cfg.get("command_timeout", 60))
        self.group = str(self.cfg.get("group") or "default").lower()
        self.number = number
        self.mode = str(self.cfg.get("mode") or "monitor").lower()
        self.terminate_prefer = str(self.cfg.get("terminate_prefer") or "ifname")
        self.max_batch = int(self.cfg.get("max_batch", 5000))
        self.raw_exclude = set(self.cfg.get("raw_exclude") or ())
        self.poll_interval = int(self.cfg.get("poll_interval") or 0)
        self.last_poll = 0.0
        self.last_ok = None
        self.last_error = None

    @property
    def enforce(self):
        return self.mode != "monitor"

    def due(self, now=None):
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def __repr__(self):
        return "<AccelRouter %s %s:%s %s/%s>" % (self.name, self.host, self.port,
                                                 self.group, self.mode)

    def client(self):
        return AccelClient(self.host, None, self.ports, self.username, self.password,
                           self.timeout, self.command_timeout, self.logger, self.name)

    # ------------------------------------------------ odczyt
    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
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

        clients, skipped, no_v6 = {}, 0, 0
        for row in rows:
            state = str(row.get("state") or "").lower()
            if state and state not in ("active", "established", "up"):
                continue
            ip = norm4(row.get("ip"))
            if not ip:
                skipped += 1
                continue

            tmp = client_cls()
            tmp.iface = str(row.get("ifname") or "").strip().lower()
            tmp.parent_iface = (str(row.get("inbound_if") or "").strip().lower()
                                or None)
            tmp.username = str(row.get("username") or "").strip().lower()
            tmp.pppoe_ip = ip
            tmp.mac = str(row.get("mac") or "").strip().lower()
            tmp.session_id = str(row.get("session_id") or "").strip() or None

            # ND i PD niezaleznie - klient moze miec tylko PD albo tylko ND
            tmp.pppoe_ip6 = ip6_network(row.get("ip6"))
            tmp.pppoe_ip6_dp = ip6_network(row.get("ip6_dp"))
            if not tmp.pppoe_ip6 and not tmp.pppoe_ip6_dp:
                no_v6 += 1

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
            raw["_inbound_if"] = tmp.parent_iface
            raw["_uptime_seconds"] = tmp.uptime
            raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            tmp.raw = {k: v for k, v in raw.items() if k not in self.raw_exclude}
            tmp.collected_at = time.time()
            clients[tmp.pppoe_ip] = tmp

        self.logger.display("2v", "telnet: %d sesji (bez IPv6: %d, pominieto "
                                  "bez IPv4: %d)"
                            % (len(clients), no_v6, skipped), self.name)
        self.last_ok = time.time()
        self.last_poll = time.time()
        self.last_error = None
        return clients

    # ------------------------------------------------ rozlaczanie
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

    def cut_access_user(self, username, command=None):
        results = self.terminate_batch([{"username": username}], reason="cut")
        return results[0] if results else {"status": "error", "error": "brak sesji"}

    def status(self):
        return {"name": self.name, "host": self.host, "port": self.port,
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.enforce,
                "alive": self.last_error is None and self.last_ok is not None,
                "last_ok": self.last_ok, "last_error": self.last_error,
                "poll_interval": self.poll_interval, "last_poll": self.last_poll}

    def close(self):
        return None


# ------------------------------------------------------------------ selftest
SELFTEST = """
 accel-ppp-AGR31#show sessions ifname,inbound-if,username,calling-sid,ip,ip6,ip6-dp,rate-limit,state,rx-bytes-raw,tx-bytes-raw,rx-pkts,tx-pkts,uptime
 ifname  | inbound-if |             username             |    calling-sid    |       ip        |                     ip6                    |          ip6-dp          |   rate-limit   | state  | rx-bytes  | tx-bytes  |  rx-pkts  |  tx-pkts  |   uptime
---------+------------+----------------------------------+-------------------+-----------------+--------------------------------------------+--------------------------+----------------+--------+-----------+-----------+-----------+-----------+-------------
 ppp240  | vlan171    | 300005567930_chXGa8@multiplay.pl | cc:29:bd:dd:06:dd | 10.16.72.32     | 2a00:c020:80fe:312c:ce29:bdff:fedd:6dd/64 | 2a00:c020:80fe:312d::/64 | 358400/35840   | active | 69347895343  | 1610762433413 | 249808141 | 1341653100 | 85.06:13:44
 ppp500  | vlan174    | 103000007722_x672bH@multiplay.pl | f4:92:bf:ab:35:b8 | 178.219.142.203 |                                            |                          | 51200/6144     | active | 1234       | 5678      | 12        | 34        | 01:02:03
 ppp411  | vlan175    | 300007217055_qVRLpZ@multiplay.pl | 78:45:58:df:62:1c | 178.219.142.149 |                                            | 2a00:c020:80fe:11e7::/64 | 1024000/1024000 | active | 230359625325 | 462236530153 | 392396856 | 519317908 | 23.00:15:45
 ppp846  | vlan160    | 200000000001_onlyv4@multiplay.pl | 00:27:22:ac:06:69 | 10.16.66.8      |                                            |                          | 6144/1024      | active | 1          | 2         | 3         | 4         | 00:10:00
"""


def selftest():
    ok = True

    def check(name, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-40s %s" % (name, detail))
        else:
            ok = False
            print("[FAIL] %-40s %s" % (name, detail))

    rows = parse_sessions(SELFTEST)
    check("liczba wierszy", len(rows) == 4, str(len(rows)))

    by_if = {row.get("ifname"): row for row in rows}
    row = by_if.get("ppp500", {})
    check("ppp500/inbound_if", row.get("inbound_if") == "vlan174",
          str(row.get("inbound_if")))
    check("ppp500/username",
          row.get("username") == "103000007722_x672bH@multiplay.pl",
          str(row.get("username")))
    check("ppp500/mac", row.get("mac") == "f4:92:bf:ab:35:b8", str(row.get("mac")))
    check("ppp500/ip", row.get("ip") == "178.219.142.203", str(row.get("ip")))
    check("ppp500/ip6 puste", row.get("ip6") == "", repr(row.get("ip6")))
    check("ppp500/band", row.get("band") == "51200/6144", str(row.get("band")))
    check("ppp500/uptime", row.get("uptime") == "01:02:03", str(row.get("uptime")))
    check("ppp500/norm4", norm4(row.get("ip")) == "178.219.142.203")
    check("ppp500/norm6 None", norm6(row.get("ip6")) is None)

    row = by_if.get("ppp411", {})
    check("ppp411/ip6 puste", row.get("ip6") == "", repr(row.get("ip6")))
    check("ppp411/pd jest", row.get("ip6_dp") == "2a00:c020:80fe:11e7::/64",
          str(row.get("ip6_dp")))
    check("ppp411/norm6 PD", norm6(row.get("ip6_dp")) == "2a00:c020:80fe:11e7::/64")

    row = by_if.get("ppp846", {})
    check("ppp846/ipv4 only", norm4(row.get("ip")) == "10.16.66.8")
    check("ppp846/brak v6", norm6(row.get("ip6")) is None
          and norm6(row.get("ip6_dp")) is None)

    row = by_if.get("ppp240", {})
    check("ppp240/pelne", norm6(row.get("ip6")) == "2a00:c020:80fe:312c::/64"
          and norm6(row.get("ip6_dp")) == "2a00:c020:80fe:312d::/64")
    check("ppp240/uptime dni", parse_uptime(row.get("uptime")) ==
          85 * 86400 + 6 * 3600 + 13 * 60 + 44, str(parse_uptime(row.get("uptime"))))

    check("norm6 odrzuca IPv4", norm6("178.219.142.203") is None)
    check("norm4 odrzuca MAC", norm4("f4:92:bf:ab:35:b8") is None)
    check("norm4 odrzuca broadcast", norm4("255.255.255.255") is None)

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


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
    print("   show sessions: %d wierszy" % len(rows))
    print("   %-8s %-10s %-34s %-16s %-26s %s"
          % ("ifname", "parent", "username", "ip", "ip6", "ip6_dp"))
    bad_ip = 0
    for row in rows[:limit]:
        ip = norm4(row.get("ip"))
        if not ip:
            bad_ip += 1
        print("   %-8s %-10s %-34s %-16s %-26s %s"
              % (row.get("ifname") or "-", row.get("inbound_if") or "-",
                 (row.get("username") or "-")[:34], ip or "BRAK",
                 norm6(row.get("ip6")) or "-", norm6(row.get("ip6_dp")) or "-"))
    if bad_ip:
        print("\n   !! %d wierszy bez poprawnego IPv4 - sprawdz --dump" % bad_ip)
    if not rows or dump:
        lines = (raw or "(pusto)").splitlines()
        print("\n--- surowe show sessions (%d / %d linii) ---"
              % (min(limit, len(lines)), len(lines)))
        for line in lines[:limit]:
            print("   " + line)
    client.close()
    return 0 if rows and not bad_ip else 1


def _main(argv):
    parser = argparse.ArgumentParser(description="accel-ppp: probe / dump / selftest")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe", metavar="HOST")
    parser.add_argument("--port", action="append", default=None)
    parser.add_argument("--user", default=None)
    parser.add_argument("--password", default=None)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--dump", action="store_true")
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.probe:
        parser.print_help()
        return 2
    return probe(args.probe, args.port, args.user, args.password, args.timeout,
                 args.dump, args.limit)


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))