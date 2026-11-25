"""application/huawei_access.py

Zbieranie sesji PPPoE z Huawei NE8000 w trzech trybach (pppoe.access_mode):

  bulk       - jedno "display access-user user-type pppoe verbose nop"
  interface  - "display access-user user-type pppoe brief" -> UNIKALNE interfejsy
               -> "display access-user interface <IF> verbose nop" per interfejs
  cid        - "display access-user" (tabela CID) -> "display access-user user-id N"

Zrodlo danych (pppoe.access_source):
  ssh        - zawsze SSH (domyslne; nic nie zmienia w istniejacym zachowaniu)
  auto       - gNMI/telemetria jesli swieza i >0 sesji, inaczej SSH
  telemetry  - tylko gNMI; brak danych => {} (bez SSH, bez akcji dla sierot)
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import time
from datetime import datetime

from .client import ClientPPPoE

PROMPT_RE = re.compile(r"[\r\n][<\[][^\r\n<>\[\]]+[>\]]\s*$")
MORE_RE = re.compile(r"-{2,}\s*More\s*-{2,}", re.I)
SEP_RE = re.compile(r"^\s*-{5,}\s*$")
PROMPT_LINE_RE = re.compile(r"^\s*[<\[][^<>\[\]]+[>\]]")

SUFFIX_RE = re.compile(r"\([^()]*\)\s*$")
DIGITS_RE = re.compile(r"^\s*(\d+)")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

PLACEHOLDER_IPS = {"", "-", "0.0.0.0", "255.255.255.255", "none", "n/a"}

DEFAULT_BULK_CMD = "display access-user user-type pppoe verbose nop"
DEFAULT_BRIEF_CMD = "display access-user user-type pppoe brief"
DEFAULT_IFACE_CMD = "display access-user interface {iface} verbose nop"
DEFAULT_CID_CMD = "display access-user user-id {cid} verbose nop"

_IFACE_PREFIX_RE = re.compile(
    r"^(PW-Virtual-Ethernet|Global-Virtual-Ethernet|Virtual-Ethernet|"
    r"PW-VE|Global-VE|VE|XGigabitEthernet|XGE|GigabitEthernet|GE|"
    r"FastEthernet|FE|Eth-Trunk|ET|400GE|100GE|50GE|40GE|25GE|10GE)(?=\d)",
    re.I,
)
_IFACE_FULL = {
    "ve": "Virtual-Ethernet", "virtual-ethernet": "Virtual-Ethernet",
    "pw-ve": "PW-Virtual-Ethernet", "pw-virtual-ethernet": "PW-Virtual-Ethernet",
    "global-ve": "Global-Virtual-Ethernet",
    "global-virtual-ethernet": "Global-Virtual-Ethernet",
    "et": "Eth-Trunk", "eth-trunk": "Eth-Trunk",
    "ge": "GigabitEthernet", "gigabitethernet": "GigabitEthernet",
    "xge": "XGigabitEthernet", "xgigabitethernet": "XGigabitEthernet",
    "fe": "FastEthernet", "fastethernet": "FastEthernet",
    "10ge": "10GE", "25ge": "25GE", "40ge": "40GE",
    "50ge": "50GE", "100ge": "100GE", "400ge": "400GE",
}

# ------------------------------------------------------------------ liczby
def _as_float(value, default=0.0):
    """Cokolwiek dostaniemy (None, funkcja, '12.5', 12) -> float z defaultem.

    Chroni arytmetyke czasu przed 'bad operand type for unary -: function'
    (gdy przez pomylke w atrybucie znajdzie sie funkcja, np. time.time
    bez nawiasow) oraz przed None/'abc' z configu.
    """
    if callable(value):
        return float(default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)

def _usable_ipv4(value):
    """Czy adres nadaje sie na klucz sesji (odrzuca placeholdery)."""
    if value in (None, ""):
        return False
    text = str(value).split("/", 1)[0].strip()
    if text.lower() in PLACEHOLDER_IPS:
        return False
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return not (addr.is_unspecified or addr.is_multicast or addr.is_reserved
                or addr.is_loopback or addr.is_link_local)

# ------------------------------------------------------------------ pomoc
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
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def _int(value):
    """int | '123' | '102400(kbps)(Radius)' -> int."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    match = DIGITS_RE.match(str(value))
    return int(match.group(1)) if match else None


def _counter(params, key):
    """'(h,l)' | {'high':..,'low':..} | int | '1234' -> int (0 gdy brak)."""
    value = (params or {}).get(key)
    if value is None:
        return 0
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                try:
                    return (int(value[high]) << 32) + int(value.get("low")
                                                            or value.get("Low") or 0)
                except (TypeError, ValueError):
                    return 0
        for sub in ("value", "bytes", "packets", "count"):
            if sub in value:
                return _counter({"v": value[sub]}, "v")
        return 0
    text = str(value)
    match = COUNTER_RE.search(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    match = DIGITS_RE.match(text)
    return int(match.group(1)) if match else 0


def _hms_to_seconds(value):
    try:
        h, m, s = (int(x) for x in str(value).split(":"))
    except (AttributeError, ValueError):
        return None
    return h * 3600 + m * 60 + s

def _seconds_since(text):
    """'2026-11-24 11:04:33' -> sekundy od tej chwili (None gdy zly format)."""
    try:
        stamp = datetime.strptime(str(text).strip(), "%Y-%m-%d %H:%M:%S")
    except (AttributeError, TypeError, ValueError):
        return None
    return max(0, int((datetime.now() - stamp).total_seconds()))

def _default_ip6_network(value):
    return str(ipaddress.ip_network(str(value), strict=False))


def normalize_mac(value):
    text = str(value or "").strip().lower()
    if not text or text in ("-", "0"):
        return ""
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text

# ------------------------------------------------------------------ IPv6 prefix
IPV6_HOST_LENGTHS = frozenset({48, 52, 56, 60, 64})
IPV6_DEFAULT_LENGTH = 64

# licznik „naprawionych” prefiksow - logowany raz na cykl (bez spamowania)
IPV6_FIXES = {"nd": 0, "pd": 0, "samples": []}


def _prefix_length(value):
    """'.../64' -> 64 ; None gdy brak lub niepoprawne."""
    text = str(value or "").strip()
    if "/" not in text:
        return None
    try:
        length = int(text.rsplit("/", 1)[-1])
    except ValueError:
        return None
    return length if 0 <= length <= 128 else None


def sanitize_ipv6_prefix(value, fallback=None,
                         default_length=IPV6_DEFAULT_LENGTH):
    """Naprawia prefiks IPv6 odebrany z NE8000.

    Kontekst: przy leasingu 'Released' router po gNMI podaje '<addr>/0'
    (przez SSH poprawny '/64'). UWAGA: ip_network('<addr>/0', strict=False)
    ZERUJE adres (zwraca '::'), dlatego dlugosc wycinamy i podmieniamy
    osobno - sam adres zostaje nietkniety.

    Kolejnosc ustalania dlugosci:
      1) dlugosc z wartosci, jesli w IPV6_HOST_LENGTHS,
      2) dlugosc z fallback (np. ND dla PD - zwykle ta sama),
      3) default_length (64).

    Zwraca prefiks jako string albo None (wartosc bezuzyteczna).
    """
    if value in (None, ""):
        return None
    text = str(value).strip().lower()
    if text in ("-", "::", "::/0", "none", "n/a", "0"):
        return None

    address_part = text.split("/", 1)[0].strip()
    try:
        address = ipaddress.IPv6Address(address_part)
    except ValueError:
        return None

    length = _prefix_length(text)
    if length not in IPV6_HOST_LENGTHS:
        fallback_length = _prefix_length(fallback)
        if fallback_length in IPV6_HOST_LENGTHS:
            length = fallback_length
        else:
            length = int(default_length or IPV6_DEFAULT_LENGTH)

    try:
        return str(ipaddress.ip_network("%s/%d" % (address, length),
                                        strict=False))
    except ValueError:
        return None


def _note_ipv6_fix(kind, raw, fixed):
    IPV6_FIXES[kind] = IPV6_FIXES.get(kind, 0) + 1
    if len(IPV6_FIXES["samples"]) < 5:
        IPV6_FIXES["samples"].append("%s: %r -> %r" % (kind, raw, fixed))


def ipv6_fixes(reset=True):
    """{nd, pd, samples} - wywolaj raz na cykl, zeby zalogowac count."""
    data = {"nd": IPV6_FIXES.get("nd", 0), "pd": IPV6_FIXES.get("pd", 0),
            "samples": list(IPV6_FIXES.get("samples") or [])}
    if reset:
        IPV6_FIXES["nd"] = 0
        IPV6_FIXES["pd"] = 0
        IPV6_FIXES["samples"].clear()
    return data

def normalize_interface(name):
    text = str(name or "").strip()
    if not text:
        return text
    match = _IFACE_PREFIX_RE.match(text)
    if not match:
        return text
    full = _IFACE_FULL.get(match.group(1).lower(), match.group(1))
    return full + text[match.end():]


def _sample(text, lines=40, limit=4000):
    if not text:
        return "(pusto)"
    return "\n".join((text or "").splitlines()[:lines])[:limit]


# ------------------------------------------------------------------ parser: verbose
def _is_section_header(text):
    return bool(text) and text.endswith(":") and text.count(":") == 1


def parse_access_users(raw):
    """'display access-user ... verbose [nop]' -> lista dictow (1/user)."""
    sessions, current, owners, section = [], None, None, None

    for line in (raw or "").splitlines():
        line = line.rstrip("\r")
        if not line.strip():
            continue
        stripped = line.strip()
        if SEP_RE.match(line) or PROMPT_LINE_RE.match(stripped):
            continue

        if _is_section_header(stripped):
            section = stripped[:-1].strip()
            if section.lower() == "basic":
                current, owners = {}, {}
                sessions.append(current)
            continue

        if current is None or section is None:
            continue
        kv = split_kv(line)
        if not kv or not kv[0]:
            continue
        key, value = kv
        base = key
        if owners is not None and key in owners and owners[key] != section:
            key = "%s/%s" % (section, key)
        if owners is not None:
            owners[base] = section
        current[key] = value

    return sessions


# ------------------------------------------------------------------ parser: brief
def _brief_field(token):
    if IPV4_RE.match(token):
        return "ip"
    if re.fullmatch(r"[0-9a-fA-F]{4}(?:-[0-9a-fA-F]{4}){2}", token):
        return "mac"
    if re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", token):
        return "mac"
    if ":" in token:
        return "ipv6"
    if re.match(r"[A-Za-z]", token):
        return "iface"
    if re.fullmatch(r"\d+/\d+", token):
        return "vlan"
    return None


def parse_brief_users(raw):
    records, current = [], None
    for line in (raw or "").splitlines():
        line = line.rstrip("\r")
        if not line.strip():
            continue
        stripped = line.strip()
        if SEP_RE.match(line) or PROMPT_LINE_RE.match(stripped):
            current = None
            continue
        low = stripped.lower()
        if low.startswith(("normal users", "rui local", "rui remote", "total users",
                           "userid", "interface", "ip address", "ipv6 address",
                           "mac", "vlan")):
            current = None
            continue

        head = re.match(r"^(\s*)(\d{1,9})\s+(\S+)\s*$", line)
        if head and len(head.group(1)) <= 6:
            current = {"cid": int(head.group(2)), "username": head.group(3)}
            records.append(current)
            continue
        if current is None:
            continue
        if (len(line) - len(line.lstrip())) <= 6:
            current = None
            continue
        if stripped in ("-", "::"):
            continue
        kind = _brief_field(stripped)
        if kind and kind not in current:
            current[kind] = stripped
    return records


def _iface_sort_key(name):
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", name)]


def interfaces_from_brief(records, raw=None):
    found = {}
    for record in records or []:
        iface = normalize_interface(record.get("iface"))
        if iface:
            found[iface.lower()] = iface
    if not found and raw:
        for token in re.findall(
                r"(?:Virtual-Ethernet|PW-Virtual-Ethernet|Global-Virtual-Ethernet|"
                r"PW-VE|Global-VE|VE|Eth-Trunk|ET)\d[\w./:-]*", raw, re.I):
            iface = normalize_interface(token)
            found[iface.lower()] = iface
    return sorted(found.values(), key=_iface_sort_key)


# ------------------------------------------------------------------ parser: CID
def parse_cid_table(raw):
    grab, chunks = False, []
    for line in (raw or "").splitlines():
        low = line.lower()
        if "used cid table" in low:
            grab = True
            tail = line.split(":", 1)[-1] if ":" in line else ""
            if tail.strip():
                chunks.append(tail)
            continue
        if not grab:
            continue
        if SEP_RE.match(line) or PROMPT_LINE_RE.match(line.strip()):
            break
        if not line.strip():
            break
        if ":" in line and not re.search(r"[\d,-]", line):
            break
        chunks.append(line)

    text = re.sub(r"\s+", "", "".join(chunks))
    ids = []
    for part in text.split(","):
        if not part:
            continue
        if "-" in part:
            left, _, right = part.partition("-")
            try:
                start, end = int(left), int(right)
            except ValueError:
                continue
            if 0 <= start <= end <= 9_999_999:
                ids.extend(range(start, end + 1))
        else:
            try:
                ids.append(int(part))
            except ValueError:
                continue
    return ids


# ------------------------------------------------------------------ reader
def read_until_prompt(chan, timeout, logger=None, label="ssh", idle=1.2):
    deadline = time.time() + float(timeout)
    parts = []
    last = time.time()

    while time.time() < deadline:
        got = False
        if chan.recv_ready():
            data = chan.recv(65535)
            if not data:
                raise ConnectionError("%s: kanal zamkniety" % (label or "ssh"))
            parts.append(data.decode("utf-8", "replace"))
            last = time.time()
            got = True
        if getattr(chan, "recv_stderr_ready", lambda: False)():
            data = chan.recv_stderr(65535)
            if data:
                parts.append(data.decode("utf-8", "replace"))
                last = time.time()
                got = True

        text = "".join(parts)
        if MORE_RE.search(text[-300:]):
            chan.send(" ")
            parts = [MORE_RE.sub("", text)]
            continue
        if PROMPT_RE.search(text):
            return text
        if not got:
            time.sleep(0.05)

    text = "".join(parts)
    if logger is not None:
        logger.display("e2", "%s: brak promptu (%ss, %d B odebrane)"
                       % (label or "ssh", timeout, len(text)), label or None)
        if text:
            logger.display("e3", "ogon bufora: %r" % text[-300:], label or None)
    raise TimeoutError("%s: brak promptu (%ss)" % (label or "ssh", timeout))


# ------------------------------------------------------------------ AccessUsers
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


# ------------------------------------------------------------------ build
def _session_score(params):
    state = str(params.get("State") or "").strip().lower()
    score = 0
    if state in ("used", "active", "up", "online"):
        score += 1
    if params.get("Accounting session ID"):
        score += 1
    if params.get("User IP address"):
        score += 1
    return score


def _client_from_params(params, ip, client_cls, ip6_network, router_name, src,
                        raw_exclude):
    tmp = client_cls()
    tmp.username = (params.get("User name") or "").strip().lower()
    tmp.pppoe_ip = ip
    tmp.iface = (params.get("User access interface") or "").strip().lower()
    tmp.main_iface = tmp.iface
    tmp.router = router_name
    tmp.src = src
    tmp.router_kind = "gnmi" if src == "gnmi" else "huawei"

    session_id = _clean(params.get("Accounting session ID"))
    for attr in ("session_id", "acct_session_id", "acctsessionid"):
        if hasattr(tmp, attr):
            try:
                setattr(tmp, attr, session_id)
            except Exception:
                pass

    ip6_raw = _clean(params.get("User IPv6 NDRA Prefix"))
    ip6_dp_raw = _clean(params.get("User IPv6 PD Prefix"))

    ip6 = sanitize_ipv6_prefix(ip6_raw)
    ip6_dp = sanitize_ipv6_prefix(ip6_dp_raw, fallback=ip6)

    # zaloguj tylko realne naprawy (a nie kazde przeliczenie)
    if ip6_raw and ip6 != str(ipaddress.ip_network(ip6_raw, strict=False)):
        _note_ipv6_fix("nd", ip6_raw, ip6)
    if ip6_dp_raw and ip6_dp != str(ipaddress.ip_network(ip6_dp_raw, strict=False)):
        _note_ipv6_fix("pd", ip6_dp_raw, ip6_dp)

    # jak dotad: PD ma sens tylko razem z ND
    if ip6:
        tmp.pppoe_ip6 = ip6
        tmp.pppoe_ip6_dp = ip6_dp if ip6_dp else None
    else:
        tmp.pppoe_ip6 = None
        tmp.pppoe_ip6_dp = None

    tmp.mac = normalize_mac(params.get("Calling-station-id")
                            or params.get("User MAC") or "")

    down = _int(params.get("Outbound cir"))
    up = _int(params.get("Inbound cir"))
    tmp.band = "%s/%s" % (down, up) if down is not None and up is not None else None
    tmp.started = tmp.band != "64/64"

    state = str(params.get("State") or "").strip().lower()
    if state in ("used", "up", "active", "online", ""):
        tmp.state = "active"
    else:
        tmp.state = state

    # RX = Down (do klienta), TX = Up (od klienta)
    tmp.rx_bytes = _counter(params, "Down bytes number(high,low)") + \
                   _counter(params, "IPV6 Down bytes number(high,low)")
    tmp.tx_bytes = _counter(params, "Up bytes number(high,low)") + \
                   _counter(params, "IPV6 Up bytes number(high,low)")
    tmp.rx_pkts = _counter(params, "Down packets number(high,low)") + \
                  _counter(params, "IPV6 Down packets number(high,low)")
    tmp.tx_pkts = _counter(params, "Up packets number(high,low)") + \
                  _counter(params, "IPV6 Up packets number(high,low)")
    tmp.uptime = _hms_to_seconds(params.get("Online time (h:min:sec)"))
    if tmp.uptime is None:
        tmp.uptime = _seconds_since(params.get("Access start time"))

    raw = {k: v for k, v in params.items() if k not in raw_exclude}
    raw["_router"] = router_name
    raw["_iface"] = tmp.iface
    raw["_session_id"] = session_id
    raw["_source"] = src
    raw["_collected_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    tmp.raw = raw
    tmp.collected_at = time.time()

    apply = getattr(tmp, "apply_huawei_params", None)
    if callable(apply):
        try:
            apply(params)
        except Exception:
            pass
    return tmp


def build_clients(sessions, client_cls=ClientPPPoE, ip6_network=None,
                  router_name=None, src="huawei", raw_exclude=(),
                  logger=None):
    ip6_network = ip6_network or _default_ip6_network
    raw_exclude = set(raw_exclude or ())
    clients, scores = {}, {}

    for params in sessions or []:
        if not isinstance(params, dict):
            continue
        access_type = str(params.get("User access type") or "").strip().lower()
        if access_type and "pppoe" not in access_type and \
                access_type not in ("", "-"):
            continue
        ip = _clean(params.get("User IP address"))
        if not ip or not _usable_ipv4(ip):
            continue
        ip = str(ip).split("/")[0].strip()
        if not IPV4_RE.match(ip):
            continue
        score = _session_score(params)
        if ip in clients and score <= scores.get(ip, -1):
            continue
        scores[ip] = score
        clients[ip] = _client_from_params(params, ip, client_cls, ip6_network,
                                          router_name, src, raw_exclude)
    fixes = ipv6_fixes()
    if (fixes["nd"] or fixes["pd"]) and logger is not None:
        logger.display(
            "e3",
            "%s: naprawiono prefiks IPv6 (ND=%d, PD=%d) %s"
            % (router_name or "access", fixes["nd"], fixes["pd"],
               "; ".join(fixes["samples"][:2])),
            router_name)
    return clients

# ------------------------------------------------------------------ collector
class AccessCollector:
    def __init__(self, router, client_cls=ClientPPPoE, ip6_network=None,
                 mode="interface", logger=None,
                 bulk_timeout=600, iface_timeout=180, brief_timeout=90,
                 dump=0, max_ifaces=None,
                 bulk_cmd=DEFAULT_BULK_CMD, brief_cmd=DEFAULT_BRIEF_CMD,
                 iface_cmd=DEFAULT_IFACE_CMD, cid_cmd=DEFAULT_CID_CMD,
                 raw_exclude=()):
        self.router = router
        self.name = getattr(router, "name", "huawei")
        self.client_cls = client_cls
        self.ip6_network = ip6_network or _default_ip6_network
        self.mode = str(mode or "interface").lower()
        self.logger = logger or getattr(router, "logger", None)
        self.bulk_timeout = int(bulk_timeout)
        self.iface_timeout = int(iface_timeout)
        self.brief_timeout = int(brief_timeout)
        self.dump = int(dump or 0)
        self.max_ifaces = int(max_ifaces) if max_ifaces else None
        self.bulk_cmd, self.brief_cmd = bulk_cmd, brief_cmd
        self.iface_cmd, self.cid_cmd = iface_cmd, cid_cmd
        self.raw_exclude = set(raw_exclude or ())

    def log(self, level, text):
        if self.logger is not None:
            self.logger.display(level, text, self.name)

    def _send(self, command, timeout, retries=1):
        last = None
        for attempt in range(retries + 1):
            try:
                return self.router.send_command(command, timeout=timeout)
            except Exception as exc:
                last = exc
                self.log("e3", "%s -> %s" % (command[:70], exc))
                if attempt >= retries:
                    break
                try:
                    self.router.close()
                    time.sleep(0.5)
                    self.router.connect()
                except Exception as exc2:
                    self.log("err", "reconnect: %s" % exc2)
                    time.sleep(1.0)
        raise last

    def collect(self):
        started = time.time()
        if self.mode == "bulk":
            clients = self.collect_bulk()
            self._summary(clients, started, "bulk")
            return clients
        if self.mode == "cid":
            clients = self.collect_cid()
            self._summary(clients, started, "cid")
            return clients
        clients = self.collect_interfaces()
        if not clients:
            self.log("e1", "interface: 0 sesji -> fallback bulk")
            clients = self.collect_bulk()
            self._summary(clients, started, "interface->bulk")
            return clients
        self._summary(clients, started, "interface")
        return clients

    def _summary(self, clients, started, mode):
        self.log("1v", "mode=%-14s | sesje=%6d | czas=%.1fs"
                 % (mode, len(clients), time.time() - started))

    def collect_bulk(self):
        raw = self._send(self.bulk_cmd, self.bulk_timeout)
        sessions = parse_access_users(raw)
        self.log("1v", "[SSH-bulk] %d sesji, %.1f kB"
                 % (len(sessions), len(raw or "") / 1024.0))
        if not sessions and self.dump:
            self.log("e1", "BULK RAW:\n%s" % _sample(raw, self.dump or 40))
        return build_clients(sessions, self.client_cls, self.ip6_network,
                             self.name, "huawei", self.raw_exclude)

    def collect_cid(self):
        raw = self._send("display access-user", self.brief_timeout)
        ids = parse_cid_table(raw)
        self.log("1v", "[SSH-cid] %d aktywnych ID" % len(ids))
        sessions, started = [], time.time()
        for index, cid in enumerate(ids, 1):
            try:
                out = self._send(self.cid_cmd.format(cid=cid), self.iface_timeout)
            except Exception as exc:
                self.log("err", "CID %s: %s" % (cid, exc))
                continue
            sessions.extend(parse_access_users(out))
            if index % 500 == 0:
                rate = index / max(0.001, time.time() - started)
                self.log("i", "[SSH-cid] %d/%d (%.0f%%) | %.1f cmd/s"
                         % (index, len(ids), index * 100.0 / len(ids), rate))
        return build_clients(sessions, self.client_cls, self.ip6_network,
                             self.name, "huawei", self.raw_exclude)

    def collect_interfaces(self):
        raw = self._send(self.brief_cmd, self.brief_timeout)
        records = parse_brief_users(raw)
        ifaces = interfaces_from_brief(records, raw)
        self.log("1v", "[SSH-brief] %d rekordow, %d unikalnych interfejsow"
                 % (len(records), len(ifaces)))
        if not ifaces:
            self.log("2v", "[SSH-iface] %d/%d %s: %d sesji"
                     % (index, len(ifaces), iface, len(part)))
            return {}
        if self.max_ifaces:
            ifaces = ifaces[: self.max_ifaces]
            self.log("1v", "[SSH-iface] %d/%d | sesji=%d | %.1f iface/s"
                     % (len(ifaces), len(ifaces), len(sessions), rate))

        sessions, started = [], time.time()
        for index, iface in enumerate(ifaces, 1):
            command = self.iface_cmd.format(iface=iface)
            try:
                out = self._send(command, self.iface_timeout)
            except Exception as exc:
                self.log("err", "%s: %s" % (iface, exc))
                continue
            part = parse_access_users(out)
            if not part:
                self.log("e3", "%s: 0 sesji (raw %d B)" % (iface, len(out or "")))
                if self.dump:
                    self.log("e1", "RAW %s:\n%s" % (iface, _sample(out, self.dump)))
            else:
                self.log("2v", "iface %d/%d %s: %d sesji"
                         % (index, len(ifaces), iface, len(part)))
            sessions.extend(part)

        rate = len(ifaces) / max(0.001, time.time() - started)
        self.log("1v", "IFACE: %d/%d (100%%) | sesji=%d | %.1f iface/s"
                 % (len(ifaces), len(ifaces), len(sessions), rate))
        return build_clients(sessions, self.client_cls, self.ip6_network,
                             self.name, "huawei", self.raw_exclude)


# ------------------------------------------------------------------ fasada
def collect_for_router(router, pppoe_cfg=None, client_cls=ClientPPPoE,
                       ip6_network=None):
    """gNMI (telemetria) -> SSH interface -> SSH bulk.

    Kazde wywolanie store jest w try/except - brak metody / blad w store
    nie moze wywalic calego RouterPool (i zablokowac akcji dla sierot).
    """
    app_config = getattr(router, "app_config", None) or {}
    cfg = pppoe_cfg if pppoe_cfg is not None else (app_config.get("pppoe") or {})
    router_cfg = ((app_config.get("router") or {}).get(router.name) or {})

    source = str(router_cfg.get("access_source")
                 or cfg.get("access_source") or "auto").lower()
    base_age = _as_float(router_cfg.get("access_telemetry_max_age")
                         or cfg.get("access_telemetry_max_age"), 1800.0)
    warmup = _as_float(cfg.get("access_source_warmup_seconds"), 900.0)

    def _log(level, text):
        if getattr(router, "logger", None) is not None:
            router.logger.display(level, text, router.name)

    def _set_source(value):
        try:
            router.last_source = value
        except Exception:
            pass

    if source in ("auto", "telemetry"):
        store = None
        try:
            from .gnmi_dialin import STORE
            store = getattr(router, "telemetry_store", None) or STORE
        except Exception as exc:
            _log("e2", "[gNMI] brak magazynu telemetrii (%s)" % exc)
            store = None

        if store is not None:
            params = []
            try:
                params = store.param_list(router.name) or []
            except Exception as exc:
                _log("e2", "[gNMI] param_list: %s" % exc)

            # --- warmup: brak danych i gNMI jeszcze sie rozkreca
            if not params:
                left = 0.0
                try:
                    left = _as_float(store.warmup_left(router.name, warmup), 0.0)
                except Exception:
                    left = 0.0
                if left > 0:
                    _log("i", "[gNMI] warmup (%.0fs left) - czekam, nie ide SSH"
                         % left)
                    _set_source("gNMI-warmup")
                    return {}
                if source == "telemetry":
                    _log("e1", "[gNMI] brak danych (telemetry-only)")
                    _set_source("gNMI-empty")
                    return {}

            if params:
                age, busy, limit = None, False, base_age
                try:
                    age = store.age(router.name)
                except Exception:
                    age = None
                try:
                    busy = bool(store.busy(router.name))
                except Exception:
                    busy = False
                try:
                    limit = _as_float(store.max_age(router.name, base_age), base_age)
                except Exception:
                    limit = base_age

                fresh = busy or age is None or _as_float(age, 0.0) <= limit
                if fresh:
                    clients = build_clients(
                        params, client_cls, ip6_network, router.name, "gnmi",
                        getattr(router, "raw_exclude", ()) or ())
                    if clients:
                        _log("2v", "[gNMI] %d sesji (wiek %ss, limit %.0fs%s)"
                             % (len(clients),
                                "?" if age is None else age, limit,
                                ", poll trwa" if busy else ""))
                        _set_source("gNMI")
                        return clients
                    _log("e3", "[gNMI] %d rekordow, 0 po normalizacji -> SSH"
                         % len(params))
                else:
                    _log("e3", "[gNMI] dane starsze niz %.0fs (age=%ss) -> SSH"
                         % (limit, age))

        if source == "telemetry":
            _set_source("gNMI-empty")
            return {}

    mode = str(cfg.get("access_mode") or "interface").lower()
    _set_source("SSH-%s" % mode)
    collector = AccessCollector(
        router, client_cls, ip6_network, mode=mode,
        logger=getattr(router, "logger", None),
        bulk_timeout=int(cfg.get("access_bulk_timeout") or 600),
        iface_timeout=int(cfg.get("access_iface_timeout") or 240),
        brief_timeout=int(cfg.get("access_brief_timeout") or 240),
        dump=int(cfg.get("access_dump") or 0),
        bulk_cmd=str(cfg.get("access_cmd_bulk") or DEFAULT_BULK_CMD),
        brief_cmd=str(cfg.get("access_cmd_brief") or DEFAULT_BRIEF_CMD),
        iface_cmd=str(cfg.get("access_cmd_iface") or DEFAULT_IFACE_CMD),
        cid_cmd=str(cfg.get("access_cmd_cid") or DEFAULT_CID_CMD),
        raw_exclude=getattr(router, "raw_exclude", ()) or (),
    )
    return collector.collect()


SELFTEST_IFACE = """
[~AGR34-HUA]display access-user interface Virtual-Ethernet0/1/2.2925 verbose nop
Basic:
  State                         : Used
  User name                     : 300002588560_1VmyKT@multiplay.pl
  User access interface         : Virtual-Ethernet0/1/2.2925
  User MAC                      : d4b7-09cb-d55c
  User IP address               : 10.16.69.151(Radius)
  User IPv6 NDRA Prefix         : 2A00:C020:80FE:2C8A::/64(Radius)
  User IPv6 PD Prefix           : 2A00:C020:80FE:2C8B::/64(Radius)
  User access type              : PPPoE
  User-Group                    : pppoe-sl-nat1n-4(Radius)
AAA:
  Online time (h:min:sec)       : 21:45:14
  Accounting session ID         : AGR34-H0040229250086363979bAAAABO
  Calling-station-id            : d4:b7:09:cb:d5:5c
ACL&QoS:
  Inbound cir                   : 102400(kbps)(Radius)
  Outbound cir                  : 614400(kbps)(Radius)
Flow Statistic:
  Up bytes number(high,low)     : (0,5414604)
  Down bytes number(high,low)   : (0,2569344)
  IPV6 Up bytes number(high,low)       : (0,130)
  IPV6 Down bytes number(high,low)     : (0,236)
"""

SELFTEST_BRIEF = """
  UserID  Username
\tInterface
\tIP address
\tIPv6 address
\tMAC
\tVLAN

  10344      200000320990_N7NYpB@multiplay.pl
             VE0/1/2.3015
             10.16.66.51
             2A00:C020:80FE:261B::/64
             6c11-baab-f1fb
             3015/842
  10345      200000823689_pvwGdB@multiplay.pl
             VE0/1/2.2967
             10.31.218.205
             2A00:C020:80FE:1701::/64
             bcf8-8be5-5c22
             2967/845
  Total users                        : 2
"""

def selftest():
    ok = True

    def check(name, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-34s %s" % (name, detail))
        else:
            ok = False
            print("[FAIL] %-34s %s" % (name, detail))

    sessions = parse_access_users(SELFTEST_IFACE)
    check("parse_access_users", len(sessions) == 1, str(len(sessions)))
    params = sessions[0] if sessions else {}
    check("session id", params.get("Accounting session ID") ==
          "AGR34-H0040229250086363979bAAAABO")
    clients = build_clients(sessions, ClientPPPoE, None, "AGR34", "huawei")
    client = clients.get("10.16.69.151")
    check("client exists", client is not None)
    if client is not None:
        check("band", client.band == "614400/102400", str(client.band))
        check("uptime", client.uptime == 21 * 3600 + 45 * 60 + 14)
        check("session_id", getattr(client, "session_id", None) ==
              "AGR34-H0040229250086363979bAAAABO")
        check("rx=down", client.rx_bytes == 2569344 + 236, str(client.rx_bytes))
        check("tx=up", client.tx_bytes == 5414604 + 130, str(client.tx_bytes))
        check("mac", client.mac == "d4b709cbd55c", client.mac)

    records = parse_brief_users(SELFTEST_BRIEF)
    check("brief records", len(records) == 2, str(len(records)))
    ifaces = interfaces_from_brief(records, SELFTEST_BRIEF)
    check("iface normalize", "Virtual-Ethernet0/1/2.3015" in ifaces, str(ifaces))
    check("iface uniq", len(ifaces) == len(set(ifaces)))

    # gNMI-style values (dict/int) - musza dzialac przez te same _counter/_int
    gnmi_params = {
        "User name": "x@multiplay.pl",
        "User IP address": "10.0.0.1",
        "Inbound cir": 102400, "Outbound cir": "614400(kbps)(Radius)",
        "Up bytes number(high,low)": {"high": 0, "low": 5414604},
        "Down bytes number(high,low)": 2569344,
        "Accounting session ID": "AGR34-AAA",
    }
    cl = build_clients([gnmi_params], ClientPPPoE, None, "AGR34", "gnmi")
    check("gnmi dict counter", cl["10.0.0.1"].tx_bytes == 5414604)
    check("gnmi int counter", cl["10.0.0.1"].rx_bytes == 2569344)
    check("gnmi cir", cl["10.0.0.1"].band == "614400/102400",
          str(cl["10.0.0.1"].band))

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


# ------------------------------------------------------------------ CLI
class _PrintLogger:
    def display(self, level="i", message=None, target=None, color=None, **kwargs):
        if message is None:
            message = kwargs.get("messages", "")
        print("%-4s %-12s %s" % (level, target or "", message))


class _ProbeRouter:
    kind = "huawei"

    def __init__(self, host, port=22, username=None, password=None, key_file=None,
                 timeout=30, command_timeout=600):
        self.name = "probe"
        self.host, self.port = host, int(port)
        self.username, self.password, self.key_file = username, password, key_file
        self.timeout, self.command_timeout = int(timeout), int(command_timeout)
        self.logger = _PrintLogger()
        self.raw_exclude = set()
        self.app_config = {}
        self._client = self._chan = None

    def connect(self):
        import paramiko
        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._client.connect(hostname=self.host, port=self.port,
                             username=self.username, password=self.password,
                             key_filename=self.key_file, timeout=self.timeout,
                             look_for_keys=False, allow_agent=False,
                             banner_timeout=self.timeout)
        self._chan = self._client.invoke_shell(width=512, height=2000)
        read_until_prompt(self._chan, self.timeout, self.logger, self.name)
        self.send_command("screen-length 0 temporary")
        return self

    def close(self):
        for obj in (self._chan, self._client):
            try:
                obj.close()
            except Exception:
                pass
        self._chan = self._client = None

    def send_command(self, command, timeout=None):
        if not self._chan:
            self.connect()
        self._chan.send(command + "\n")
        return read_until_prompt(self._chan, timeout or self.command_timeout,
                                 self.logger, self.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Huawei access-user collector")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--mode", default="interface",
                        choices=("interface", "bulk", "cid"))
    parser.add_argument("--dump", type=int, default=0)
    parser.add_argument("--limit-ifaces", type=int, default=None)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()

    if args.selftest:
        sys.exit(selftest())
    if not args.probe:
        parser.print_help()
        sys.exit(2)

    router = _ProbeRouter(args.probe, args.port, args.user, args.password,
                          timeout=args.timeout)
    router.connect()
    try:
        collector = AccessCollector(router, mode=args.mode,
                                    bulk_timeout=args.timeout,
                                    iface_timeout=args.timeout,
                                    brief_timeout=args.timeout,
                                    dump=args.dump,
                                    max_ifaces=args.limit_ifaces)
        clients = collector.collect()
    finally:
        router.close()
    print("\nsesje: %d" % len(clients))
    for ip in list(sorted(clients))[:3]:
        c = clients[ip]
        print("  %s %s band=%s sid=%s" % (ip, c.username, c.band,
                                          getattr(c, "session_id", None)))
    sys.exit(0 if clients else 1)