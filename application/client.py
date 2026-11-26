"""Model sesji PPPoE + wspolne helpery normalizacji (client / router / accel).

Konwencje:
  band         - kanonicznie "down/up" [kbps]
  uptime       - ZAWSZE sekundy
  rates        - {'ipv4_inbound': kbps, ...}
                 inbound  = upload   (ruch OD klienta)
                 outbound = download (ruch DO klienta)
  iface        - interfejs klienta (accel: ppp240, NE: Virtual-Ethernet0/2/2.2912)
  parent_iface - interfejs globalny do statystyk per VLAN
                 (accel: 'inbound-if' np. vlan1426, NE: to samo co iface)

Helpery wspoldzielone z router.py:
  clean_ip4(value)          -> '10.16.66.51' | None   (MAC, 0.0.0.0, /32 - odrzucane)
  norm_prefix(value)        -> '2a00:c020::/64' | None (tylko IPv6, /0 odrzucane)
  iface_vlan(value)         -> 2912 | 1426 | None     (VLAN z nazwy interfejsu)
  iface_parent(iface, inb)  -> globalny interfejs
  parse_bytes_value(value)  -> int (bajty; '1.8 GiB', '(0,1234)', 12345)
  parse_uptime_seconds(v)   -> int (sekundy; '85.06:13:44', '01:24:02')
  parse_rate_value(value)   -> 'down/up' (kbps)
  extract_session_id(params)-> Acct-Session-Id | None

CLI (szybka weryfikacja helperow):
  python3 -m application.client --selftest
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)

REALTIME_RE = re.compile(r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$", re.I)
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$", re.I)
VLAN_DOT_RE = re.compile(r"\.(\d{1,5})$")
VLAN_NAME_RE = re.compile(r"(?:vlan|vlanif)[-_:]?(\d{1,5})\b", re.I)

PARAM_ALIASES = {
    "user_group": ("User-Group", "User Group", "User-group", "UserGroup", "User group",
                   "usr-grp-name"),
    "time_limit": ("Session time limit", "Session-time-limit", "Session Time Limit",
                   "Session-time limit", "tim-limt"),
    "time_remain": ("Time remained(s)", "Time remained", "Time remain(s)",
                    "Time Remained(s)", "Time remained (s)", "tim-remain"),
    "session_id": ("Accounting session ID", "Acct-Session-Id", "acct-session-id",
                   "session_id", "acct_session_id", "acctsessionid", "acct-session"),
    "uptime": ("Online time (h:min:sec)", "acc-onlinetime", "online-time", "onlinetime"),
    "iface": ("User access interface", "access-interface", "ifname"),
}

_TIME_UNITS = (("day", 86400), ("hour", 3600), ("hr", 3600), ("min", 60), ("sec", 1))

_BYTE_UNITS = {
    "": 1, "b": 1, "byte": 1, "bytes": 1,
    "k": 1024, "kb": 1024, "kib": 1024,
    "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
    "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
    "t": 1024 ** 4, "tb": 1024 ** 4, "tib": 1024 ** 4,
    "p": 1024 ** 5, "pb": 1024 ** 5, "pib": 1024 ** 5,
}
_BYTES_RE = re.compile(r"^\s*([\d.,]+)\s*([A-Za-z]*)\s*$")


# ------------------------------------------------------------------ formatowanie
def human_duration(seconds):
    """3600 -> '01:00:00', 90061 -> '1d 01:01:01'."""
    if seconds is None:
        return None
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return None
    days, rest = divmod(abs(seconds), 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    sign = "-" if seconds < 0 else ""
    if days:
        return "%s%dd %02d:%02d:%02d" % (sign, days, hours, minutes, secs)
    return "%s%02d:%02d:%02d" % (sign, hours, minutes, secs)


def human_duration_long(seconds):
    """1008 -> '16 min 48 s'."""
    if seconds is None:
        return None
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return None
    sign = "-" if seconds < 0 else ""
    seconds = abs(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if days:
        parts.append("%d d" % days)
    if hours:
        parts.append("%d h" % hours)
    if minutes:
        parts.append("%d min" % minutes)
    if secs or not parts:
        parts.append("%d s" % secs)
    return sign + " ".join(parts)


def human_bytes(value):
    try:
        value = float(value or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024.0:
            return "%.1f %s" % (value, unit)
        value /= 1024.0
    return "%.1f PiB" % value


def first_int(value):
    """'7440 kbyte/min' -> 7440; '1008(s)' -> 1008."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = FIRST_INT_RE.match(str(value))
    return int(match.group()) if match else None


def kbyte_per_min_to_kbps(value, kbyte_bytes=KILOBYTE_BYTES):
    """'7440 kbyte/min' -> kbps (x1024 B x8 / 60 s / 1000)."""
    number = first_int(value)
    if number is None:
        return None
    return int(round(number * float(kbyte_bytes) * 8.0 / 60.0 / 1000.0))


def clean_value(value):
    """Usuwa dopisek '(Radius)' i zamienia brak wartosci ('-', '') na None."""
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def parse_time_limit(value):
    """'1200 second(Radius)' -> (1200, 'Radius')."""
    if value is None or value == "":
        return None, None
    text = str(value).strip()
    number = first_int(text)
    if number is None:
        return None, None
    source = None
    match = re.search(r"\(([^)]+)\)\s*$", text)
    if match:
        source = match.group(1).strip() or None
    head = re.sub(r"\([^)]*\)", " ", text).lower()
    for name, mult in _TIME_UNITS:
        if name in head:
            number *= mult
            break
    return number, source


def _pick(params, names):
    if not params:
        return None
    for name in names:
        if name in params and params[name] not in (None, ""):
            return params[name]
    lowered = {str(k).strip().lower(): v for k, v in params.items()}
    for name in names:
        value = lowered.get(name.lower())
        if value not in (None, ""):
            return value
    return None


# ------------------------------------------------------------------ helpery: adresy
def clean_mac(value):
    """'d4b7-09cb-d55c' | 'd4:b7:09:cb:d5:5c' -> 'd4b709cbd55c' | ''."""
    text = str(value or "").strip().lower()
    if not text or text in ("-", "0", "none"):
        return ""
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text


def clean_ip4(value):
    """Poprawny IPv4 albo None.

    Akceptuje: '10.16.66.51', '10.16.66.51/32', '10.16.66.51(Radius)',
    IPv4Address/IPv4Interface. Odrzuca: MAC-i, IPv6, 0.0.0.0, 255.255.255.255.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, ipaddress.IPv4Interface):
        return str(value.ip)
    if isinstance(value, ipaddress.IPv4Address):
        return str(value)

    text = SUFFIX_RE.sub("", str(value).strip())
    text = text.split("/")[0].strip()
    if not text or text.lower() in ("-", "none", "n/a", "0.0.0.0", "255.255.255.255"):
        return None
    if ":" in text or MAC_RE.match(text):
        return None
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


def norm_prefix(value):
    """Prefiks IPv6 w postaci sieci: '2a00::1/64' -> '2a00::/64'.

    Zwraca None dla: IPv4, pustych wartosci, smieci i prefiksu /0
    (gNMI podaje /0 dla leasingu 'Released' - to nie jest prawdziwy prefiks).
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (ipaddress.IPv6Network, ipaddress.IPv6Interface)):
        network = value.network if isinstance(value, ipaddress.IPv6Interface) else value
        return None if network.prefixlen == 0 else str(network)

    text = SUFFIX_RE.sub("", str(value).strip()).lower()
    if not text or text in ("-", "::", "none", "0", "n/a", "null"):
        return None
    if ":" not in text:                       # IPv4 nigdy nie jest prefiksem v6
        return None
    if "/" not in text:
        text += "/128"
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if network.version != 6 or network.prefixlen == 0:
        return None
    return str(network)


def iface_vlan(value):
    """VLAN z nazwy interfejsu: 'Virtual-Ethernet0/2/2.2912' -> 2912.

    Obsluguje tez 'vlan1426', 'Vlanif300', 'Eth-Trunk34.26'.
    'ppp240' -> None (to nie jest VLAN).
    """
    text = str(value or "").strip().lower()
    if not text:
        return None
    match = VLAN_DOT_RE.search(text)
    if match:
        return int(match.group(1))
    match = VLAN_NAME_RE.search(text)
    if match:
        return int(match.group(1))
    return None


def iface_parent(iface, inbound=None):
    """Interfejs globalny: dla accela 'inbound-if', inaczej nazwa interfejsu."""
    parent = str(inbound or "").strip().lower()
    if parent and parent not in ("-", "none"):
        return parent
    text = str(iface or "").strip().lower()
    return text or None


# ------------------------------------------------------------------ helpery: liczby
def parse_bytes_value(value):
    """Ruch/licznik -> int (bajty).

    '1.8 GiB' -> 1932735283, '48.7 GiB', '134.1 GiB', '788.8 KiB',
    '(0,1234)' / {'high':0,'low':1234} -> 1234, 12345 -> 12345.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                try:
                    return (int(value[high]) << 32) + int(
                        value.get("low") or value.get("Low") or 0)
                except (TypeError, ValueError):
                    return None
        for key in ("value", "bytes", "packets", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return None

    text = str(value).strip()
    if not text or text.lower() in ("-", "none", "n/a", "null"):
        return None

    match = COUNTER_RE.search(text)           # (high,low)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = _BYTES_RE.match(text)
    if not match:
        return None
    try:
        number = float(match.group(1).replace(",", "."))
    except ValueError:
        return None
    unit = (match.group(2) or "").lower()
    return int(round(number * _BYTE_UNITS.get(unit, 1)))


def parse_uptime_seconds(value):
    """Uptime w sekundach.

    accel: '85.06:13:44' (85 dni 06:13:44), NE: '21:45:14',
    '1 day, 02:03:04', '3600'.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)

    text = str(value).strip()
    if not text or text.lower() in ("-", "n/a", "unknown", "none"):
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


def parse_rate_value(value):
    """'358400/35840' | '1024(kbps)' -> 'down/up' w kbps (albo None)."""
    if value is None:
        return None
    numbers = re.findall(r"\d+", str(value))
    if len(numbers) >= 2:
        return "%s/%s" % (numbers[0], numbers[1])
    if len(numbers) == 1:
        return "%s/%s" % (numbers[0], numbers[0])
    return None


def extract_session_id(params):
    """Acct-Session-Id z parametrow routera (SSH, gNMI, accel)."""
    if not isinstance(params, dict):
        return None
    value = _pick(params, PARAM_ALIASES["session_id"])
    if value:
        return str(value).strip()
    for key in ("_session_id", "acct-session-id", "acctsessionid", "sid"):
        candidate = params.get(key)
        if candidate:
            return str(candidate).strip()
    return None


# ------------------------------------------------------------------ aliasy zgodnosci
# (rozne moduly uzywaly roznych nazw - zostawiamy wszystkie)
norm4 = clean_ip4
norm6 = norm_prefix
normalize_ipv4 = clean_ip4
normalize_prefix = norm_prefix
parse_uptime = parse_uptime_seconds
parse_rate = parse_rate_value
parse_bytes = parse_bytes_value
ip_network_safe = norm_prefix


# ------------------------------------------------------------------ internals
def _norm_key(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _raw_map(raw):
    return {_norm_key(k): v for k, v in (raw or {}).items()}


def _as_int(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = FIRST_INT_RE.match(str(value))
    return int(match.group()) if match else None


def _as_counter(value):
    """'(h,l)' | {'high':..,'low':..} | int | '1234' -> int (0 gdy brak)."""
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
                    return (int(value[high]) << 32) + int(
                        value.get("low") or value.get("Low") or 0)
                except (TypeError, ValueError):
                    return 0
        for sub in ("value", "bytes", "packets", "count"):
            if sub in value:
                return _as_counter(value[sub])
        return 0
    text = str(value)
    match = COUNTER_RE.search(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    return _as_int(text) or 0


def _as_hms(value):
    return parse_uptime_seconds(value)


# ------------------------------------------------------------------ model
@dataclass
class ClientPPPoE:
    id: object = None
    client_id: object = None
    session_id: str | None = None
    username: str = ""
    pppoe_ip: str = ""
    pppoe_ip6: str | None = None
    pppoe_ip6_dp: str | None = None
    mac: str = ""
    iface: str = ""
    parent_iface: str | None = None
    user_group: str | None = None
    band: str | None = None
    state: str | None = None
    started: bool | None = None
    canceled: bool | None = None
    renounced: bool | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    tx_pkts: int = 0
    uptime: int | None = None
    time_limit: int | None = None
    time_limit_src: str | None = None
    time_remain: int | None = None
    rates: dict = field(default_factory=dict)
    description: str | None = None
    firewall: list = field(default_factory=list)
    router: str | None = None
    router_kind: str | None = None
    router_group: str | None = None
    router_mode: str | None = None
    src: str | None = None
    raw: dict = field(default_factory=dict)
    db: dict = field(default_factory=dict)
    nat444: list = field(default_factory=list)
    nat1n: list = field(default_factory=list)
    collected_at: float | None = None
    seen_at: float | None = None

    # -------------------------------------------------------------- router
    def apply_huawei_params(self, params, kbyte_bytes=KILOBYTE_BYTES):
        """Uzupelnia User-Group, limit czasu, session_id i realtime."""
        if not params:
            return self
        group = clean_value(_pick(params, PARAM_ALIASES["user_group"]))
        if group:
            self.user_group = group
        limit, source = parse_time_limit(_pick(params, PARAM_ALIASES["time_limit"]))
        if limit is not None:
            self.time_limit = limit
            self.time_limit_src = source
        remain = first_int(_pick(params, PARAM_ALIASES["time_remain"]))
        if remain is not None:
            self.time_remain = remain
        sid = extract_session_id(params)
        if sid:
            self.session_id = sid
        if not self.uptime:
            self.uptime = parse_uptime_seconds(_pick(params, PARAM_ALIASES["uptime"]))
        for key, value in (params or {}).items():
            match = REALTIME_RE.match(str(key).strip())
            if not match:
                continue
            kbps = kbyte_per_min_to_kbps(value, kbyte_bytes)
            if kbps is not None:
                self.rates["%s_%s" % (match.group(1).lower(),
                                      match.group(2).lower())] = kbps
        return self

    def backfill_from_raw(self):
        """Uzupelnia braki na podstawie self.raw (SSH / gNMI / accel / telemetria).

        Idempotentne; wolane przy odczycie cache - predkosci, liczniki i uptime
        sa dostepne niezaleznie od tego, ktory builder wypelnil obiekt.
        """
        raw = self.raw or {}
        if not raw:
            return self
        m = _raw_map(raw)

        def get(name):
            return m.get(_norm_key(name))

        if not self.username:
            self.username = str(get("User name") or get("username") or "").strip().lower()
        if not self.session_id:
            sid = extract_session_id(raw) or get("acct-session-id") or get("acctsessionid")
            if sid:
                self.session_id = str(sid).strip()
        if not self.iface:
            self.iface = str(get("ifname") or get("User access interface")
                             or get("access-interface") or "").strip().lower()
        if not self.parent_iface:
            parent = (get("_inbound_if") or get("inbound-if") or get("inboundif")
                      or get("User access interface") or get("access-interface"))
            if parent:
                self.parent_iface = str(parent).strip().lower()
        if not self.user_group:
            group = clean_value(get("User-Group") or get("usr-grp-name"))
            if group:
                self.user_group = group
        if not self.uptime:
            self.uptime = parse_uptime_seconds(get("Online time (h:min:sec)")
                                               or get("acc-onlinetime")
                                               or get("online-time")
                                               or get("onlinetime"))

        # liczniki: SSH ("Down bytes number(high,low)") i gNMI (ip4-flw-dn-st-byt)
        if not self.rx_bytes:
            value = (_as_counter(get("Down bytes number(high,low)"))
                     + _as_counter(get("IPV6 Down bytes number(high,low)"))
                     + _as_counter(get("ip4-flw-dn-st-byt"))
                     + _as_counter(get("ip6-flw-dn-st-byt")))
            if not value:
                value = parse_bytes_value(get("rx-bytes-raw") or get("rx-bytes")
                                          or get("rx_bytes_raw")) or 0
            self.rx_bytes = int(value or 0)
        if not self.tx_bytes:
            value = (_as_counter(get("Up bytes number(high,low)"))
                     + _as_counter(get("IPV6 Up bytes number(high,low)"))
                     + _as_counter(get("ip4-flw-up-st-byt"))
                     + _as_counter(get("ip6-flw-up-st-byt")))
            if not value:
                value = parse_bytes_value(get("tx-bytes-raw") or get("tx-bytes")
                                          or get("tx_bytes_raw")) or 0
            self.tx_bytes = int(value or 0)
        if not self.rx_pkts:
            self.rx_pkts = int(_as_counter(get("Down packets number(high,low)"))
                               + _as_counter(get("IPV6 Down packets number(high,low)"))
                               + _as_counter(get("ip4-flw-dn-st-pkt"))
                               + _as_counter(get("ip6-flw-dn-st-pkt"))
                               + _as_counter(get("rx-pkts")))
        if not self.tx_pkts:
            self.tx_pkts = int(_as_counter(get("Up packets number(high,low)"))
                               + _as_counter(get("IPV6 Up packets number(high,low)"))
                               + _as_counter(get("ip4-flw-up-st-pkt"))
                               + _as_counter(get("ip6-flw-up-st-pkt"))
                               + _as_counter(get("tx-pkts")))

        # IPv6 ND i PD NIEZALEZNIE (klient moze miec tylko PD albo tylko ND)
        if not self.pppoe_ip6:
            self.pppoe_ip6 = norm_prefix(get("User IPv6 NDRA Prefix")
                                         or get("ipv6lla-addr-prefix")
                                         or get("ipv6lla-addr-pre") or get("ip6"))
        if not self.pppoe_ip6_dp:
            self.pppoe_ip6_dp = norm_prefix(get("User IPv6 PD Prefix")
                                            or get("ipv6-pd-addr-prefix")
                                            or get("ipv6-pd-addr-pre") or get("ip6-dp"))

        # IPv4: napraw ewentualne '10.16.66.51/32' i odrzuc smieci
        self.pppoe_ip = clean_ip4(self.pppoe_ip) or self.pppoe_ip

        # predkosci realtime (SSH: "16 kbyte/min", gNMI: ip4-acct-up-flw)
        if not self.rates:
            pairs = (
                ("ipv4_inbound", ("Ipv4 Realtime speed inbound", "ip4-acct-up-flw")),
                ("ipv4_outbound", ("Ipv4 Realtime speed outbound", "ip4-acct-dn-flw")),
                ("ipv6_inbound", ("Ipv6 Realtime speed inbound", "ip6-acct-up-flw")),
                ("ipv6_outbound", ("Ipv6 Realtime speed outbound", "ip6-acct-dn-flw")),
            )
            for key, names in pairs:
                value = get(names[0])
                if value is None:
                    value = get(names[1])
                if value is None:
                    continue
                kbps = kbyte_per_min_to_kbps(value)
                if kbps is not None:
                    self.rates[key] = kbps
        return self

    # -------------------------------------------------------------- baza
    def merge_db(self, other):
        """Uzupelnia braki danymi z bazy (ISAS/MMS) - MUTUJE self."""
        if other is None:
            return self
        if self.client_id is None:
            self.client_id = getattr(other, "client_id", None)
        if not self.description:
            self.description = getattr(other, "description", None)
        if not self.band:
            self.band = getattr(other, "band", None)
        if self.started is None:
            self.started = getattr(other, "started", None)
        merged = dict(self.db or {})
        for key in ("id", "client_id", "username", "description", "band",
                    "started", "src"):
            value = getattr(other, key, None)
            if value is not None:
                merged[key] = value
        merged.setdefault("src", getattr(other, "src", None))
        previous = (self.db or {}).get("customer")
        if previous and "customer" not in merged:
            merged["customer"] = previous
        self.db = merged
        return self

    def merge_customer(self, customer):
        if not customer:
            return self
        data = dict(self.db or {})
        data["customer"] = customer
        self.db = data
        return self

    # -------------------------------------------------------------- predkosci
    def rate(self, family="ipv4", direction="inbound"):
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        """Realtime download [kbps] = 'outbound' na NE8000 (ruch do klienta)."""
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        """Realtime upload [kbps] = 'inbound' na NE8000 (ruch od klienta)."""
        return self.rate(family, "inbound")

    @property
    def download_kbps(self):
        return (self.rate_download("ipv4") or 0) + (self.rate_download("ipv6") or 0)

    @property
    def upload_kbps(self):
        return (self.rate_upload("ipv4") or 0) + (self.rate_upload("ipv6") or 0)

    def rate_text(self, family=None):
        if family:
            down = self.rate_download(family)
            up = self.rate_upload(family)
            if down is None and up is None:
                return "-"
            return "download %s / upload %s kbps" % (down or 0, up or 0)
        if not self.rates:
            return "-"
        return "download %s / upload %s kbps" % (self.download_kbps,
                                                 self.upload_kbps)

    def band_pair(self):
        if not self.band:
            return None, None
        try:
            down, up = str(self.band).split("/")[:2]
            return int(float(down)), int(float(up))
        except (ValueError, AttributeError):
            return None, None

    def band_text(self):
        down, up = self.band_pair()
        if down is None and up is None:
            return "-"
        return "%s/%s kbps" % (down, up)

    def db_band(self):
        value = (self.db or {}).get("band") or None
        if not value:
            return "-"
        try:
            down, up = str(value).split("/")[:2]
            return "%s/%s kbps" % (int(float(down)), int(float(up)))
        except (ValueError, AttributeError):
            return str(value)

    # -------------------------------------------------------------- czas
    def time_limit_text(self):
        if self.time_limit is None:
            return "-"
        text = "%s s = %s" % (self.time_limit, human_duration_long(self.time_limit))
        if self.time_limit_src:
            text += " [%s]" % self.time_limit_src
        return text

    def time_remain_text(self):
        if self.time_remain is None:
            return "-"
        return "%s s = %s" % (self.time_remain, human_duration_long(self.time_remain))

    def time_used(self):
        if self.time_limit is None or self.time_remain is None:
            return None
        return max(0, self.time_limit - self.time_remain)

    def time_used_text(self):
        used = self.time_used()
        if used is None:
            return "-"
        return "%s s = %s" % (used, human_duration_long(used))

    def uptime_human(self):
        return human_duration(self.uptime)

    def connected_at(self):
        if not self.uptime:
            return None
        return (datetime.now() - timedelta(seconds=int(self.uptime))
                ).strftime("%Y-%m-%d %H:%M:%S")

    # -------------------------------------------------------------- NAT
    def nat_active(self):
        active = [n for n in self.nat444 if n.get("active")]
        if not active:
            return None
        item = active[0]
        return "%s:%s-%s" % (item.get("public_ip"), item.get("port_start"),
                             item.get("port_end"))

    def raw_rows(self):
        return [[k, v] for k, v in sorted(self.raw.items())
                if not str(k).startswith("_")]

    # -------------------------------------------------------------- serializacja
    def to_dict(self, include_raw=True):
        data = asdict(self)
        data["uptime_human"] = self.uptime_human()
        data["band"] = self.band
        data["firewall"] = list(self.firewall or [])
        data["download_kbps"] = self.download_kbps
        data["upload_kbps"] = self.upload_kbps
        if not include_raw:
            data["raw"] = {}
        return data

    @classmethod
    def from_dict(cls, data):
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in (data or {}).items() if k in known})

    def short(self):
        return "%s@%s band=%s src=%s" % (self.username, self.pppoe_ip,
                                         self.band, self.src)

    def __repr__(self):
        return "<ClientPPPoE %s>" % self.short()


# ------------------------------------------------------------------ selftest
def _selftest():
    ok = True

    def check(name, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-42s %s" % (name, detail))
        else:
            ok = False
            print("[FAIL] %-42s %s" % (name, detail))

    check("clean_ip4 proste", clean_ip4("10.16.66.51") == "10.16.66.51")
    check("clean_ip4 /32", clean_ip4("10.16.66.51/32") == "10.16.66.51")
    check("clean_ip4 (Radius)", clean_ip4("10.16.66.51(Radius)") == "10.16.66.51")
    check("clean_ip4 MAC -> None", clean_ip4("f4:92:bf:ab:35:b8") is None)
    check("clean_ip4 broadcast -> None", clean_ip4("255.255.255.255") is None)
    check("clean_ip4 0.0.0.0 -> None", clean_ip4("0.0.0.0") is None)
    check("clean_ip4 IPv6 -> None", clean_ip4("2a00:c020::1") is None)

    check("norm_prefix /64", norm_prefix("2a00:c020:80fe:11e7::/64")
          == "2a00:c020:80fe:11e7::/64")
    check("norm_prefix host", norm_prefix("2A00:C020:80FE:11E7::1")
          == "2a00:c020:80fe:11e7::1/128")
    check("norm_prefix /0 -> None", norm_prefix("2a00:c020:80fe:11e7::/0") is None)
    check("norm_prefix IPv4 -> None", norm_prefix("178.219.142.203") is None)
    check("norm_prefix smiec -> None", norm_prefix("-") is None)

    check("iface_vlan NE", iface_vlan("Virtual-Ethernet0/2/2.2912") == 2912)
    check("iface_vlan accel", iface_vlan("vlan1426") == 1426)
    check("iface_vlan vlanif", iface_vlan("Vlanif300") == 300)
    check("iface_vlan trunk", iface_vlan("Eth-Trunk34.26") == 26)
    check("iface_vlan ppp -> None", iface_vlan("ppp240") is None)

    check("parse_bytes GiB", parse_bytes_value("1.8 GiB") == int(round(1.8 * 1024 ** 3)),
          str(parse_bytes_value("1.8 GiB")))
    check("parse_bytes KiB", parse_bytes_value("788.8 KiB") == int(round(788.8 * 1024)))
    check("parse_bytes int", parse_bytes_value(12345) == 12345)
    check("parse_bytes counter", parse_bytes_value("(0,1234)") == 1234)
    check("parse_bytes dict",
          parse_bytes_value({"high": 1, "low": 2}) == (1 << 32) + 2)

    check("uptime accel", parse_uptime_seconds("85.06:13:44")
          == 85 * 86400 + 6 * 3600 + 13 * 60 + 44)
    check("uptime NE", parse_uptime_seconds("21:45:14")
          == 21 * 3600 + 45 * 60 + 14)
    check("uptime 1 day", parse_uptime_seconds("1 day, 02:03:04")
          == 86400 + 2 * 3600 + 3 * 60 + 4)

    check("rate", parse_rate_value("358400/35840") == "358400/35840")
    check("rate jedno", parse_rate_value("1024") == "1024/1024")

    check("session_id",
          extract_session_id({"Accounting session ID": "AGR34-AAA"}) == "AGR34-AAA")
    check("session_id gNMI",
          extract_session_id({"acct-session-id": "AGR35-BBB"}) == "AGR35-BBB")

    check("iface_parent inbound",
          iface_parent("ppp240", "vlan1426") == "vlan1426")
    check("iface_parent fallback", iface_parent("GE0/1.10") == "ge0/1.10")

    check("clean_mac", clean_mac("d4:b7:09:cb:d5:5c") == "d4b709cbd55c")

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        sys.exit(_selftest())
    print(__doc__)
    sys.exit(0)