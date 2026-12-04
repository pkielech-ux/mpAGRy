"""Model sesji PPPoE + normalizacja danych routera, gNMI i bazy."""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta


KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)
MODULE_PREFIX_RE = re.compile(r"^[a-z0-9-]+:(?=[A-Za-z])")
ALNUM_RE = re.compile(r"[^a-z0-9]+")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
REALTIME_RE = re.compile(r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$", re.I)


def _nk(value):
    """Normalizuje nazwę klucza YANG/CLI do porównania."""
    text = MODULE_PREFIX_RE.sub("", str(value or "").strip())
    return ALNUM_RE.sub("", text.lower())


def _pick(params, names):
    if not params:
        return None
    for name in names:
        if name in params and params[name] not in (None, ""):
            return params[name]
    normalized = {_nk(k): v for k, v in params.items()}
    for name in names:
        value = normalized.get(_nk(name))
        if value not in (None, ""):
            return value
    # gNMI czasem zwraca pełną ścieżkę jako klucz.
    for key, value in params.items():
        key_norm = _nk(key)
        for name in names:
            if key_norm.endswith(_nk(name)) and value not in (None, ""):
                return value
    return None


def first_int(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = FIRST_INT_RE.match(str(value))
    return int(match.group()) if match else None


def clean_value(value):
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def clean_ip4(value):
    if value is None:
        return None
    text = str(value).strip().split("/", 1)[0]
    if text in ("", "-", "0.0.0.0", "255.255.255.255"):
        return None
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


def norm_prefix(value):
    """Sieć IPv6. Prefiks /0 jest traktowany jako /64 (zachowanie gNMI)."""
    text = clean_value(value)
    if not text:
        return None
    low = text.lower()
    if low in ("::", "::/0", "invalid", "released"):
        return None
    try:
        network = ipaddress.IPv6Network(low, strict=False)
        if network.prefixlen == 0:
            return str(ipaddress.IPv6Network(
                "%s/64" % network.network_address, strict=False))
        return str(network)
    except ValueError:
        return None


def norm_mac(value):
    text = str(value or "").strip().lower()
    if not text or text in ("-", "0", "none"):
        return ""
    digits = re.sub(r"[^0-9a-f]", "", text)
    return digits if len(digits) == 12 else text


def parse_bytes_value(value):
    """Wartość licznika: int, '(high,low)', {high,low}, '8.5 GiB', '12345'."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict):
        for high in ("high", "High", "hi"):
            if high in value:
                low = value.get("low", value.get("Low", 0)) or 0
                try:
                    return (int(value[high]) << 32) + int(low)
                except (TypeError, ValueError):
                    return None
        for key in ("value", "bytes", "packets", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return None

    text = str(value).strip()
    match = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*"
                         r"(b|kb|kib|mb|mib|gb|gib|tb|tib|pib)?",
                         text, re.I)
    if not match:
        return first_int(text)
    number = float(match.group(1))
    unit = (match.group(2) or "b").lower()
    multiplier = {
        "b": 1,
        "kb": 1000, "kib": 1024,
        "mb": 1000 ** 2, "mib": 1024 ** 2,
        "gb": 1000 ** 3, "gib": 1024 ** 3,
        "tb": 1000 ** 4, "tib": 1024 ** 4,
        "pib": 1024 ** 5,
    }.get(unit, 1)
    return int(number * multiplier)


def kbyte_per_min_to_kbps(value):
    number = first_int(value)
    if number is None:
        return None
    return int(round(number * float(KILOBYTE_BYTES) * 8.0 / 60.0 / 1000.0))


def human_duration(seconds):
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
    if seconds is None:
        return None
    try:
        seconds = abs(int(seconds))
    except (TypeError, ValueError):
        return None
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
    return " ".join(parts)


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


def hms_to_seconds(value):
    try:
        h, m, s = (int(x) for x in str(value).split(":"))
    except (AttributeError, ValueError):
        return None
    return h * 3600 + m * 60 + s


def parse_time_limit(value):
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
    for name, multiplier in (("day", 86400), ("hour", 3600),
                             ("hr", 3600), ("min", 60), ("sec", 1)):
        if name in head:
            number *= multiplier
            break
    return number, source


PARAM_ALIASES = {
    "session_id": (
        "Accounting session ID", "acct-session-id", "session_id",
        "acct_session_id", "acctsessionid", "session-id",
    ),
    "user_group": (
        "User-Group", "User Group", "User-group", "UserGroup",
        "usr-grp-name", "group-name", "user group",
    ),
    "time_limit": (
        "Session time limit", "Session-time-limit", "Session Time Limit",
        "Session-time limit", "tim-limt",
    ),
    "time_remain": (
        "Time remained(s)", "Time remained", "Time remain(s)",
        "Time Remained(s)", "Time remained (s)", "tim-remain",
    ),
    "online_time": (
        "Online time (h:min:sec)", "acc-onlinetime", "Online time",
    ),
    "access_start": (
        "Access start time", "acc-starttime", "Accounting start time",
    ),
    "ipv4": (
        "User IP address", "access-ipaddress", "ip-address", "framed-ip-address",
    ),
    "ipv6_nd": (
        "User IPv6 NDRA Prefix", "ipv6lla-addr-prefix", "ndra-prefix",
        "Framed-IPv6-Prefix",
    ),
    "ipv6_pd": (
        "User IPv6 PD Prefix", "ipv6-pd-addr-prefix", "pd-prefix",
        "Delegated-IPv6-Prefix",
    ),
    "iface": (
        "User access interface", "access-interface", "ifname", "interface",
    ),
    "inbound_if": ("inbound-if", "parent-if", "parent-interface"),
    "mac": ("User MAC", "access-mac-address", "calling-station-id", "mac-address"),
    "band_down": ("Outbound cir", "sq-cir", "outbound-cir"),
    "band_up": ("Inbound cir", "car-cir", "inbound-cir"),
    "state": ("State", "user-state", "access-state"),
    "access_type": ("User access type", "access-type", "type"),
}

REALTIME_ALIASES = {
    "Ipv4 Realtime speed inbound": (
        "Ipv4 Realtime speed inbound", "ip4-acct-up-flw",
    ),
    "Ipv4 Realtime speed outbound": (
        "Ipv4 Realtime speed outbound", "ip4-acct-dn-flw",
    ),
    "Ipv6 Realtime speed inbound": (
        "Ipv6 Realtime speed inbound", "ip6-acct-up-flw",
    ),
    "Ipv6 Realtime speed outbound": (
        "Ipv6 Realtime speed outbound", "ip6-acct-dn-flw",
    ),
}

COUNTER_ALIASES = {
    "Up bytes number(high,low)": (
        "Up bytes number(high,low)", "ip4-flw-up-st-byt",
    ),
    "Down bytes number(high,low)": (
        "Down bytes number(high,low)", "ip4-flw-dn-st-byt",
    ),
    "Up packets number(high,low)": (
        "Up packets number(high,low)", "ip4-flw-up-st-pkt",
    ),
    "Down packets number(high,low)": (
        "Down packets number(high,low)", "ip4-flw-dn-st-pkt",
    ),
    "IPV6 Up bytes number(high,low)": (
        "IPV6 Up bytes number(high,low)", "ip6-flw-up-st-byt",
    ),
    "IPV6 Down bytes number(high,low)": (
        "IPV6 Down bytes number(high,low)", "ip6-flw-dn-st-byt",
    ),
    "IPV6 Up packets number(high,low)": (
        "IPV6 Up packets number(high,low)", "ip6-flw-up-st-pkt",
    ),
    "IPV6 Down packets number(high,low)": (
        "IPV6 Down packets number(high,low)", "ip6-flw-dn-st-pkt",
    ),
}


def extract_session_id(params):
    value = clean_value(_pick(params, PARAM_ALIASES["session_id"]))
    if value:
        return str(value).strip()
    raw = (params or {}).get("raw") or {}
    for key in ("_session_id", "Accounting session ID", "acct-session-id"):
        if raw.get(key):
            return str(raw[key]).strip()
    return None


def iface_vlan(client):
    """VLAN/interfejs nadrzędny używany w statystykach."""
    if client is None:
        return None
    for attr in ("parent_iface", "inbound_if"):
        value = getattr(client, attr, None)
        if value:
            return str(value).lower()
    raw = getattr(client, "raw", {}) or {}
    value = raw.get("inbound-if") or raw.get("inbound_if")
    if value:
        return str(value).lower()
    return getattr(client, "iface", None)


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
    inbound_if: str | None = None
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
    connected_since: str | None = None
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

    def normalize(self):
        self.username = str(self.username or "").lower()
        self.mac = norm_mac(self.mac)
        self.pppoe_ip = clean_ip4(self.pppoe_ip) or self.pppoe_ip
        self.pppoe_ip6 = norm_prefix(self.pppoe_ip6)
        self.pppoe_ip6_dp = norm_prefix(self.pppoe_ip6_dp)
        if self.iface:
            self.iface = str(self.iface).lower()
        if self.parent_iface:
            self.parent_iface = str(self.parent_iface).lower()
        if self.inbound_if:
            self.inbound_if = str(self.inbound_if).lower()
        return self

    # -------------------------------------------------------------- gNMI / router
    def apply_huawei_params(self, params):
        if not params:
            return self
        sid = extract_session_id(params)
        if sid:
            self.session_id = sid
        group = clean_value(_pick(params, PARAM_ALIASES["user_group"]))
        if group:
            self.user_group = group

        limit, source = parse_time_limit(_pick(params, PARAM_ALIASES["time_limit"]))
        if limit is not None:
            self.time_limit, self.time_limit_src = limit, source
        remain = first_int(_pick(params, PARAM_ALIASES["time_remain"]))
        if remain is not None:
            self.time_remain = remain

        if self.uptime is None:
            self.uptime = hms_to_seconds(_pick(params, PARAM_ALIASES["online_time"]))
        if not self.connected_since:
            self.connected_since = clean_value(
                _pick(params, PARAM_ALIASES["access_start"]))

        for key, aliases in REALTIME_ALIASES.items():
            value = _pick(params, aliases)
            if value is not None:
                kbps = kbyte_per_min_to_kbps(value)
                if kbps is not None:
                    self.rates[key] = kbps

        for field_name, aliases in COUNTER_ALIASES.items():
            value = _pick(params, aliases)
            number = parse_bytes_value(value)
            if number is not None and not getattr(self, field_name):
                setattr(self, field_name, number)

        if not self.parent_iface:
            self.parent_iface = clean_value(_pick(params, PARAM_ALIASES["inbound_if"]))
        if not self.inbound_if:
            self.inbound_if = self.parent_iface
        if not self.iface:
            self.iface = clean_value(_pick(params, PARAM_ALIASES["iface"]))
        if not self.mac:
            self.mac = norm_mac(_pick(params, PARAM_ALIASES["mac"]))
        if not self.state:
            self.state = clean_value(_pick(params, PARAM_ALIASES["state"]))
        return self

    def backfill_from_raw(self):
        """Uzupełnia braki danych, nie nadpisując poprawnych wartości."""
        if not self.raw:
            return self
        self.apply_huawei_params(self.raw)

        for field_name, aliases in COUNTER_ALIASES.items():
            value = _pick(self.raw, aliases)
            number = parse_bytes_value(value)
            if number is not None and not getattr(self, field_name):
                setattr(self, field_name, number)

        if self.uptime is None:
            self.uptime = hms_to_seconds(_pick(self.raw, PARAM_ALIASES["online_time"]))
        if not self.connected_since:
            self.connected_since = clean_value(
                _pick(self.raw, PARAM_ALIASES["access_start"]))
        if not self.parent_iface:
            self.parent_iface = clean_value(
                _pick(self.raw, PARAM_ALIASES["inbound_if"]))
        if not self.inbound_if:
            self.inbound_if = self.parent_iface
        return self

    def apply_deltas(self, previous, elapsed):
        """Liczy przepływ [kbps] z różnicy liczników (fallback przy braku rate)."""
        try:
            elapsed = float(elapsed)
        except (TypeError, ValueError):
            return self
        if elapsed <= 0 or not previous:
            return self

        previous_rx, previous_tx = previous
        rx_delta = max(0, int(self.rx_bytes or 0) - int(previous_rx or 0))
        tx_delta = max(0, int(self.tx_bytes or 0) - int(previous_tx or 0))

        if self.rate("ipv4", "outbound") is None:
            self.rates["ipv4_outbound"] = int(rx_delta * 8 / 1000 / elapsed)
        if self.rate("ipv4", "inbound") is None:
            self.rates["ipv4_inbound"] = int(tx_delta * 8 / 1000 / elapsed)
        return self

    # -------------------------------------------------------------- baza
    def merge_db(self, other):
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
        previous_customer = (self.db or {}).get("customer")
        if previous_customer and "customer" not in merged:
            merged["customer"] = previous_customer
        self.db = merged
        return self

    def merge_customer(self, customer):
        if not customer:
            return self
        data = dict(self.db or {})
        data["customer"] = customer
        self.db = data
        return self

    # -------------------------------------------------------------- prędkości
    def rate(self, family="ipv4", direction="inbound"):
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        return self.rate(family, "inbound")

    @property
    def download_kbps(self):
        return (self.rate_download("ipv4") or 0) + (self.rate_download("ipv6") or 0)

    @property
    def upload_kbps(self):
        return (self.rate_upload("ipv4") or 0) + (self.rate_upload("ipv6") or 0)

    def rate_text(self, family=None):
        if family:
            down, up = self.rate_download(family), self.rate_upload(family)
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
            down, up = str(self.band).split("/", 1)
            return int(float(down)), int(float(up))
        except (ValueError, AttributeError):
            return None, None

    def band_text(self):
        down, up = self.band_pair()
        return "-" if down is None and up is None else "%s/%s kbps" % (down, up)

    def db_band(self):
        value = (self.db or {}).get("band")
        if not value:
            return "-"
        try:
            down, up = str(value).split("/", 1)
            return "%s/%s kbps" % (int(float(down)), int(float(up)))
        except (ValueError, AttributeError):
            return str(value)

    # -------------------------------------------------------------- czas
    def time_limit_text(self):
        if self.time_limit is None:
            return "-"
        text = "%s s = %s" % (self.time_limit,
                              human_duration_long(self.time_limit))
        return text + (" [%s]" % self.time_limit_src if self.time_limit_src else "")

    def time_remain_text(self):
        if self.time_remain is None:
            return "-"
        return "%s s = %s" % (self.time_remain,
                              human_duration_long(self.time_remain))

    def time_used(self):
        if self.time_limit is None or self.time_remain is None:
            return None
        return max(0, self.time_limit - self.time_remain)

    def time_used_text(self):
        used = self.time_used()
        return "-" if used is None else "%s s = %s" % (
            used, human_duration_long(used))

    def uptime_human(self):
        return human_duration(self.uptime)

    def connected_at(self):
        if self.connected_since:
            return self.connected_since
        if not self.uptime:
            return None
        return (datetime.now() - timedelta(seconds=int(self.uptime))
                ).strftime("%Y-%m-%d %H:%M:%S")

    # -------------------------------------------------------------- NAT / serializacja
    def nat_active(self):
        active = [item for item in self.nat444 if item.get("active")]
        if not active:
            return None
        item = active[0]
        return "%s:%s-%s" % (item.get("public_ip"), item.get("port_start"),
                             item.get("port_end"))

    def raw_rows(self):
        return [[key, value] for key, value in sorted(self.raw.items())
                if not str(key).startswith("_")]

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
        return cls(**{key: value for key, value in (data or {}).items()
                      if key in known})

    def short(self):
        return "%s@%s band=%s src=%s" % (self.username, self.pppoe_ip,
                                         self.band, self.src)

    def __repr__(self):
        return "<ClientPPPoE %s>" % self.short()