"""Model sesji PPPoE: dane z routera + bazy + NAT + realtime (dla NE i accela).

Konwencje:
  band        - kanonicznie "down/up" w kbps (z routera)
  uptime      - ZAWSZE sekundy
  rates       - {'ipv4_inbound': kbps, ...}
                inbound  = upload (od klienta),  outbound = download (do klienta)
  rx_bytes    - od klienta (upload),   tx_bytes - do klienta (download)
  iface       - interfejs klienta (NE: ve0/1/2.2938, accel: ppp240)
  uplink_iface- interfejs zbiorczy (accel: vlan1408, NE: to samo co iface)
  vlan        - numer VLAN (accel: z vlanXXXX, NE: pevlan)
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
VLAN_RE = re.compile(r"^(?:vlan|ve|virtual-ethernet)[^\d]*(\d+)", re.I)
SUBIF_RE = re.compile(r"\.(\d{1,4})$")

PARAM_ALIASES = {
    "user_group": ("User-Group", "User Group", "User-group", "UserGroup", "User group"),
    "time_limit": ("Session time limit", "Session-time-limit", "Session Time Limit"),
    "time_remain": ("Time remained(s)", "Time remained", "Time remain(s)"),
    "session_id": ("Accounting session ID", "acct-session-id", "session_id",
                   "acct_session_id", "acctsessionid"),
}

_TIME_UNITS = (("day", 86400), ("hour", 3600), ("hr", 3600), ("min", 60), ("sec", 1))


# ------------------------------------------------------------------ formatowanie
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
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    match = FIRST_INT_RE.match(str(value))
    return int(match.group()) if match else None


def kbyte_per_min_to_kbps(value, kbyte_bytes=KILOBYTE_BYTES):
    number = first_int(value)
    if number is None:
        return None
    return int(round(number * float(kbyte_bytes) * 8.0 / 60.0 / 1000.0))


def clean_value(value):
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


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
    for name, mult in _TIME_UNITS:
        if name in head:
            number *= mult
            break
    return number, source


# ------------------------------------------------------------------ IPv4 / IPv6 / VLAN
def clean_ip4(value):
    """'10.0.0.1(Radius)' / '10.0.0.1/32' -> '10.0.0.1'."""
    if value is None:
        return None
    text = clean_value(value)
    if not text:
        return None
    text = str(text).split("/")[0].strip()
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


def norm_prefix(value, default_prefix=64):
    """Prefiks IPv6 zawsze w postaci sieci; /0 (leasing 'Released' w gNMI) -> /64."""
    if value is None:
        return None
    text = clean_value(value)
    if not text:
        return None
    text = str(text).strip().lower()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        try:
            net = ipaddress.ip_network(text + "/128", strict=False)
        except ValueError:
            return None
    if net.prefixlen == 0:
        net = ipaddress.ip_network("%s/%d" % (net.network_address, default_prefix),
                                   strict=False)
    return str(net)


def iface_vlan(name):
    """'vlan1408' -> 1408,  've0/1/2.2938' -> 2938."""
    if not name:
        return None
    text = str(name).strip()
    sub = SUBIF_RE.search(text)
    if sub:
        try:
            return int(sub.group(1))
        except ValueError:
            return None
    match = VLAN_RE.match(text)
    if match:
        try:
            return int(match.group(1))
        except ValueError:
            return None
    return None


def parse_bytes_value(value):
    """Licznik: int / '1234' / '8.5 GiB' / '(0,1234)' -> int (bajty)."""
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
                    return (int(value[high]) << 32) + int(value.get("low")
                                                            or value.get("Low") or 0)
                except (TypeError, ValueError):
                    return 0
        return 0
    text = str(value).strip()
    pair = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
    if pair:
        return (int(pair.group(1)) << 32) + int(pair.group(2))
    match = re.match(r"^\s*([\d.,]+)\s*([KMGTPE]?i?B)?\s*$", text, re.I)
    if not match:
        digits = re.search(r"\d+", text)
        return int(digits.group()) if digits else 0
    number = float(match.group(1).replace(",", "."))
    unit = (match.group(2) or "").lower()
    mult = {"": 1, "b": 1, "kb": 1000, "kib": 1024, "mb": 1000 ** 2, "mib": 1024 ** 2,
            "gb": 1000 ** 3, "gib": 1024 ** 3, "tb": 1000 ** 4, "tib": 1024 ** 4,
            "pb": 1000 ** 5, "pib": 1024 ** 5}.get(unit, 1)
    return int(number * mult)


def extract_session_id(params):
    if not isinstance(params, dict):
        return None
    for key in ("Accounting session ID", "acct-session-id", "session_id",
                "acct_session_id", "acctsessionid", "_session_id"):
        value = params.get(key)
        if value:
            return str(value).strip()
    raw = params.get("raw") or {}
    if isinstance(raw, dict):
        for key in ("_session_id", "Accounting session ID", "acct-session-id"):
            value = raw.get(key)
            if value:
                return str(value).strip()
    return None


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
    iface: str = ""                    # interfejs klienta
    uplink_iface: str | None = None    # interfejs zbiorczy (vlanXXXX / VE...)
    vlan: int | None = None
    user_group: str | None = None
    band: str | None = None            # "down/up" kbps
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

    # -------------------------------------------------------------- normalizacja
    def normalize(self):
        self.pppoe_ip = clean_ip4(self.pppoe_ip) or (self.pppoe_ip or "")
        self.pppoe_ip6 = norm_prefix(self.pppoe_ip6)
        self.pppoe_ip6_dp = norm_prefix(self.pppoe_ip6_dp)
        self.iface = (self.iface or "").strip().lower()
        if not self.uplink_iface:
            self.uplink_iface = self.iface or None
        else:
            self.uplink_iface = self.uplink_iface.strip().lower()
        if self.vlan is None:
            self.vlan = iface_vlan(self.uplink_iface or self.iface)
        return self

    @property
    def group_iface(self):
        """Klucz grupowania statystyk per interfejs zbiorczy."""
        return (self.uplink_iface or self.iface or "-")

    # -------------------------------------------------------------- huawei params
    def apply_huawei_params(self, params, kbyte_bytes=KILOBYTE_BYTES):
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
        if sid and not self.session_id:
            self.session_id = sid
        for key, value in (params or {}).items():
            match = REALTIME_RE.match(str(key).strip())
            if not match:
                continue
            kbps = kbyte_per_min_to_kbps(value, kbyte_bytes)
            if kbps is not None:
                self.rates["%s_%s" % (match.group(1).lower(),
                                      match.group(2).lower())] = kbps
        return self.normalize()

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
        if not self.session_id:
            self.session_id = getattr(other, "session_id", None)
        merged = dict(self.db or {})
        for key in ("id", "client_id", "username", "description", "band",
                    "started", "src"):
            value = getattr(other, key, None)
            if value is not None:
                merged[key] = value
        merged.setdefault("src", getattr(other, "src", None))
        if (self.db or {}).get("customer") and "customer" not in merged:
            merged["customer"] = self.db["customer"]
        self.db = merged
        return self

    def merge_customer(self, customer):
        if not customer:
            return self
        data = dict(self.db or {})
        data["customer"] = customer
        self.db = data
        return self

    # -------------------------------------------------------------- realtime
    def rate(self, family="ipv4", direction="inbound"):
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        return self.rate(family, "inbound")

    @property
    def download_kbps(self):
        return ((self.rate_download("ipv4") or 0) + (self.rate_download("ipv6") or 0))

    @property
    def upload_kbps(self):
        return ((self.rate_upload("ipv4") or 0) + (self.rate_upload("ipv6") or 0))

    def rate_text(self, family=None):
        if family:
            down = self.rate_download(family)
            up = self.rate_upload(family)
            if down is None and up is None:
                return "-"
            return "down %s / up %s kbps" % (down or 0, up or 0)
        if not self.rates:
            return "-"
        return "down %s / up %s kbps" % (self.download_kbps, self.upload_kbps)

    def apply_deltas(self, prev, dt):
        """prev=(rx,tx,ipv4_rx,ipv4_tx) z poprzedniego cyklu -> uzupełnia rates.

        rx = od klienta (upload/inbound), tx = do klienta (download/outbound).
        """
        try:
            dt = float(dt)
        except (TypeError, ValueError):
            return self
        if dt <= 0 or not prev:
            return self
        try:
            p_rx, p_tx = int(prev[0]), int(prev[1])
        except (TypeError, IndexError, ValueError):
            return self
        rx, tx = int(self.rx_bytes or 0), int(self.tx_bytes or 0)
        if rx >= p_rx:
            kbps = (rx - p_rx) * 8.0 / dt / 1000.0
            self.rates.setdefault("ipv4_inbound", int(round(kbps)))
        if tx >= p_tx:
            kbps = (tx - p_tx) * 8.0 / dt / 1000.0
            self.rates.setdefault("ipv4_outbound", int(round(kbps)))
        return self

    # -------------------------------------------------------------- band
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
        return [[k, v] for k, v in sorted(self.raw.items()) if not str(k).startswith("_")]

    # -------------------------------------------------------------- serializacja
    def to_dict(self, include_raw=True):
        data = asdict(self)
        data["uptime_human"] = self.uptime_human()
        data["firewall"] = list(self.firewall or [])
        data["download_kbps"] = self.download_kbps
        data["upload_kbps"] = self.upload_kbps
        data["rx_total"] = int(self.rx_bytes or 0)
        data["tx_total"] = int(self.tx_bytes or 0)
        data["group_iface"] = self.group_iface
        if not include_raw:
            data["raw"] = {}
        return data

    @classmethod
    def from_dict(cls, data):
        known = set(cls.__dataclass_fields__)
        obj = cls(**{k: v for k, v in (data or {}).items() if k in known})
        return obj.normalize()

    def short(self):
        return "%s@%s band=%s src=%s" % (self.username, self.pppoe_ip, self.band, self.src)

    def __repr__(self):
        return "<ClientPPPoE %s>" % self.short()


# ----------------------------------------------------------------