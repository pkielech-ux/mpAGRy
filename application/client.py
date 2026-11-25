"""application/client.py

Model sesji PPPoE: dane z routera (raw) + bazy (db) + NAT + realtime.

Konwencje (trzymaj je wszędzie - porównania i GUI na tym stoją):
  band      = "down/up" w kbps (zawsze), np. "614400/102400"
  uptime    = sekundy (accel "58.12:41:32" -> 58*86400+12:41:32)
  rx_bytes  = ruch DO klienta  (Down bytes)  -> "download"
  tx_bytes  = ruch OD klienta  (Up bytes)    -> "upload"
  rates     = {"ipv4_inbound": kbps, ...} w terminologii routera:
              inbound  = OD klienta  = upload
              outbound = DO klienta  = download
  IPv6      = zawsze postać sieci ("2a00:...::/64"); artefakt "/0" z leasingu
              'Released' normalizujemy na /64.

Poprawki (v30):
  * _as_float / _as_int (brakowało -> NameError w nowszych modułach)
  * extract_session_id() (używane przez actions.py i router.py)
  * normalize_ip4 / normalize_ip6_prefix - maska 255.255.255.255 NIGDY nie
    trafia do pppoe_ip, prefiks "/0" nie trafia do porównania
  * "started_at" (Access start time) - poprawne "połączony od" dla gNMI
  * "inbound_if" - interfejs wejściowy (accel: vlanXXXX), do statystyk per iface
  * PD nie jest usuwane gdy brak ND (accel ma sesje tylko z PD!)
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

# 1 "kbyte" z display access-user -> bajty (Huawei liczy 1 kbyte = 1024 B)
KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)

REALTIME_RE = re.compile(r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$",
                         re.I)
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
PREFIX_RE = re.compile(r"^([0-9a-fA-F:.]+)/(\d{1,3})$")
MAC_RE = re.compile(r"[^0-9a-f]+")

MASK_VALUES = {"255.255.255.255", "255.255.255.0", "255.255.255.128",
               "255.255.254.0", "255.255.0.0", "255.0.0.0", "0.0.0.0"}

PARAM_ALIASES = {
    "user_group": ("User-Group", "User Group", "User-group", "UserGroup",
                   "User group"),
    "time_limit": ("Session time limit", "Session-time-limit",
                   "Session Time Limit", "Session-time limit"),
    "time_remain": ("Time remained(s)", "Time remained", "Time remain(s)",
                    "Time Remained(s)", "Time remained (s)"),
    "session_id": ("Accounting session ID", "acct-session-id", "session_id",
                   "acct_session_id", "acctsessionid"),
    "started_at": ("Access start time", "access_start_time"),
}

SESSION_KEYS = ("Accounting session ID", "acct-session-id", "acct_session_id",
                "acctsessionid", "session_id", "sid")

_TIME_UNITS = (("day", 86400), ("hour", 3600), ("hr", 3600), ("min", 60),
               ("sec", 1))


# ------------------------------------------------------------------ liczby (pkt 6)
def _as_float(value, default=None):
    """Bezpieczna konwersja na float ('1,5' / '12 kbps' / 12 -> 12.0)."""
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace(",", ".")
    if not text or text in ("-", "n/a"):
        return default
    match = re.match(r"^[-+]?\d+(?:\.\d+)?", text)
    if not match:
        return default
    try:
        return float(match.group())
    except ValueError:
        return default


def _as_int(value, default=None):
    number = _as_float(value)
    return default if number is None else int(number)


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


# ------------------------------------------------------------------ normalizacja
def normalize_ip4(value):
    """'10.0.0.1/32' -> '10.0.0.1'; maska/śmieć -> None."""
    if value in (None, ""):
        return None
    text = str(value).strip().split("/")[0].split("(")[0].strip()
    if text in MASK_VALUES or not IPV4_RE.match(text):
        return None
    return text


def normalize_ip6_prefix(value, default_len=64):
    """'2a00::1/0' -> '2a00::/64'; '' / '-' -> None."""
    if value in (None, ""):
        return None
    text = str(value).strip().lower().replace(" ", "")
    if text in ("-", "::", "none", "n/a"):
        return None
    match = PREFIX_RE.match(text)
    if match:
        address, length = match.group(1), int(match.group(2))
        if length == 0 or length > 128:
            length = default_len
        text = "%s/%d" % (address, length)
    try:
        import ipaddress
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def normalize_mac(value):
    text = str(value or "").strip().lower()
    if not text or text in ("-", "0"):
        return ""
    digits = MAC_RE.sub("", text)
    return digits if len(digits) == 12 else text


def normalize_band(value):
    """'614400/102400' | '512000/102400(kbps)' | 1024 -> 'down/up' [kbps]."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)):
        number = int(value)
        return "%d/%d" % (number, number)
    numbers = re.findall(r"\d+(?:\.\d+)?", str(value))
    if len(numbers) >= 2:
        return "%d/%d" % (int(float(numbers[0])), int(float(numbers[1])))
    if len(numbers) == 1:
        number = int(float(numbers[0]))
        return "%d/%d" % (number, number)
    return None


def extract_session_id(params):
    """Acct-Session-Id z parametrów (dict) albo z raw/_session_id."""
    if not params:
        return None
    for key in SESSION_KEYS:
        value = params.get(key)
        if value not in (None, ""):
            return str(value).strip() or None
    lowered = {str(k).strip().lower(): v for k, v in params.items()}
    for key in SESSION_KEYS:
        value = lowered.get(key.lower())
        if value not in (None, ""):
            return str(value).strip() or None
    raw = params.get("raw")
    if isinstance(raw, dict):
        for key in ("_session_id",) + SESSION_KEYS:
            value = raw.get(key)
            if value not in (None, ""):
                return str(value).strip() or None
    return None


# ------------------------------------------------------------------ model
@dataclass
class ClientPPPoE:
    # identyfikacja
    id: object = None
    client_id: object = None
    session_id: str | None = None
    username: str = ""
    pppoe_ip: str = ""
    pppoe_ip6: str | None = None
    pppoe_ip6_dp: str | None = None
    mac: str = ""
    iface: str = ""
    inbound_if: str | None = None
    user_group: str | None = None
    # QoS: KANONICZNIE "down/up" w kbps
    band: str | None = None
    # stan
    state: str | None = None
    started: bool | None = None
    canceled: bool | None = None
    renounced: bool | None = None
    # liczniki
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    tx_pkts: int = 0
    uptime: int | None = None
    started_at: str | None = None          # "Access start time" (gNMI/SSH)
    # limit czasu
    time_limit: int | None = None
    time_limit_src: str | None = None
    time_remain: int | None = None
    # realtime (kbps)
    rates: dict = field(default_factory=dict)
    # opis
    description: str | None = None
    firewall: list = field(default_factory=list)
    # pochodzenie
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

    # -------------------------------------------------------------- sanityzacja
    def __post_init__(self):
        self.username = str(self.username or "").strip().lower()

        ip = normalize_ip4(self.pppoe_ip)
        if ip:
            self.pppoe_ip = ip
        elif self.pppoe_ip not in (None, ""):
            self.pppoe_ip = str(self.pppoe_ip).strip()

        self.pppoe_ip6 = normalize_ip6_prefix(self.pppoe_ip6)
        self.pppoe_ip6_dp = normalize_ip6_prefix(self.pppoe_ip6_dp)
        # UWAGA: nie usuwamy PD przy braku ND - accel ma sesje tylko z PD.

        self.mac = normalize_mac(self.mac)
        self.band = normalize_band(self.band)
        self.uptime = _as_int(self.uptime)
        self.time_limit = _as_int(self.time_limit)
        self.time_remain = _as_int(self.time_remain)
        self.rx_bytes = _as_int(self.rx_bytes, 0) or 0
        self.tx_bytes = _as_int(self.tx_bytes, 0) or 0
        self.rx_pkts = _as_int(self.rx_pkts, 0) or 0
        self.tx_pkts = _as_int(self.tx_pkts, 0) or 0
        if not isinstance(self.rates, dict):
            self.rates = {}
        for name in ("firewall", "nat444", "nat1n"):
            if not isinstance(getattr(self, name), list):
                setattr(self, name, [])
        if not isinstance(self.raw, dict):
            self.raw = {}
        if not isinstance(self.db, dict):
            self.db = {}
        if self.session_id:
            self.session_id = str(self.session_id).strip() or None

    # -------------------------------------------------------------- router
    def apply_huawei_params(self, params, kbyte_bytes=KILOBYTE_BYTES):
        """Uzupełnia session_id, User-Group, limit czasu i realtime."""
        if not params:
            return self

        session_id = extract_session_id(params)
        if session_id:
            self.session_id = session_id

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

        started = clean_value(_pick(params, PARAM_ALIASES["started_at"]))
        if started:
            self.started_at = started

        for key, value in (params or {}).items():
            match = REALTIME_RE.match(str(key).strip())
            if not match:
                continue
            kbps = kbyte_per_min_to_kbps(value, kbyte_bytes)
            if kbps is not None:
                self.rates["%s_%s" % (match.group(1).lower(),
                                      match.group(2).lower())] = kbps
        return self

    # -------------------------------------------------------------- baza danych
    def merge_db(self, other):
        """Uzupełnia braki danymi z bazy (ISAS/MMS) - MUTUJE self."""
        if other is None:
            return self
        if self.client_id is None:
            self.client_id = getattr(other, "client_id", None)
        if not self.description:
            self.description = getattr(other, "description", None)
        if not self.band:
            self.band = normalize_band(getattr(other, "band", None))
        if self.started is None:
            self.started = getattr(other, "started", None)

        merged = dict(self.db or {})
        for key in ("id", "client_id", "username", "description", "band",
                    "started", "src"):
            value = getattr(other, key, None)
            if value is not None:
                merged[key] = value
        merged.setdefault("src", getattr(other, "src", None))
        customer = (self.db or {}).get("customer")
        if customer and "customer" not in merged:
            merged["customer"] = customer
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
    # NE8000: "Realtime speed inbound"  = OD klienta  -> upload
    #         "Realtime speed outbound" = DO klienta  -> download
    def rate(self, family="ipv4", direction="inbound"):
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        return self.rate(family, "inbound")

    @property
    def download_kbps(self):
        return ((self.rate_download("ipv4") or 0)
                + (self.rate_download("ipv6") or 0))

    @property
    def upload_kbps(self):
        return ((self.rate_upload("ipv4") or 0)
                + (self.rate_upload("ipv6") or 0))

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
        normalized = normalize_band(value)
        if not normalized:
            return str(value)
        down, up = normalized.split("/")
        return "%s/%s kbps" % (down, up)

    # -------------------------------------------------------------- czas
    def time_limit_text(self):
        if self.time_limit is None:
            return "-"
        text = "%s s = %s" % (self.time_limit,
                              human_duration_long(self.time_limit))
        if self.time_limit_src:
            text += " [%s]" % self.time_limit_src
        return text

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
        if used is None:
            return "-"
        return "%s s = %s" % (used, human_duration_long(used))

    def uptime_human(self):
        return human_duration(self.uptime)

    def connected_at(self):
        """'połączony od' - z routera (Access start time) albo z uptime."""
        if self.started_at:
            return self.started_at
        if not self.uptime:
            return None
        return (datetime.now() - timedelta(seconds=int(self.uptime))
                ).strftime("%Y-%m-%d %H:%M:%S")

    # -------------------------------------------------------------- NAT
    def nat_active(self):
        active = [n for n in (self.nat444 or []) if n.get("active")]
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
        data["connected_at"] = self.connected_at()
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


# ------------------------------------------------------------------ pomocnicze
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


__all__ = [
    "ClientPPPoE", "extract_session_id", "normalize_ip4",
    "normalize_ip6_prefix", "normalize_mac", "normalize_band",
    "human_duration", "human_duration_long", "human_bytes", "first_int",
    "kbyte_per_min_to_kbps", "clean_value", "parse_time_limit",
    "_as_float", "_as_int",
]