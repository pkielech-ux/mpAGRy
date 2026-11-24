"""Model sesji PPPoE: dane z routera (raw) + bazy (db) + NAT + realtime.

Konwencje:
  band     - kanonicznie "down/up" w kbps
  uptime   - ZAWSZE sekundy (accel: "58.12:41:32" -> 58*86400+12:41:32)
  rates    - {'ipv4_inbound': kbps, ...}; na NE8000 outbound = download, inbound = upload
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

# 1 "kbyte" z display access-user -> bajty (Huawei liczy 1 kbyte = 1024 B)
KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)
REALTIME_RE = re.compile(r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$", re.I)
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")

PARAM_ALIASES = {
    "user_group": ("User-Group", "User Group", "User-group", "UserGroup", "User group"),
    "time_limit": ("Session time limit", "Session-time-limit", "Session Time Limit",
                   "Session-time limit"),
    "time_remain": ("Time remained(s)", "Time remained", "Time remain(s)",
                    "Time Remained(s)", "Time remained (s)"),
    "session_id": (
        "Accounting-session-id",
        "Accounting session ID",
        "User accounting session ID",
        "Acct-Session-Id",
        "Acct-session-id",
        "AcctSessionId",
        "Radius accounting session ID",
    ),
}

SESSION_ID_NORMALIZED = {
    "accountingsessionid",
    "useraccountingsessionid",
    "acctsessionid",
    "radiusaccountingsessionid",
}

_TIME_UNITS = (("day", 86400), ("hour", 3600), ("hr", 3600), ("min", 60), ("sec", 1))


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
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-", "none", "null") else text


def extract_session_id_old(params):
    """Wyciąga Acct-Session-Id ze słownika parametrów routera (Huawei/cache)."""
    if not isinstance(params, dict) or not params:
        return None
    direct = clean_value(_pick(params, PARAM_ALIASES["session_id"]))
    if direct:
        return direct
    for key, value in params.items():
        norm = re.sub(r"[^a-z0-9]", "", str(key).lower())
        if norm in SESSION_ID_NORMALIZED:
            cleaned = clean_value(value)
            if cleaned:
                return cleaned
    return None

def extract_session_id(params):
    """Acct-Session-Id z dict: SSH 'Accounting session ID' lub gNMI 'acct-session-id'."""
    if not isinstance(params, dict):
        return None
    for key in ("Accounting session ID", "acct-session-id", "session_id",
                "acct_session_id", "acctsessionid"):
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


# ------------------------------------------------------------------ model
@dataclass
class ClientPPPoE:
    # identyfikacja
    id: object = None
    client_id: object = None
    session_id: str | None = None       # Acct-Session-Id z routera (huawei) / sid (accel)
    username: str = ""
    pppoe_ip: str = ""
    pppoe_ip6: str | None = None
    pppoe_ip6_dp: str | None = None
    mac: str = ""
    iface: str = ""
    main_iface: str | None = None
    user_group: str | None = None
    # QoS: KANONICZNIE "down/up" w kbps
    band: str | None = None
    # stan
    state: str | None = None
    started: bool | None = None
    canceled: bool | None = None
    renounced: bool | None = None
    # liczniki (bajty / pakiety)
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_pkts: int = 0
    tx_pkts: int = 0
    uptime: int | None = None                  # ZAWSZE sekundy
    # limit czasu sesji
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
    router_kind: str | None = None             # huawei | accel
    router_group: str | None = None            # knu | opo | default
    router_mode: str | None = None             # enforce | monitor
    src: str | None = None
    raw: dict = field(default_factory=dict)
    db: dict = field(default_factory=dict)
    nat444: list = field(default_factory=list)
    nat1n: list = field(default_factory=list)
    collected_at: float | None = None
    seen_at: float | None = None

    # -------------------------------------------------------------- router
    def apply_huawei_params(self, params, kbyte_bytes=KILOBYTE_BYTES):
        """Uzupelnia session_id, User-Group, limit czasu i realtime z display access-user."""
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
            self.time_limit = limit
            self.time_limit_src = source
        remain = first_int(_pick(params, PARAM_ALIASES["time_remain"]))
        if remain is not None:
            self.time_remain = remain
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
        previous_customer = (self.db or {}).get("customer")
        if previous_customer and "customer" not in merged:
            merged["customer"] = previous_customer
        self.db = merged
        return self

    def merge_customer(self, customer):
        """Dane abonenta z ISAS (nazwa, adres, client_code)."""
        if not customer:
            return self
        data = dict(self.db or {})
        data["customer"] = customer
        self.db = data
        return self

    # -------------------------------------------------------------- predkosci
    def rate(self, family="ipv4", direction="inbound"):
        """Surowa wartosc z routera [kbps] w terminologii routera."""
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        """Realtime download [kbps] = 'outbound' na NE8000 (ruch do klienta)."""
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        """Realtime upload [kbps] = 'inbound' na NE8000 (ruch od klienta)."""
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
        return "download %s / upload %s kbps" % (self.download_kbps, self.upload_kbps)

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
        """Predkosc z bazy (band (baza)) jako 'down/up kbps'."""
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
        if not self.session_id and self.raw:
            self.session_id = extract_session_id(self.raw)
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
        payload = dict(data or {})
        if not payload.get("session_id"):
            sid = payload.get("acct_session_id") or extract_session_id(payload.get("raw") or {})
            if sid:
                payload["session_id"] = sid
        known = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in payload.items() if k in known})

    def short(self):
        return "%s@%s band=%s src=%s" % (self.username, self.pppoe_ip, self.band,
                                         self.src)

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