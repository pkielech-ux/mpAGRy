"""Model sesji PPPoE: dane z routera (raw) + bazy (db) + NAT + realtime.

Konwencje:
  band         - kanonicznie "down/up" [kbps]
  uptime       - ZAWSZE sekundy
  rates        - {'ipv4_inbound': kbps, ...}
                 inbound  = upload  (ruch OD klienta)
                 outbound = download (ruch DO klienta)
  iface        - interfejs klienta (accel: pppXXX, NE: Virtual-Ethernet0/2/2.2912)
  parent_iface - interfejs globalny do statystyk per VLAN
                 (accel: 'inbound-if' np. vlan1426, NE: ten sam co iface)
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta

KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)
REALTIME_RE = re.compile(r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$", re.I)
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")

PARAM_ALIASES = {
    "user_group": ("User-Group", "User Group", "User-group", "UserGroup", "User group",
                   "usr-grp-name"),
    "time_limit": ("Session time limit", "Session-time-limit", "Session Time Limit",
                   "Session-time limit", "tim-limt"),
    "time_remain": ("Time remained(s)", "Time remained", "Time remain(s)",
                    "Time Remained(s)", "Time remained (s)", "tim-remain"),
    "session_id": ("Accounting session ID", "Acct-Session-Id", "acct-session-id",
                   "session_id", "acct_session_id", "acctsessionid", "acct-session-id",
                   "acct-session"),
    "uptime": ("Online time (h:min:sec)", "acc-onlinetime", "online-time", "onlinetime"),
    "iface": ("User access interface", "access-interface", "ifname"),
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


def extract_session_id(params):
    """Acct-Session-Id z parametrów routera (SSH, gNMI, accel)."""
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


# ------------------------------------------------------------------ raw helpers
def _norm_key(name):
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _raw_map(raw):
    return {_norm_key(k): v for k, v in (raw or {}).items()}


def _as_int(value):
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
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
    if value is None:
        return None
    text = str(value).strip()
    days = 0
    if "." in text:                       # accel: 58.12:41:32
        head, _, tail = text.partition(".")
        if head.isdigit():
            days = int(head)
            text = tail
    try:
        h, m, s = (int(x) for x in text.split(":"))
    except (AttributeError, ValueError):
        return None
    return days * 86400 + h * 3600 + m * 60 + s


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
            self.uptime = _as_hms(_pick(params, PARAM_ALIASES["uptime"]))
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

        Idempotentne; wolane przy odczycie cache (diagnostyka) - dzieki temu
        predkosci, liczniki i uptime sa dostepne niezaleznie od tego, ktory
        builder wypelnil obiekt.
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
                      or get("User access interface") or get("access-interface")
                      or self.iface)
            if parent:
                self.parent_iface = str(parent).strip().lower()
        if not self.user_group:
            group = clean_value(get("User-Group") or get("usr-grp-name"))
            if group:
                self.user_group = group
        if not self.uptime:
            self.uptime = _as_hms(get("Online time (h:min:sec)") or get("acc-onlinetime")
                                  or get("online-time") or get("onlinetime"))

        # liczniki: SSH ("Down bytes number(high,low)") i gNMI (ip4-flw-dn-st-byt)
        if not self.rx_bytes:
            value = (_as_counter(get("Down bytes number(high,low)"))
                     + _as_counter(get("IPV6 Down bytes number(high,low)"))
                     + _as_counter(get("ip4-flw-dn-st-byt"))
                     + _as_counter(get("ip6-flw-dn-st-byt")))
            if not value:
                value = _as_counter(get("rx-bytes-raw") or get("rx-bytes")
                                    or get("rx_bytes_raw"))
            self.rx_bytes = int(value or 0)
        if not self.tx_bytes:
            value = (_as_counter(get("Up bytes number(high,low)"))
                     + _as_counter(get("IPV6 Up bytes number(high,low)"))
                     + _as_counter(get("ip4-flw-up-st-byt"))
                     + _as_counter(get("ip6-flw-up-st-byt")))
            if not value:
                value = _as_counter(get("tx-bytes-raw") or get("tx-bytes")
                                    or get("tx_bytes_raw"))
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

        # IPv6 ND i PD niezaleznie (klient moze miec tylko jedno z nich)
        if not self.pppoe_ip6:
            value = clean_value(get("User IPv6 NDRA Prefix") or get("ipv6lla-addr-prefix")
                                or get("ipv6lla-addr-pre") or get("ip6"))
            if value:
                try:
                    self.pppoe_ip6 = str(ip_network_safe(value))
                except Exception:
                    self.pppoe_ip6 = None
        if not self.pppoe_ip6_dp:
            value = clean_value(get("User IPv6 PD Prefix") or get("ipv6-pd-addr-prefix")
                                or get("ipv6-pd-addr-pre") or get("ip6-dp"))
            if value:
                try:
                    self.pppoe_ip6_dp = str(ip_network_safe(value))
                except Exception:
                    self.pppoe_ip6_dp = None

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


def ip_network_safe(value):
    """'2A00::/0' -> None (nieznany prefiks), '2a00::1/64' -> '2a00::/64'."""
    import ipaddress
    text = str(value).strip()
    network = ipaddress.ip_network(text, strict=False) if "/" in text else \
        ipaddress.ip_network(text + "/128", strict=False)
    if network.prefixlen == 0:
        raise ValueError("prefix /0")
    return network