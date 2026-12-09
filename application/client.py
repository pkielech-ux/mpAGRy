"""Model sesji PPPoE: dane routera (raw), DB, NAT i predkosci realtime.

Kierunki ruchu i predkosci:
  * NE8000: Down = download/RX, Up = upload/TX,
  * NE8000 realtime: outbound = download, inbound = upload,
  * accel: rx-bytes[-raw] = download/RX, tx-bytes[-raw] = upload/TX.

backfill_from_raw() jest wspolny dla SSH, gNMI i danych odczytanych z cache.
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta

KILOBYTE_BYTES = int(os.environ.get("MPAGR_KILOBYTE_BYTES", "1024") or 1024)
REALTIME_RE = re.compile(
    r"^(ipv4|ipv6)\s+realtime\s+speed\s+(inbound|outbound)$", re.I
)
FIRST_INT_RE = re.compile(r"^\s*(\d+)")
SUFFIX_RE = re.compile(r"\([^()]*\)\s*$")
COUNTER_RE = re.compile(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

PARAM_ALIASES = {
    "session_id": (
        "Accounting session ID", "Acct-Session-Id", "AcctSessionId",
        "acct_session_id", "session_id", "acctsessionid",
    ),
    "user_group": (
        "User-Group", "User Group", "User-group", "UserGroup",
        "User group", "usr-grp-name",
    ),
    "time_limit": (
        "Session time limit", "Session-time-limit", "Session Time Limit",
        "Session-time limit", "tim-limt",
    ),
    "time_remain": (
        "Time remained(s)", "Time remained", "Time remain(s)",
        "Time Remained(s)", "Time remained (s)", "tim-remain",
    ),
}

_TIME_UNITS = (
    ("day", 86400),
    ("hour", 3600),
    ("hr", 3600),
    ("min", 60),
    ("sec", 1),
)

COUNTER_FIELDS = {
    "Up bytes number(high,low)",
    "Down bytes number(high,low)",
    "Up packets number(high,low)",
    "Down packets number(high,low)",
    "IPV6 Up bytes number(high,low)",
    "IPV6 Down bytes number(high,low)",
    "IPV6 Up packets number(high,low)",
    "IPV6 Down packets number(high,low)",
}

RAW_ALIASES = {
    "User access index": ("User access index", "access-index", "user-index", "cid"),
    "User name": ("User name", "access-user-name", "username", "login"),
    "Domain name": ("Domain name", "domain-name"),
    "State": ("State", "user-state", "used-flag"),
    "User access type": ("User access type", "access-type", "accesstype"),
    "User access interface": ("User access interface", "access-interface", "ifname"),
    "User access PeVlan/CeVlan": ("User access PeVlan/CeVlan", "pevlan-cevlan"),
    "User MAC": ("User MAC", "access-mac-address", "mac-address"),
    "Calling-station-id": ("Calling-station-id", "clng-sta-id"),
    "User IP address": ("User IP address", "access-ipaddress", "framed-ip-address"),
    "User IP netmask": ("User IP netmask", "usr-ipaddr-mask"),
    "User IPv6 NDRA Prefix": (
        "User IPv6 NDRA Prefix", "ipv6lla-addr-prefix",
        "ipv6-nd-prefix", "ndra-prefix",
    ),
    "User IPv6 PD Prefix": (
        "User IPv6 PD Prefix", "ipv6-pd-addr-prefix",
        "delegated-ipv6-prefix", "pd-prefix",
    ),
    "IPv6 DUID": ("IPv6 DUID", "v6duiid"),
    "User-Group": ("User-Group", "usr-grp-name", "group-name"),
    "Inbound cir": ("Inbound cir", "car-cir"),
    "Outbound cir": ("Outbound cir", "sq-cir"),
    "Inbound pir": ("Inbound pir", "car-pir"),
    "Outbound pir": ("Outbound pir", "sq-pir"),
    "Accounting session ID": ("Accounting session ID", "acct-session-id"),
    "Accounting state": ("Accounting state", "acct-state"),
    "Online time (h:min:sec)": ("Online time (h:min:sec)", "acc-onlinetime"),
    "Access start time": ("Access start time", "access-start-time"),
    "Accounting start time": ("Accounting start time", "acc-starttime"),
    "Session time limit": ("Session time limit", "tim-limt", "session-timeout"),
    "Time remained(s)": ("Time remained(s)", "tim-remain"),
    "NAT IP address": ("NAT IP address", "nat-ipaddr", "nat-public-address"),
    "NAT Port Scope(Start,End)": ("NAT Port Scope(Start,End)", "nat-port-scope"),
    "NATStartPort": ("NATStartPort", "nat-start-port"),
    "NATEndPort": ("NATEndPort", "nat-end-port"),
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
    "Up bytes number(high,low)": ("Up bytes number(high,low)", "ip4-flw-up-st-byt"),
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
    "Remain IPv6 lease(sec)": ("Remain IPv6 lease(sec)", "ip6-rem-leas"),
    "User gateway address": ("User gateway address", "gate-way-addr"),
    "User Primary-DNS": ("User Primary-DNS", "dns-addr"),
    "User Secondary-DNS": ("User Secondary-DNS", "dns-sec-addr"),
    "Vpn-Instance": ("Vpn-Instance", "vpnname"),
    "MTU": ("MTU", "ipv4-mtu"),
    "MRU": ("MRU", "mru"),
    "RADIUS-server-template": ("RADIUS-server-template", "rds-template-name"),
    "Author result": ("Author result", "authored-result"),
    "Authen result": ("Authen result", "cur-authen-result"),
}

_ALIAS_LOOKUP = {}
for _canonical, _names in RAW_ALIASES.items():
    for _name in _names:
        _ALIAS_LOOKUP[re.sub(r"[^a-z0-9]", "", str(_name).lower())] = _canonical


def normalize_access_type(value):
    """Zwraca 'pppoe', 'ipoe' albo None dla nieznanego typu dostępu."""
    if value is None:
        return None

    text = str(value).strip().lower()
    text = re.sub(r"[\s_+]+", "-", text)

    if text in (
        "pppoe", "ppp", "pppoe-plus", "pppoeplus", "pppoe+",
        "pppoe-user", "pppoe-client",
    ):
        return "pppoe"

    if text in (
        "ipoe", "ipo", "dhcp", "dhcpv4", "dhcpv6",
        "ipoe-dhcp", "ipoe-client", "ipoe-user",
    ):
        return "ipoe"

    return None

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
        return "%s%dd %02d:%02d:%02d" % (
            sign, days, hours, minutes, secs
        )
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
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)

    match = FIRST_INT_RE.match(str(value))
    return int(match.group(1)) if match else None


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


def clean_ip4(value):
    value = clean_value(value)
    if not value:
        return None
    try:
        address = ipaddress.ip_interface(str(value).strip()).ip
    except ValueError:
        return None
    if address.version != 4 or str(address) in ("0.0.0.0", "255.255.255.255"):
        return None
    return str(address)


def norm_prefix(value):
    value = clean_value(value)
    if not value:
        return None

    text = str(value).strip().lower()
    if text in ("", "-", "::", "::/0", "none", "n/a"):
        return None
    if text.endswith("/0"):
        return None

    try:
        if "/" not in text:
            text += "/64"
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def iface_vlan(value):
    if value is None:
        return None

    text = str(value).strip().lower()
    if not text or text in ("-", "none", "n/a"):
        return None
    if re.fullmatch(r"vlan\d+", text):
        return text[4:]
    if re.fullmatch(r"\d+", text):
        return text

    match = re.search(r"\.(\d+)$", text)
    return match.group(1) if match else None


def parse_bytes_value(value):
    """Licznik w bajtach; obsluga (hi,lo), dict high/low i jednostek."""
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
                    low = value.get("low", value.get("Low", 0)) or 0
                    return (int(value[high]) << 32) + int(low)
                except (TypeError, ValueError):
                    return 0
        for key in ("value", "bytes", "packets", "count"):
            if key in value:
                return parse_bytes_value(value[key])
        return 0

    text = str(value).strip().replace("\u00a0", " ")
    match = COUNTER_RE.fullmatch(text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))

    match = re.match(
        r"^([\d.,]+)\s*"
        r"(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB|PB|PiB|K|M|G|T|P)?$",
        text,
        re.I,
    )
    if not match:
        match = re.match(
            r"^([\d.,]+)\s*"
            r"(B|KB|KiB|MB|MiB|GB|GiB|TB|TiB|PB|PiB|K|M|G|T|P)\b",
            text,
            re.I,
        )
    if not match:
        return 0

    try:
        number = float(match.group(1).replace(",", "."))
    except ValueError:
        return 0

    unit = (match.group(2) or "B").lower()
    multiplier = {
        "b": 1,
        "k": 1024, "kb": 1024, "kib": 1024,
        "m": 1024 ** 2, "mb": 1024 ** 2, "mib": 1024 ** 2,
        "g": 1024 ** 3, "gb": 1024 ** 3, "gib": 1024 ** 3,
        "t": 1024 ** 4, "tb": 1024 ** 4, "tib": 1024 ** 4,
        "p": 1024 ** 5, "pb": 1024 ** 5, "pib": 1024 ** 5,
    }.get(unit, 1)
    return int(number * multiplier)


def extract_session_id(params):
    if not params:
        return None
    if isinstance(params, str):
        return params.strip() or None

    for name in PARAM_ALIASES["session_id"]:
        if name in params and params[name] not in (None, ""):
            value = clean_value(params[name])
            if value:
                return str(value)

    lowered = {str(k).strip().lower(): v for k, v in params.items()}
    for name in PARAM_ALIASES["session_id"]:
        value = clean_value(lowered.get(name.lower()))
        if value:
            return str(value)

    raw = params.get("raw") or params.get("_raw") or {}
    if isinstance(raw, dict):
        for key in ("_session_id", "Accounting session ID", "acct-session-id"):
            value = clean_value(raw.get(key))
            if value:
                return str(value)
    return None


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
    for name, multiplier in _TIME_UNITS:
        if name in head:
            number *= multiplier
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


def _hms_to_seconds(value):
    if value is None:
        return None
    try:
        hours, minutes, seconds = (
            int(part) for part in str(value).split(":")
        )
    except (AttributeError, ValueError):
        return None
    return hours * 3600 + minutes * 60 + seconds


def _norm_key(value):
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _flatten_raw(node, path=()):
    """Zwraca (sciezka, wartosc_skalar) takze dla list i RAW/slash keys."""
    if isinstance(node, dict):
        for key, value in node.items():
            key_path = tuple(str(key).split("/"))
            if isinstance(value, (dict, list)):
                yield from _flatten_raw(value, path + key_path)
            else:
                yield path + key_path, value
    elif isinstance(node, list):
        for item in node:
            yield from _flatten_raw(item, path)


def _canonical_for_path(path):
    """Najpierw liść, potem koncowki sciezki; bez zgadywania substringow."""
    if not path:
        return None

    candidates = [_norm_key(path[-1])]
    for depth in (2, 3, 4, 5):
        if len(path) >= depth:
            candidates.append(_norm_key("".join(path[-depth:])))
    candidates.append(_norm_key("".join(path)))

    for candidate in candidates:
        if candidate in _ALIAS_LOOKUP:
            return _ALIAS_LOOKUP[candidate]
    return None


def _raw_params(raw):
    """Normalizuje SSH/gNMI/raw slashe do wspolnych nazw parametrow Huawei."""
    if not isinstance(raw, dict):
        return {}

    values = {}
    compounds = {}

    for path, value in _flatten_raw(raw):
        if value is None or isinstance(value, (dict, list)):
            continue

        original_leaf = _norm_key(path[-1]) if path else ""
        lookup = list(path)

        # RAW moze miec koncowki .../high, .../low albo .../high/high.
        # Przed rozpoznaniem pola zdejmujemy je ze sciezki.
        while lookup and _norm_key(lookup[-1]) in ("high", "low", "hi", "lo"):
            lookup.pop()

        canonical = _canonical_for_path(tuple(lookup))
        if not canonical:
            continue

        direction = None
        if original_leaf in ("high", "hi"):
            direction = "high"
        elif original_leaf in ("low", "lo"):
            direction = "low"

        if canonical in COUNTER_FIELDS and direction:
            compounds.setdefault(canonical, {})[direction] = value
            continue

        if canonical not in values or values[canonical] in (None, "", "-"):
            values[canonical] = value

    for canonical, pair in compounds.items():
        if pair:
            values[canonical] = pair
    return values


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
    user_group: str | None = None
    access_type: str = "pppoe"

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

    # def backfill_from_raw(self):
    #     """Uzupelnia brakujace pola z RAW; nie nadpisuje poprawnych danych."""
    #
    #     params = _raw_params(self.raw)
    #     if not params:
    #         return self
    #
    #     access_type = normalize_access_type(
    #         params.get("User access type")
    #     )
    #     if access_type:
    #         self.access_type = access_type
    #
    #     sid = extract_session_id(params)
    #     if sid and not self.session_id:
    #         self.session_id = sid
    #
    #     if not self.username and params.get("User name"):
    #         self.username = str(params["User name"]).strip().lower()
    #
    #     if not self.iface and params.get("User access interface"):
    #         self.iface = str(params["User access interface"]).strip().lower()
    #
    #     if not self.user_group and params.get("User-Group"):
    #         self.user_group = clean_value(params["User-Group"])
    #
    #     if not self.mac:
    #         mac = params.get("Calling-station-id") or params.get("User MAC")
    #         if mac:
    #             self.mac = re.sub(r"[^0-9a-f]", "", str(mac).lower())
    #
    #     if self.uptime is None and params.get("Online time (h:min:sec)"):
    #         self.uptime = _hms_to_seconds(params["Online time (h:min:sec)"])
    #
    #     if not self.band:
    #         down = first_int(params.get("Outbound cir"))
    #         up = first_int(params.get("Inbound cir"))
    #         if down is not None and up is not None:
    #             self.band = "%s/%s" % (down, up)
    #
    #     if not self.rx_bytes:
    #         self.rx_bytes = (
    #             parse_bytes_value(params.get("Down bytes number(high,low)"))
    #             + parse_bytes_value(params.get("IPV6 Down bytes number(high,low)"))
    #         )
    #
    #     if not self.tx_bytes:
    #         self.tx_bytes = (
    #             parse_bytes_value(params.get("Up bytes number(high,low)"))
    #             + parse_bytes_value(params.get("IPV6 Up bytes number(high,low)"))
    #         )
    #
    #     if not self.rx_pkts:
    #         self.rx_pkts = (
    #             parse_bytes_value(params.get("Down packets number(high,low)"))
    #             + parse_bytes_value(params.get("IPV6 Down packets number(high,low)"))
    #         )
    #
    #     if not self.tx_pkts:
    #         self.tx_pkts = (
    #             parse_bytes_value(params.get("Up packets number(high,low)"))
    #             + parse_bytes_value(params.get("IPV6 Up packets number(high,low)"))
    #         )
    #
    #     if not self.pppoe_ip6:
    #         self.pppoe_ip6 = norm_prefix(params.get("User IPv6 NDRA Prefix"))
    #
    #     if not self.pppoe_ip6_dp:
    #         self.pppoe_ip6_dp = norm_prefix(params.get("User IPv6 PD Prefix"))
    #
    #     if self.state in (None, ""):
    #         state = str(params.get("State") or "").strip().lower()
    #         self.state = (
    #             "active"
    #             if state in ("used", "active", "up", "")
    #             else state
    #         )
    #
    #     if self.started is None:
    #         self.started = self.band != "64/64"
    #
    #     self.apply_huawei_params(params)
    #
    #     if self.collected_at is None:
    #         self.collected_at = self.raw.get("_collected_at")
    #     return self

    def backfill_from_raw(self):
        """Uzupełnia klienta z RAW: gNMI (gnmic) oraz SSH display access-user.

        Obsługuje:
          * pełne drzewo YANG gNMI (zagnieżdżone dict-y),
          * klucze kanoniczne z to_params(),
          * klucze typu 'raw/sciezka/do/pola',
          * liczniki '(high,low)', {'high':..,'low':..} oraz tekstowe jednostki.

        Kierunki:
          RX = Down bytes (do klienta / download)
          TX = Up bytes (od klienta / upload)
        """
        import re
        import time

        raw = self.raw if isinstance(self.raw, dict) else {}

        def norm(name):
            return re.sub(r"[^a-z0-9]", "", str(name).lower())

        params = {}

        def put(canonical, value):
            if value not in (None, "", "-"):
                # Wartości kanoniczne z to_params() mają pierwszeństwo.
                params.setdefault(canonical, value)

        def walk(node):
            if not isinstance(node, dict):
                return
            for key, value in node.items():
                if isinstance(value, dict):
                    walk(value)
                else:
                    put(norm(str(key).rsplit("/", 1)[-1]), value)

        # Najpierw klucze zwykłe, potem zagnieżdżone drzewo YANG.
        for key, value in raw.items():
            if isinstance(value, dict):
                walk(value)
            else:
                put(norm(str(key).rsplit("/", 1)[-1]), value)

        # Mapowanie pól gNMI na nazwy używane przez resztę modelu.
        aliases = {
            "accessindex": "User access index",
            "userindex": "User access index",
            "accessusername": "User name",
            "username": "User name",
            "accessipaddress": "User IP address",
            "useripaddress": "User IP address",
            "accessinterface": "User access interface",
            "useraccessinterface": "User access interface",
            "accessmacaddress": "User MAC",
            "usermac": "User MAC",
            "clngstaid": "Calling-station-id",
            "callingstationid": "Calling-station-id",
            "accesstype": "User access type",
            "useraccesstype": "User access type",
            "ipv6llaaddrprefix": "User IPv6 NDRA Prefix",
            "ipv6ndraprefix": "User IPv6 NDRA Prefix",
            "ipv6pdaddrprefix": "User IPv6 PD Prefix",
            "ipv6pdprefix": "User IPv6 PD Prefix",
            "usrgrpname": "User-Group",
            "usergroup": "User-Group",
            "carcir": "Inbound cir",
            "inboundcir": "Inbound cir",
            "sqcir": "Outbound cir",
            "outboundcir": "Outbound cir",
            "carpir": "Inbound pir",
            "sqpir": "Outbound pir",
            "acctsessionid": "Accounting session ID",
            "accountingsessionid": "Accounting session ID",
            "acctstate": "Accounting state",
            "acconlinetime": "Online time (h:min:sec)",
            "onlinetime": "Online time (h:min:sec)",
            "accstarttime": "Access start time",
            "accessstarttime": "Access start time",
            "acctstarttime": "Accounting start time",
            "timlimt": "Session time limit",
            "timremain": "Time remained(s)",
            "natipaddr": "NAT IP address",
            "natstartport": "NATStartPort",
            "natendport": "NATEndPort",
            "gatewayaddr": "User gateway address",
            "dnsaddr": "User Primary-DNS",
            "dnssecaddr": "User Secondary-DNS",
            "rdstemplatename": "RADIUS-server-template",

            # realtime speed
            "ip4acctupflw": "Ipv4 Realtime speed inbound",
            "ip4acctdnflw": "Ipv4 Realtime speed outbound",
            "ip6acctupflw": "Ipv6 Realtime speed inbound",
            "ip6acctdnflw": "Ipv6 Realtime speed outbound",

            # IPv4 counters
            "ip4flwupstbyt": "Up bytes number(high,low)",
            "ip4flwdnstbyt": "Down bytes number(high,low)",
            "ip4flwupstpkt": "Up packets number(high,low)",
            "ip4flwdnstpkt": "Down packets number(high,low)",

            # IPv6 counters
            "ip6flwupstbyt": "IPV6 Up bytes number(high,low)",
            "ip6flwdnstbyt": "IPV6 Down bytes number(high,low)",
            "ip6flwupstpkt": "IPV6 Up packets number(high,low)",
            "ip6flwdnstpkt": "IPV6 Down packets number(high,low)",
        }

        for source, canonical in aliases.items():
            if source in params:
                put(canonical, params[source])

        # Identyfikacja sesji i adresów.
        if not self.session_id:
            self.session_id = (
                    extract_session_id(params)
                    or clean_value(raw.get("_session_id"))
            )

        if not self.username and params.get("User name"):
            self.username = str(params["User name"]).strip().lower()

        if not self.pppoe_ip:
            self.pppoe_ip = clean_ip4(params.get("User IP address")) or ""

        if not self.iface and params.get("User access interface"):
            self.iface = str(params["User access interface"]).strip().lower()

        if not self.mac:
            mac = params.get("Calling-station-id") or params.get("User MAC")
            if mac:
                self.mac = re.sub(r"[^0-9a-f]", "", str(mac).lower())

        if not self.user_group:
            group = clean_value(
                params.get("User-Group") or params.get("usr-grp-name")
            )
            if group:
                self.user_group = group

        if not self.pppoe_ip6:
            self.pppoe_ip6 = norm_prefix(
                params.get("User IPv6 NDRA Prefix")
            )

        if not self.pppoe_ip6_dp:
            self.pppoe_ip6_dp = norm_prefix(
                params.get("User IPv6 PD Prefix")
            )

        # Band i uptime.
        if not self.band:
            down = first_int(params.get("Outbound cir"))
            up = first_int(params.get("Inbound cir"))
            if down is not None and up is not None:
                self.band = "%s/%s" % (down, up)

        if self.uptime is None:
            self.uptime = _hms_to_seconds(
                params.get("Online time (h:min:sec)")
            )

        # Liczniki: RX=down, TX=up, IPv4 + IPv6 niezależnie.
        if not self.rx_bytes:
            self.rx_bytes = (
                    parse_bytes_value(params.get("Down bytes number(high,low)"))
                    + parse_bytes_value(
                params.get("IPV6 Down bytes number(high,low)")
            )
            )

        if not self.tx_bytes:
            self.tx_bytes = (
                    parse_bytes_value(params.get("Up bytes number(high,low)"))
                    + parse_bytes_value(
                params.get("IPV6 Up bytes number(high,low)")
            )
            )

        if not self.rx_pkts:
            self.rx_pkts = (
                    parse_bytes_value(params.get("Down packets number(high,low)"))
                    + parse_bytes_value(
                params.get("IPV6 Down packets number(high,low)")
            )
            )

        if not self.tx_pkts:
            self.tx_pkts = (
                    parse_bytes_value(params.get("Up packets number(high,low)"))
                    + parse_bytes_value(
                params.get("IPV6 Up packets number(high,low)")
            )
            )

        if self.state in (None, ""):
            state = str(params.get("State") or "").strip().lower()
            self.state = (
                "active"
                if state in ("used", "active", "up", "")
                else state
            )

        if self.started is None:
            self.started = self.band != "64/64"

        # To ustawia m.in. rates:
        # ipv4_inbound/outbound oraz ipv6_inbound/outbound [kbps].
        self.apply_huawei_params(params)

        if self.collected_at is None:
            self.collected_at = raw.get("_collected_at") or time.time()

        return self


    def apply_huawei_params(self, params, kbyte_bytes=KILOBYTE_BYTES):
        if not params:
            return self

        sid = extract_session_id(params)
        if sid:
            self.session_id = sid

        group = clean_value(_pick(params, PARAM_ALIASES["user_group"]))
        if group:
            self.user_group = group

        limit, source = parse_time_limit(
            _pick(params, PARAM_ALIASES["time_limit"])
        )
        if limit is not None:
            self.time_limit = limit
            self.time_limit_src = source

        remain = first_int(_pick(params, PARAM_ALIASES["time_remain"]))
        if remain is not None:
            self.time_remain = remain

        for key, value in params.items():
            match = REALTIME_RE.match(str(key).strip())
            if not match:
                continue

            kbps = kbyte_per_min_to_kbps(value, kbyte_bytes)
            if kbps is not None:
                family = match.group(1).lower()
                direction = match.group(2).lower()
                self.rates["%s_%s" % (family, direction)] = kbps
        return self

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
        for key in (
            "id", "client_id", "username", "description",
            "band", "started", "src",
        ):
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

    def rate(self, family="ipv4", direction="inbound"):
        return self.rates.get("%s_%s" % (family, direction))

    def rate_download(self, family="ipv4"):
        """NE8000: outbound = ruch do klienta = download."""
        return self.rate(family, "outbound")

    def rate_upload(self, family="ipv4"):
        """NE8000: inbound = ruch od klienta = upload."""
        return self.rate(family, "inbound")

    @property
    def download_kbps(self):
        ipv4 = self.rate_download("ipv4")
        ipv6 = self.rate_download("ipv6")
        if ipv4 is not None or ipv6 is not None:
            return (ipv4 or 0) + (ipv6 or 0)
        return int(self.rates.get("total_download") or 0)

    @property
    def upload_kbps(self):
        ipv4 = self.rate_upload("ipv4")
        ipv6 = self.rate_upload("ipv6")
        if ipv4 is not None or ipv6 is not None:
            return (ipv4 or 0) + (ipv6 or 0)
        return int(self.rates.get("total_upload") or 0)

    def rate_text(self, family=None):
        if family:
            down = self.rate_download(family)
            up = self.rate_upload(family)
            if down is None and up is None:
                return "-"
            return "download %s / upload %s kbps" % (down or 0, up or 0)

        if self.rates:
            return "download %s / upload %s kbps" % (
                self.download_kbps,
                self.upload_kbps,
            )
        return "-"

    def apply_deltas(self, previous, elapsed_seconds):
        """Ustawia total_download/upload [kbps] z delt dwoch probek."""
        try:
            elapsed = float(elapsed_seconds)
        except (TypeError, ValueError):
            return self
        if elapsed <= 0:
            return self

        rx_now = parse_bytes_value(self.rx_bytes)
        tx_now = parse_bytes_value(self.tx_bytes)

        if isinstance(previous, dict):
            rx_old = parse_bytes_value(
                previous.get("rx_bytes", previous.get("rx", 0))
            )
            tx_old = parse_bytes_value(
                previous.get("tx_bytes", previous.get("tx", 0))
            )
        elif isinstance(previous, (list, tuple)) and len(previous) >= 2:
            rx_old = parse_bytes_value(previous[0])
            tx_old = parse_bytes_value(previous[1])
        else:
            return self

        rx_delta = max(0, rx_now - rx_old)
        tx_delta = max(0, tx_now - tx_old)

        self.rates["total_download"] = int(round(
            rx_delta * 8.0 / elapsed / 1000.0
        ))
        self.rates["total_upload"] = int(round(
            tx_delta * 8.0 / elapsed / 1000.0
        ))
        return self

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
        if down is None and up is None:
            return "-"
        return "%s/%s kbps" % (down, up)

    def db_band(self):
        value = (self.db or {}).get("band") or None
        if not value:
            return "-"
        try:
            down, up = str(value).split("/", 1)
            return "%s/%s kbps" % (int(float(down)), int(float(up)))
        except (ValueError, AttributeError):
            return str(value)

    def time_limit_text(self):
        if self.time_limit is None:
            return "-"
        text = "%s s = %s" % (
            self.time_limit,
            human_duration_long(self.time_limit),
        )
        if self.time_limit_src:
            text += " [%s]" % self.time_limit_src
        return text

    def time_remain_text(self):
        if self.time_remain is None:
            return "-"
        return "%s s = %s" % (
            self.time_remain,
            human_duration_long(self.time_remain),
        )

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
        return (
            datetime.now() - timedelta(seconds=int(self.uptime))
        ).strftime("%Y-%m-%d %H:%M:%S")

    def nat_active(self):
        active = [item for item in self.nat444 if item.get("active")]
        if not active:
            return None

        item = active[0]
        return "%s:%s-%s" % (
            item.get("public_ip"),
            item.get("port_start"),
            item.get("port_end"),
        )

    def raw_rows(self):
        return [
            [key, value]
            for key, value in sorted(self.raw.items())
            if not str(key).startswith("_")
        ]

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
        obj = cls(**{
            key: value
            for key, value in (data or {}).items()
            if key in known
        })
        return obj.backfill_from_raw()

    def short(self):
        return "%s@%s band=%s src=%s" % (
            self.username,
            self.pppoe_ip,
            self.band,
            self.src,
        )

    def __repr__(self):
        return "<ClientPPPoE %s>" % self.short()