"""application/gnmi_dialin.py

Dial-In gNMI (gnmic) -> TelemetryStore -> build_clients (zamiennik display_access_users).

Dlaczego gnmic, nie Telegraf: NE8000 wspiera tylko encoding=JSON, a access-table
to LISTA (klucz user-index) - Telegraf flattenuje i gubi tozsamosc usera.
gnmic --format json oddaje caly JSON, wiec mamy komplet pol.

Bezpieczenstwo: haslo przez GNMIC_PASSWORD (env), nie w argv. Backoff restartu
10->20->...->max 300 s (po pierwszej udanej notyfikacji reset), zeby nie dobic
limitu sesji gRPC ani lockoutu AAA przy awarii.

CLI:
  python3 -m application.gnmi_dialin --selftest
  python3 -m application.gnmi_dialin --probe 192.168.100.34 --once --limit 2
  python3 -m application.gnmi_dialin --probe 192.168.100.34 --once --keys
  python3 -m application.gnmi_dialin --probe 192.168.100.34 --once --ifaces
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

from .logger import Logger

MODULE_PREFIX_RE = re.compile(r"^[a-z0-9-]+:(?=[A-Za-z])")
ALNUM_RE = re.compile(r"[^a-z0-9]+")
INTERVAL_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h)?\s*$", re.I)


def interval_seconds(value, default=300.0):
    if isinstance(value, (int, float)):
        return float(value)
    match = INTERVAL_RE.match(str(value or ""))
    if not match:
        return float(default)
    number = float(match.group(1))
    unit = (match.group(2) or "s").lower()
    return number * {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]


def norm_key(name):
    text = MODULE_PREFIX_RE.sub("", str(name or "").strip())
    if "/" in text:
        text = text.rsplit("/", 1)[-1]
    return ALNUM_RE.sub("", text.lower())


FIELD_ALIASES = {
    "User access index": {"userindex", "userid", "index", "cid", "accessindex",
                          "accessuserindex"},
    "User name": {"username", "name", "login", "accountname"},
    "Domain name": {"domainname", "domain"},
    "State": {"state", "userstate", "accessstate", "status"},
    "User access type": {"useraccesstype", "accesstype", "type"},
    "User access interface": {"useraccessinterface", "accessinterface",
                              "interfacename", "interface", "ifname"},
    "User access PeVlan/CeVlan": {"useraccesspevlancevlan", "pevlancevlan",
                                  "vlans", "pevlancevlan"},
    "User MAC": {"usermac", "macaddress", "mac", "usermacaddress"},
    "Calling-station-id": {"callingstationid", "callingstation"},
    "User IP address": {"useripaddress", "ipaddress", "framedipaddress",
                        "framedip", "ipv4address", "userip", "ip"},
    "User IP netmask": {"useripnetmask", "netmask", "ipnetmask"},
    "User IPv6 NDRA Prefix": {"useripv6ndraprefix", "ipv6ndraprefix",
                              "ndraprefix", "ipv6prefix", "framedipv6prefix",
                              "ipv6address"},
    "User IPv6 PD Prefix": {"useripv6pdprefix", "ipv6pdprefix", "pdprefix",
                            "delegatedipv6prefix", "delegatedprefix"},
    "IPv6 DUID": {"ipv6duid", "duid"},
    "User-Group": {"usergroup", "groupname", "usergroupname"},
    "Inbound cir": {"inboundcir", "cirin", "upcir", "inputcir", "upstreamcir"},
    "Outbound cir": {"outboundcir", "cirout", "downcir", "outputcir",
                     "downstreamcir"},
    "Inbound pir": {"inboundpir", "pirin", "uppir"},
    "Outbound pir": {"outboundpir", "pirout", "downpir"},
    "Accounting session ID": {"accountingsessionid", "acctsessionid",
                              "sessionid", "acctsession"},
    "Accounting state": {"accountingstate", "acctstate"},
    "Online time (h:min:sec)": {"onlinetime", "onlinetimehminsec", "sessiontime",
                                "onlinetimehms"},
    "Access start time": {"accessstarttime", "starttime", "logintime"},
    "Accounting start time": {"accountingstarttime", "acctstarttime"},
    "Session time limit": {"sessiontimelimit", "sessiontimeout", "timelimit"},
    "Time remained(s)": {"timeremained", "timeremaineds", "timeremain"},
    "NAT IP address": {"natipaddress", "natpublicaddress", "nataddress"},
    "NAT Port Scope(Start,End)": {"natportscope", "natportscopestartend",
                                  "natportrange", "natports"},
    "Ipv4 Realtime speed inbound": {"ipv4realtimespeedinbound", "ipv4rtspeedinbound"},
    "Ipv4 Realtime speed outbound": {"ipv4realtimespeedoutbound", "ipv4rtspeedoutbound"},
    "Ipv6 Realtime speed inbound": {"ipv6realtimespeedinbound", "ipv6rtspeedinbound"},
    "Ipv6 Realtime speed outbound": {"ipv6realtimespeedoutbound",
                                     "ipv6rtspeedoutbound"},
    "Up bytes number(high,low)": {"upbytesnumberhighlow", "upbytes",
                                  "inboundbytes", "bytesin", "upoctets"},
    "Down bytes number(high,low)": {"downbytesnumberhighlow", "downbytes",
                                    "outboundbytes", "bytesout", "downoctets"},
    "Up packets number(high,low)": {"uppacketsnumberhighlow", "uppackets",
                                    "inboundpackets", "packetsin"},
    "Down packets number(high,low)": {"downpacketsnumberhighlow", "downpackets",
                                      "outboundpackets", "packetsout"},
    "IPV6 Up bytes number(high,low)": {"ipv6upbytesnumberhighlow", "ipv6upbytes",
                                       "ipv6inboundbytes"},
    "IPV6 Down bytes number(high,low)": {"ipv6downbytesnumberhighlow",
                                         "ipv6downbytes", "ipv6outboundbytes"},
    "IPV6 Up packets number(high,low)": {"ipv6uppacketsnumberhighlow",
                                         "ipv6uppackets"},
    "IPV6 Down packets number(high,low)": {"ipv6downpacketsnumberhighlow",
                                           "ipv6downpackets"},
    "Remain IPv6 lease(sec)": {"remainipv6leasesec", "ipv6leaseremain"},
    "User gateway address": {"usergatewayaddress", "gatewayaddress"},
    "User Primary-DNS": {"userprimarydns", "primarydns"},
    "User Secondary-DNS": {"usersecondarydns", "secondarydns"},
    "Vpn-Instance": {"vpninstance", "vrf"},
    "MTU": {"mtu"}, "MRU": {"mru"},
    "RADIUS-server-template": {"radiusservertemplate", "radiusserver"},
    "Author result": {"authorresult"}, "Authen result": {"authenresult"},
}

# --- gNMI access-table: nazwy lisci z huawei-bras-user-manage ---
FIELD_ALIASES.update({
    "User name": FIELD_ALIASES["User name"] | {"accessusername", "accusername"},
    "User IP address": FIELD_ALIASES["User IP address"] | {"accessipaddress"},
    "User MAC": FIELD_ALIASES["User MAC"] | {"accessmacaddress"},
    "User access interface": FIELD_ALIASES["User access interface"]
                             | {"accessinterface"},
    "User access type": FIELD_ALIASES["User access type"] | {"acctype"},
    "User IPv6 NDRA Prefix": FIELD_ALIASES["User IPv6 NDRA Prefix"]
                             | {"ipv6llaaddrprefix", "ipv6llaaddrpre"},
    "Ipv4 Realtime speed inbound": FIELD_ALIASES["Ipv4 Realtime speed inbound"]
                                   | {"ip4acctupflw"},
    "Ipv4 Realtime speed outbound": FIELD_ALIASES["Ipv4 Realtime speed outbound"]
                                    | {"ip4acctdnflw"},
    "Ipv6 Realtime speed inbound": FIELD_ALIASES["Ipv6 Realtime speed inbound"]
                                   | {"ip6acctupflw"},
    "Ipv6 Realtime speed outbound": FIELD_ALIASES["Ipv6 Realtime speed outbound"]
                                    | {"ip6acctdnflw"},
    "User IPv6 PD Prefix": FIELD_ALIASES["User IPv6 PD Prefix"]
                           | {"ipv6pdaddrprefix", "ipv6pdaddrpre"},
    "User-Group": FIELD_ALIASES["User-Group"] | {"usrgrpname"},
    "NAT IP address": FIELD_ALIASES["NAT IP address"] | {"natipaddr"},
    "Inbound cir": FIELD_ALIASES["Inbound cir"] | {"carcir"},
    "Outbound cir": FIELD_ALIASES["Outbound cir"] | {"sqcir"},
    "Inbound pir": FIELD_ALIASES["Inbound pir"] | {"carpir"},
    "Outbound pir": FIELD_ALIASES["Outbound pir"] | {"sqpir"},
    "Online time (h:min:sec)": FIELD_ALIASES["Online time (h:min:sec)"]
                               | {"acconlinetime"},
    "Access start time": FIELD_ALIASES["Access start time"] | {"accstarttime"},
    "Accounting state": FIELD_ALIASES["Accounting state"] | {"acctstate"},
    "Calling-station-id": FIELD_ALIASES["Calling-station-id"] | {"clngstaid"},
    "Session time limit": FIELD_ALIASES["Session time limit"] | {"timlimt"},
    "Time remained(s)": FIELD_ALIASES["Time remained(s)"] | {"timremain"},
    "User gateway address": FIELD_ALIASES["User gateway address"]
                            | {"gatewayaddr"},
    "RADIUS-server-template": FIELD_ALIASES["RADIUS-server-template"]
                              | {"rdstemplatename"},
    "User Primary-DNS": FIELD_ALIASES["User Primary-DNS"] | {"dnsaddr"},
    "User access index": FIELD_ALIASES["User access index"]
                         | {"accessindex"},
    "Up bytes number(high,low)": FIELD_ALIASES["Up bytes number(high,low)"]
                                 | {"ip4flwupstbyt"},
    "Down bytes number(high,low)": FIELD_ALIASES["Down bytes number(high,low)"]
                                   | {"ip4flwdnstbyt"},
    "Up packets number(high,low)": FIELD_ALIASES["Up packets number(high,low)"]
                                   | {"ip4flwupstpkt"},
    "Down packets number(high,low)": FIELD_ALIASES["Down packets number(high,low)"]
                                     | {"ip4flwdnstpkt"},
    "IPV6 Up bytes number(high,low)": FIELD_ALIASES["IPV6 Up bytes number(high,low)"]
                                      | {"ip6flwupstbyt"},
    "IPV6 Down bytes number(high,low)":
        FIELD_ALIASES["IPV6 Down bytes number(high,low)"] | {"ip6flwdnstbyt"},
    "IPV6 Up packets number(high,low)":
        FIELD_ALIASES["IPV6 Up packets number(high,low)"] | {"ip6flwupstpkt"},
    "IPV6 Down packets number(high,low)":
        FIELD_ALIASES["IPV6 Down packets number(high,low)"] | {"ip6flwdnstpkt"},
})

FIELD_SUFFIX = {
    "User name": ("username",),
    "User IP address": ("useripaddress", "ipaddress"),
    "User IPv6 NDRA Prefix": ("ipv6ndraprefix",),
    "User IPv6 PD Prefix": ("ipv6pdprefix",),
    "Accounting session ID": ("accountingsessionid", "acctsessionid"),
    "Online time (h:min:sec)": ("onlinetime",),
}

USERNAME_KEYS = {"username", "login"}
IP_KEYS = {"useripaddress", "ipaddress", "framedipaddress", "userip", "ip"}
INDEX_KEYS = {"userindex", "userid", "index", "cid", "accessindex"}

COUNTER_FIELDS = {
    "Up bytes number(high,low)", "Down bytes number(high,low)",
    "Up packets number(high,low)", "Down packets number(high,low)",
    "IPV6 Up bytes number(high,low)", "IPV6 Down bytes number(high,low)",
    "IPV6 Up packets number(high,low)", "IPV6 Down packets number(high,low)",
}


def _canonical(key, path_keys):
    candidates = [norm_key(key)]
    for part in reversed(path_keys or ()):
        candidates.append(norm_key(part))
    candidates.append(norm_key("".join(path_keys or ()) + str(key)))
    for candidate in candidates:
        if not candidate:
            continue
        for canonical, aliases in FIELD_ALIASES.items():
            if candidate in aliases:
                return canonical
    for candidate in candidates:
        for canonical, suffixes in FIELD_SUFFIX.items():
            if any(candidate.endswith(s) for s in suffixes):
                return canonical
    return None


def _scalar(value):
    if isinstance(value, (dict, list)):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    return str(value)


def _counter_value(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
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
                return _counter_value(value[key])
        return None
    text = str(value).strip()
    match = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
    if match:
        return (int(match.group(1)) << 32) + int(match.group(2))
    match = re.match(r"^\s*(\d+)", text)
    return int(match.group(1)) if match else None


def flatten_leaves(node, path=()):
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        name = MODULE_PREFIX_RE.sub("", str(key))
        if isinstance(value, dict):
            yield from flatten_leaves(value, path + (name,))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    yield from flatten_leaves(item, path + (name,))
                else:
                    yield path + (name,), name, item
        else:
            yield path + (name,), name, value

def _fold_counters(node, depth=0):
    """{'x': {'high':a,'low':b}} -> {'x': '(a,b)'}  (rekurencyjnie).

    gnmi_columns sklada '-hi'/'-lo' w {'high','low'}, ale flatten_leaves()
    rozkladal ten dict na dwa osobne liscie - i COUNTER_FIELDS nie widzialy
    licznika. Stad RX/TX = 0. Po zlozeniu w '(a,b)' dziala _counter_value().
    """
    if depth > 24:
        return node
    if isinstance(node, list):
        return [_fold_counters(v, depth + 1) for v in node]
    if not isinstance(node, dict):
        return node

    out = {}
    for key, value in node.items():
        if isinstance(value, dict):
            keys = {str(k).lower() for k in value}
            if keys and keys <= {"high", "low", "hi", "lo"}:
                high = value.get("high", value.get("High", value.get("hi", 0)))
                low = value.get("low", value.get("Low", value.get("lo", 0)))
                try:
                    out[key] = "(%d,%d)" % (int(high), int(low))
                except (TypeError, ValueError):
                    out[key] = _fold_counters(value, depth + 1)
                continue
            out[key] = _fold_counters(value, depth + 1)
        else:
            out[key] = value
    return out

def to_params(node):
    if not isinstance(node, dict):
        return {}
    node = _fold_counters(node)
    params, nat_start, nat_end = {}, None, None

    for path_keys, leaf, value in flatten_leaves(node):
        canonical = _canonical(leaf, path_keys)
        scalar = _scalar(value)
        if scalar is None or scalar == "":
            continue

        if canonical is None:
            low = norm_key(leaf)
            if low in ("natportscopestart", "natstartport"):
                nat_start = scalar
                continue
            if low in ("natportscopeend", "natendport"):
                nat_end = scalar
                continue
            params.setdefault("raw/" + "/".join(path_keys + (leaf,)), scalar)
            continue

        if canonical in COUNTER_FIELDS:
            number = _counter_value(value)
            if number is None:
                continue
            params[canonical] = number
            continue

        if canonical == "NAT Port Scope(Start,End)":
            if isinstance(value, dict):
                nat_start = value.get("start", value.get("Start", nat_start))
                nat_end = value.get("end", value.get("End", nat_end))
            elif isinstance(value, list) and len(value) >= 2:
                nat_start, nat_end = value[0], value[1]
            else:
                params[canonical] = str(scalar)
            continue

        params[canonical] = scalar if isinstance(scalar, bool) else str(scalar)

    if nat_start is not None or nat_end is not None:
        params["NAT Port Scope(Start,End)"] = "%s,%s" % (nat_start or "-",
                                                        nat_end or "-")
    if "Calling-station-id" not in params and params.get("User MAC"):
        params["Calling-station-id"] = params["User MAC"]
    if params.get("User IPv6 PD Prefix") and not params.get("User IPv6 NDRA Prefix"):
        params.pop("User IPv6 PD Prefix", None)
    return params


def _shallow_keys(node, max_depth=2, _depth=0):
    """Znormalizowane nazwy kluczy do max_depth w dol (bez wchodzenia w listy)."""
    if not isinstance(node, dict) or _depth > max_depth:
        return
    for key, value in node.items():
        yield norm_key(key)
        if _depth < max_depth and isinstance(value, dict):
            yield from _shallow_keys(value, max_depth, _depth + 1)


def _shallow_is_user(node):
    """Pojedynczy user: username ORAZ (ip lub index) na plytkim poziomie."""
    if not isinstance(node, dict):
        return False
    keys = set(_shallow_keys(node, 2))
    if not (keys & USERNAME_KEYS):
        return False
    return bool(keys & (IP_KEYS | INDEX_KEYS))


def is_user_node(node):
    """Czy dict to JEDEN access-user (a nie kontener listy userow)."""
    if not isinstance(node, dict):
        return False
    for value in node.values():
        if isinstance(value, list) and any(
                isinstance(item, dict) and _shallow_is_user(item)
                for item in value):
            return False
    return _shallow_is_user(node)


def _find_user_lists(node, out, depth=0, limit=20000):
    """Rekurencyjnie zbiera POJEDYNCZE wpisy userow (lista dictow)."""
    if depth > 24 or len(out) >= limit:
        return
    if isinstance(node, list):
        if node and all(isinstance(i, dict) for i in node):
            users = [i for i in node if is_user_node(i)]
            if users:
                out.extend(users)
                return
        for item in node:
            _find_user_lists(item, out, depth + 1, limit)
        return
    if not isinstance(node, dict):
        return
    if is_user_node(node):
        out.append(node)
        return
    for value in node.values():
        _find_user_lists(value, out, depth + 1, limit)


def extract_user_nodes(obj, _depth=0, _limit=20000):
    found = []
    _find_user_lists(obj, found, _depth, _limit)
    return found


def extract_from_gnmic(payload):
    """Payload gnmic / Telegraf / raw -> lista dictow POJEDYNCZYCH userow."""
    found = []
    objects = payload if isinstance(payload, list) else [payload]

    def walk(obj, depth=0):
        if depth > 24:
            return
        if isinstance(obj, list):
            for item in obj:
                walk(item, depth + 1)
            return
        if not isinstance(obj, dict):
            return
        updates = obj.get("updates") or obj.get("update")
        if updates:
            for update in (updates if isinstance(updates, list) else [updates]):
                if not isinstance(update, dict):
                    continue
                values = update.get("values")
                if values is None and ("Path" in update or "path" in update):
                    values = {k: v for k, v in update.items()
                              if k not in ("Path", "path", "timestamp")}
                if values is not None:
                    _find_user_lists(values, found)
            return
        _find_user_lists(obj, found)

    for obj in objects:
        walk(obj)
    if not found:
        _find_user_lists(payload, found)
    return found


class TelemetryAccessUsers(dict):
    def __init__(self, source="gnmi", router=None):
        super().__init__()
        self.duplicates = {}
        self.source = source
        self.router = router
        self.updated_at = None
        self.notifications = 0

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

    @property
    def age(self):
        if not self.updated_at:
            return None
        return round(time.time() - self.updated_at, 1)

    def param_list(self):
        out = []
        for params in self.values():
            out.append(params)
            out.extend(self.duplicates.get(params.get("User name"), []))
        return out

# ------------------------------------------------------------------ bezpieczne liczby
def _as_float(value, default=0.0):
    """Cokolwiek dostaniemy (None, funkcja, '12.5', 12) -> float z defaultem.

    Zabezpiecza arytmetyke czasu: jesli przez pomylke w atrybucie znajdzie sie
    funkcja (np. 'started_at = time.time' bez nawiasow), nie wywalimy
    'bad operand type for unary -: function'.
    """
    if callable(value):
        return float(default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


class TelemetryStore:
    """Cache telemetrii gNMI: per router -> {klucz: (params, seen, router)}."""

    def __init__(self, expire_factor=2.5, min_expire=120.0):
        self._lock = threading.RLock()
        self.expire_factor = float(expire_factor)
        self.min_expire = float(min_expire)
        self._routers = {}
        self._meta = {}
        self._interval = {}
        self._polling = {}
        self._duration = {}
        self.started_at = time.time()      # liczba, nie funkcja
        self.first_ingest = {}             # router -> ts pierwszego zapisu

    # ---------------------------------------------------------- konfiguracja
    def set_interval(self, router, seconds):
        with self._lock:
            self._interval[router] = max(10.0, _as_float(seconds, 300.0))

    def interval(self, router):
        with self._lock:
            value = self._interval.get(router)
        return max(10.0, _as_float(value, 300.0))

    def expire_after(self, router):
        return max(self.min_expire, self.interval(router) * self.expire_factor)

    def max_age(self, router, base=900.0):
        """Adaptacyjny limit wieku telemetrii (age liczymy od ostatniego ingestu).

        Bez tego duze routery (cykl 350-500 s) wypadaly na fallback SSH przy
        kazdym obrocie, podwojnie obciazajac CPU routera.
        """
        interval = self.interval(router)
        duration = self.duration(router)
        return max(_as_float(base, 900.0), interval * 2.5,
                   _as_float(duration, 0.0) * 3.0, 600.0)

    def warmup_left(self, router, warmup_seconds=900.0):
        """Ile sekund warmupu zostalo (0 = po warmupie albo juz jest ingest)."""
        with self._lock:
            if router in self.first_ingest:
                return 0.0
            start = _as_float(self.started_at, time.time())
        elapsed = max(0.0, time.time() - start)
        return max(0.0, _as_float(warmup_seconds, 900.0) - elapsed)

    # ---------------------------------------------------------- stan odczytu
    def begin_poll(self, router):
        with self._lock:
            self._polling[router] = time.time()

    def end_poll(self, router, duration=None):
        with self._lock:
            self._polling.pop(router, None)
            if duration is not None:
                self._duration[router] = _as_float(duration, 0.0)

    def busy(self, router):
        with self._lock:
            return router in self._polling

    def duration(self, router):
        with self._lock:
            value = self._duration.get(router)
        return None if value is None else _as_float(value, 0.0)

    # ---------------------------------------------------------- zapis
    def ingest_params(self, router, params_list, source="gnmi"):
        if not router:
            return 0
        now = time.time()                       # PRZED uzyciem w first_ingest
        added = 0
        with self._lock:
            bucket = self._routers.setdefault(router, {})
            for params in (params_list or []):
                if not isinstance(params, dict):
                    continue
                name = str(params.get("User name") or "").strip().lower()
                ip = str(params.get("User IP address") or "").strip().split("/")[0]
                index = params.get("User access index")
                key = str(index if index not in (None, "") else (name + "|" + ip))
                if key not in bucket:
                    added += 1
                bucket[key] = (params, now, router)

            meta = self._meta.setdefault(router, {
                "notifications": 0, "errors": 0, "last_error": None,
                "last_ingest": None, "last_ingest_size": 0, "source": source,
            })
            meta["notifications"] = int(meta.get("notifications") or 0) + 1
            meta["last_ingest"] = now
            meta["last_ingest_size"] = len(params_list or [])
            meta["source"] = source

            if router not in self.first_ingest:
                self.first_ingest[router] = now
        return added

    def ingest_payload(self, router, payload, source="gnmi"):
        nodes = extract_from_gnmic(payload)
        if not nodes:
            return 0, 0
        params_list = [to_params(node) for node in nodes]
        params_list = [p for p in params_list if p.get("User name")]
        self.ingest_params(router, params_list, source=source)
        return len(nodes), len(params_list)

    def mark_error(self, router, message):
        with self._lock:
            meta = self._meta.setdefault(router, {})
            meta["errors"] = int(meta.get("errors") or 0) + 1
            meta["last_error"] = str(message)[:300]

    # ---------------------------------------------------------- odczyt
    def _live(self, router):
        expire = self.expire_after(router)
        now = time.time()
        with self._lock:
            bucket = self._routers.get(router) or {}
            for key in [k for k, item in bucket.items()
                        if (now - _as_float(item[1], 0.0)) > expire]:
                bucket.pop(key, None)
            return list(bucket.values())

    def users(self, router, require_pppoe=True):
        rows = self._live(router)
        result = TelemetryAccessUsers("gnmi", router)

        known_type = any(params.get("User access type") for params, _, _ in rows)
        for params, _, _ in rows:
            if require_pppoe and known_type:
                access_type = str(params.get("User access type") or "").lower()
                if access_type and "pppoe" not in access_type:
                    continue
            name = str(params.get("User name") or "").strip().lower()
            if not name:
                continue
            if name in result:
                result.duplicates.setdefault(name, []).append(params)
            else:
                result[name] = params

        meta = self._meta.get(router) or {}
        result.updated_at = meta.get("last_ingest")
        result.notifications = int(meta.get("notifications") or 0)
        if not result.updated_at:
            seen = [_as_float(s, 0.0) for _, s, _ in rows]
            result.updated_at = max(seen) if seen else None
        return result

    def param_list(self, router, require_pppoe=True):
        return self.users(router, require_pppoe).param_list()

    def age(self, router):
        meta = self._meta.get(router) or {}
        last = meta.get("last_ingest")
        if not last:
            return None
        return round(max(0.0, time.time() - _as_float(last, 0.0)), 1)

    def status(self):
        with self._lock:
            out, now = {}, time.time()
            for router, bucket in self._routers.items():
                expire = self.expire_after(router)
                meta = dict(self._meta.get(router) or {})
                meta["users"] = sum(
                    1 for _, seen, _ in bucket.values()
                    if (now - _as_float(seen, 0.0)) <= expire)
                meta["stored"] = len(bucket)
                meta["age"] = self.age(router)
                meta["expire_after"] = expire
                meta["busy"] = router in self._polling
                meta["duration"] = self.duration(router)
                meta["warmup_left"] = round(self.warmup_left(router), 1)
                out[router] = meta
            return out

    def drop(self, router):
        with self._lock:
            self._routers.pop(router, None)
            self._meta.pop(router, None)
            self._polling.pop(router, None)
            self._duration.pop(router, None)
            self.first_ingest.pop(router, None)


STORE = TelemetryStore()


class GnmiRouter(threading.Thread):
    def __init__(self, name, address, cfg, logger=None, store=None):
        super().__init__(name="GNMI-%s" % name, daemon=True)
        self.router, self.address, self.cfg = name, address, cfg or {}
        self.logger = logger or Logger()
        self.store = store or STORE
        self.binary = self.cfg.get("binary") or "/usr/local/bin/gnmic"
        self.username = self.cfg.get("username") or None
        self.password = self.cfg.get("password") or None
        self.encoding = self.cfg.get("encoding") or "json"
        self.paths = list(self.cfg.get("paths") or
                          [self.cfg.get("path") or
                           "/huawei-bras-user-manage:bras-user-manage/"
                           "access-tables/access-table"])
        self.sample_interval = self.cfg.get("sample_interval") or "300s"
        self.mode = str(self.cfg.get("mode") or "once").lower()
        self.request_timeout = str(self.cfg.get("timeout") or "300s")
        self.max_msg_size = int(self.cfg.get("max_msg_size")
                                or 64 * 1024 * 1024)
        self.extra_args = list(self.cfg.get("extra_args") or [])
        self.restart_delay = float(self.cfg.get("restart_delay") or 10)
        self.restart_delay_max = float(self.cfg.get("restart_delay_max") or 300)
        self.password_via_env = bool(self.cfg.get("password_via_env", True))
        self.use_tls = bool((self.cfg.get("tls") or {}).get("enabled", False))
        self.skip_verify = bool((self.cfg.get("tls") or {}).get("skip_verify", True))
        self._stop = threading.Event()
        self._proc = None
        self._stderr_tail = []
        self.last_error = None
        self.lines = 0
        self.notifications = 0
        self._backoff = self.restart_delay
        self.store.set_interval(self.router,
                                interval_seconds(self.sample_interval, 300))

    def log(self, level, text):
        self.logger.display(level, text, self.router)

    def command(self):
        cmd = [self.binary, "-a", self.address]
        if self.username:
            cmd += ["-u", self.username]
        if self.password and not self.password_via_env:
            cmd += ["-p", self.password]
        cmd += ["--encoding", self.encoding, "--format", "json",
                "--timeout", self.request_timeout,
                "--max-msg-size", str(self.max_msg_size)]
        if self.use_tls:
            if self.skip_verify:
                cmd += ["--skip-verify"]
        else:
            cmd += ["--insecure"]
        cmd += ["subscribe"]
        for path in self.paths:
            cmd += ["--path", path]
        cmd += ["--mode", "stream", "--stream-mode", "sample",
                "--sample-interval", str(self.sample_interval)]
        cmd += self.extra_args
        return cmd

    def _env(self):
        env = dict(os.environ)
        if self.password:
            env["GNMIC_PASSWORD"] = self.password
        return env

    def _next_backoff(self):
        wait = self._backoff
        self._backoff = min(self._backoff * 2, self.restart_delay_max)
        return wait

    def _run_columns(self):
        """Petla: kolumny access-table -> TelemetryStore (adaptacyjnie)."""
        import time as _time
        try:
            from . import gnmi_columns
        except Exception as exc:
            self.last_error = "brak gnmi_columns: %s" % exc
            self.log("err", self.last_error)
            return

        interval = max(60.0, interval_seconds(self.sample_interval, 300))
        workers = int(self.cfg.get("columns_workers", 1) or 1)
        batch = int(self.cfg.get("columns_batch", 1) or 1)
        self.log("1v", "gNMI columns start (%s, co %.0fs, workers=%d, batch=%d)"
                 % (self.address, interval, workers, batch))

        wait = min(30.0, interval)
        cycle = 0
        while not self._stop.is_set():
            started = _time.time()
            cycle += 1
            params_list = []

            self.store.begin_poll(self.router)
            try:
                nodes = gnmi_columns.fetch(
                    self.cfg, self.address, self.logger, self.router,
                    paths=self.cfg.get("columns") or None,
                    with_qos=bool(self.cfg.get("columns_qos", True)),
                    with_flow=bool(self.cfg.get("columns_flow", True)),
                    batch_size=batch,
                    cycle=cycle,
                )
                params_list = [to_params(node) for node in nodes]
                params_list = [p for p in params_list if p.get("User name")]

                if params_list:
                    self.store.ingest_params(self.router, params_list,
                                             source="gnmi-columns")
                    self.notifications += 1
                    self.lines += len(params_list)
                    self._backoff = self.restart_delay
                else:
                    self.store.mark_error(self.router, "kolumny: 0 userow")
                    self.log("e1", "kolumny: 0 userow (cykl %d)" % cycle)
            except Exception as exc:
                self.store.mark_error(self.router, exc)
                self.last_error = str(exc)
                self.log("e2", "kolumny: %s" % exc)

            duration = _time.time() - started
            self.store.end_poll(self.router, duration)

            if params_list:
                wait = max(interval, duration * 1.2)
                self.log("1v", "gNMI done: %d userow w %.1fs (w cache: %d) "
                               "- nastepny odczyt za %.0fs"
                         % (len(params_list), duration,
                            len(self.store.users(self.router)), wait))
            else:
                wait = self._next_backoff()
                self.log("e1", "gNMI done: bez danych (%.1fs) - ponowie za %.0fs"
                         % (duration, wait))

            self._stop.wait(wait)

    def run(self):
        if self.mode == "columns":
            return self._run_columns()
        if not shutil.which(self.binary) and not os.path.exists(self.binary):
            self.last_error = "brak gnmic: %s" % self.binary
            self.log("err", self.last_error)
            return
        self.log("1v", "gNMI dial-in start (%s, %s, %s, haslo=%s)"
                 % (self.address, self.encoding, self.sample_interval,
                    "env" if self.password_via_env else "argv"))

        while not self._stop.is_set():
            try:
                proc = subprocess.Popen(self.command(), stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True,
                                        bufsize=1, env=self._env())
            except OSError as exc:
                self.last_error = "start gnmic: %s" % exc
                self.log("err", self.last_error)
                self._stop.wait(self._next_backoff())
                continue

            self._proc = proc
            threading.Thread(target=self._drain_stderr, args=(proc,),
                             daemon=True,
                             name="GNMI-err-%s" % self.router).start()
            self.log("i", "gnmic pid=%s" % proc.pid)

            try:
                for line in proc.stdout:
                    if self._stop.is_set():
                        break
                    self._handle_line(line)
            except Exception as exc:
                self.last_error = "read: %s" % exc
                self.log("err", self.last_error)

            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
            self._proc = None
            if self._stop.is_set():
                break

            tail = self._stderr_tail[-1] if self._stderr_tail else "-"
            low = " ".join(self._stderr_tail[-5:]).lower()
            hint = ""
            if "unauthenticated" in low:
                hint = (" | UNAUTHENTICATED: haslo/env, limit sesji gRPC "
                        "(display grpc session) lub lockout AAA - odczekaj")
                self.store.mark_error(self.router, "unauthenticated")
            elif "invalidargument" in low or "notfound" in low:
                hint = (" | PATH: klucz z '/' jest OK literalnie; sprawdz nazwe "
                        "liscia (common-statistics, nie statistics)")
                self.store.mark_error(self.router, "invalid path")

            wait = self._next_backoff()
            self.log("e1", "gnmic rc=%s - restart za %.0fs%s | %s"
                     % (proc.returncode, wait, hint, tail))
            self._stop.wait(wait)

        self.log("i", "gNMI dial-in stop")

    def _drain_stderr(self, proc):
        try:
            for line in proc.stderr:
                text = (line or "").rstrip()
                if not text:
                    continue
                self._stderr_tail.append(text[:300])
                del self._stderr_tail[:-20]
                if "error" in text.lower() or "fatal" in text.lower():
                    self.log("e2", text[:300])
        except Exception:
            pass

    def _handle_line(self, line):
        text = (line or "").strip()
        if not text or text[0] not in "{[":
            return
        self.lines += 1
        try:
            payload = json.loads(text)
        except ValueError:
            self.log("e3", "nie-JSON: %s" % text[:120])
            return
        try:
            nodes, params = self.store.ingest_payload(self.router, payload,
                                                     source="gnmi")
        except Exception as exc:
            self.store.mark_error(self.router, exc)
            self.log("e2", "ingest: %s" % exc)
            return

        self.notifications += 1
        if self.notifications == 1:
            self._backoff = self.restart_delay
            self.log("p2", "pierwsza notyfikacja - backoff zresetowany")

        total = len(self.store.users(self.router))
        if self.notifications <= 3 or self.notifications % 10 == 0:
            self.log("1v", "notyfikacja #%d: %d userow w JSON, %d w cache"
                     % (self.notifications, nodes, total))
        elif nodes == 0:
            self.log("e3", "notyfikacja bez userow (payload %d B)" % len(text))

    def warmup_left(self, router, warmup_seconds=900.0):
        """Ile sekund zostalo warmupu — 0 gdy po warmupie albo jest juz ingest."""
        if router in self.first_ingest:
            return 0.0
        elapsed = time.time() - float(getattr(self, "started_at", 0) or 0)
        return max(0.0, float(warmup_seconds) - elapsed)

    def stop(self):
        self._stop.set()
        proc = self._proc
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass

    def status(self):
        return {
            "router": self.router, "address": self.address,
            "mode": self.mode,
            "running": bool(self._proc is not None and self._proc.poll() is None),
            "pid": getattr(self._proc, "pid", None),
            "lines": self.lines, "notifications": self.notifications,
            "last_error": self.last_error,
            "sample_interval": self.sample_interval,
            "stderr": self._stderr_tail[-3:],
            "users": len(self.store.users(self.router)),
            "age": self.store.age(self.router),
        }


class GnmiDialinManager:
    def __init__(self, config, logger=None, store=None):
        self.config = config or {}
        self.cfg = self.config.get("gnmi") or {}
        self.logger = logger or Logger()
        self.store = store or STORE
        self.enabled = bool(self.cfg.get("enabled", False))
        self.threads = {}

    def _router_configs(self):
        cfg = self.cfg or {}
        out = {}
        shared = {k: v for k, v in cfg.items() if k != "routers"}
        for name, entry in (cfg.get("routers") or {}).items():
            merged = dict(shared)
            merged.update(entry or {})
            merged.setdefault("path", "/huawei-bras-user-manage:bras-user-manage/"
                                      "access-tables/access-table")
            address = merged.get("address") or "%s:%s" % (
                merged.get("host") or name, merged.get("port") or 57400)
            out[name] = (address, merged)
        if not out and cfg.get("host"):
            merged = dict(shared)
            merged.setdefault("path", "/huawei-bras-user-manage:bras-user-manage/"
                                      "access-tables/access-table")
            out["default"] = ("%s:%s" % (cfg["host"], cfg.get("port") or 57400),
                              merged)
        return out

    def start(self):
        if not self.enabled:
            self.logger.display("2v", "gNMI dial-in wylaczony (gnmi.enabled=false)",
                                "GNMI")
            return []
        for name, (address, cfg) in self._router_configs().items():
            if name in self.threads:
                continue
            thread = GnmiRouter(name, address, cfg, self.logger, self.store)
            thread.start()
            self.threads[name] = thread
            self.logger.display("i", "gNMI: %s -> %s (%s)"
                                % (name, address, cfg.get("sample_interval")),
                                "GNMI")
        return list(self.threads.values())

    def stop(self):
        for thread in self.threads.values():
            try:
                thread.stop()
            except Exception:
                pass
        self.threads = {}

    def status(self):
        return {"enabled": self.enabled,
                "routers": {n: t.status() for n, t in self.threads.items()},
                "store": self.store.status()}


def create_telemetry_router(ctx=None):
    from fastapi import APIRouter, Body, HTTPException, Query, Request

    router = APIRouter(prefix="/telemetry", tags=["telemetry"])
    store = getattr(ctx, "telemetry_store", None) if ctx is not None else None
    store = store or STORE
    manager = getattr(ctx, "gnmi", None) if ctx is not None else None

    @router.post("/ingest")
    async def ingest(request: Request,
                     router_name: str = Query(None, alias="router"),
                     kind: str = Query("users"), body: dict = Body(...)):
        if not router_name:
            raise HTTPException(status_code=422, detail="brak ?router=NAZWA")
        try:
            nodes, params = store.ingest_payload(router_name, body, source=kind)
        except Exception as exc:
            store.mark_error(router_name, exc)
            raise HTTPException(status_code=400, detail=str(exc))
        if kind != "users":
            return {"status": "ok", "router": router_name, "kind": kind,
                    "received": nodes, "stored": 0,
                    "note": "payload bez access-userow (agregaty)"}
        return {"status": "ok", "router": router_name, "kind": kind,
                "received": nodes, "stored": params,
                "users": len(store.users(router_name)),
                "age": store.age(router_name)}

    @router.get("/status")
    def status():
        data = {"store": store.status()}
        if manager is not None:
            data["gnmi"] = manager.status()
        return data

    @router.get("/users")
    def users(router_name: str = Query(None, alias="router"),
              login: str = None, limit: int = Query(50, le=5000)):
        if not router_name:
            raise HTTPException(status_code=422, detail="brak ?router=NAZWA")
        access = store.users(router_name)
        rows = []
        for name, params in access.items():
            if login and login.lower() not in str(name).lower():
                continue
            rows.append({"login": name, **params})
        return {"router": router_name, "count": len(access), "age": access.age,
                "duplicates": len(access.duplicates), "users": rows[:limit]}

    @router.post("/reload")
    def reload():
        if manager is None:
            raise HTTPException(status_code=503, detail="brak managera gNMI")
        manager.stop()
        manager.start()
        return {"status": "ok", "routers": list(manager.threads)}

    return router


# ------------------------------------------------------------------ selftest
GNMIC_SAMPLE = {
    "source": "192.168.100.34:57400",
    "subscription-name": "default-1",
    "timestamp": 1793870000000000000,
    "updates": [
        {
            "Path": "huawei-bras-user-manage:bras-user-manage/access-tables",
            "values": {
                "huawei-bras-user-manage:bras-user-manage": {
                    "access-tables": {
                        "access-table": [
                            {
                                "user-index": 10344,
                                "user-name": "200000320990_N7NYpB@multiplay.pl",
                                "domain-name": "multiplay-radius-ppp",
                                "user-state": "used",
                                "access-type": "pppoe",
                                "access-interface": "Virtual-Ethernet0/1/2.3015",
                                "user-mac": "6c11-baab-f1fb",
                                "calling-station-id": "6c:11:ba:ab:f1:fb",
                                "ipv4": {
                                    "ip-address": "10.16.66.51",
                                    "netmask": "255.255.255.255",
                                },
                                "ipv6": {
                                    "ndra-prefix": "2A00:C020:80FE:261B::/64",
                                    "pd-prefix": "2A00:C020:80FE:261C::/64",
                                },
                                "qos": {
                                    "inbound-cir": "102400",
                                    "outbound-cir": "614400",
                                },
                                "accounting": {
                                    "session-id": "AGR34-H0040229250086363979bAAAABO",
                                    "online-time": "21:45:14",
                                    "up-bytes": {
                                        "high": 0,
                                        "low": 5414604,
                                    },
                                    "down-bytes": {
                                        "high": 0,
                                        "low": 2569344,
                                    },
                                    "up-packets": {
                                        "high": 0,
                                        "low": 31163,
                                    },
                                    "down-packets": {
                                        "high": 0,
                                        "low": 19956,
                                    },
                                },
                                "group-name": "pppoe-sl-nat1n-4",
                                "nat-ip-address": "178.219.138.229",
                                "nat-port-scope-start": 35840,
                                "nat-port-scope-end": 37887,
                            },
                            {
                                "user-index": 10345,
                                "user-name": "200000823689_pvwGdB@multiplay.pl",
                                "user-state": "used",
                                "access-type": "pppoe",
                                "access-interface": "Virtual-Ethernet0/1/2.2967",
                                "ipv4": {
                                    "ip-address": "10.31.218.205",
                                },
                                "qos": {
                                    "inbound-cir": "307200",
                                    "outbound-cir": "1024000",
                                },
                                "accounting": {
                                    "session-id": "AGR34-H0040229250086363979bAAAABP",
                                    "online-time": "10:00:00",
                                    "up-bytes": "(0,1000)",
                                    "down-bytes": "(0,2000)",
                                },
                            },
                        ]
                    }
                }
            }
        }
    ]
}

def selftest():
    ok = True

    def check(name, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-32s %s" % (name, detail))
        else:
            ok = False
            print("[FAIL] %-32s %s" % (name, detail))

    nodes = extract_from_gnmic(GNMIC_SAMPLE)
    check("extract users", len(nodes) == 2, str(len(nodes)))
    check("kazdy user osobno",
          len({to_params(n).get("User name") for n in nodes}) == 2,
          str(len({to_params(n).get("User name") for n in nodes})))

    params = to_params(nodes[0]) if nodes else {}
    check("1/User name", params.get("User name") ==
          "200000320990_N7NYpB@multiplay.pl", params.get("User name"))
    check("1/User IP", params.get("User IP address") == "10.16.66.51",
          params.get("User IP address"))
    check("1/IPv6 ND", params.get("User IPv6 NDRA Prefix") ==
          "2A00:C020:80FE:261B::/64", params.get("User IPv6 NDRA Prefix"))
    check("1/IPv6 PD", params.get("User IPv6 PD Prefix") ==
          "2A00:C020:80FE:261C::/64", params.get("User IPv6 PD Prefix"))
    check("1/Inbound cir", params.get("Inbound cir") == "102400",
          params.get("Inbound cir"))
    check("1/Session ID", params.get("Accounting session ID") ==
          "AGR34-H0040229250086363979bAAAABO",
          params.get("Accounting session ID"))
    check("1/up-bytes dict", params.get("Up bytes number(high,low)") == 5414604,
          str(params.get("Up bytes number(high,low)")))
    check("1/down-bytes dict",
          params.get("Down bytes number(high,low)") == 2569344,
          str(params.get("Down bytes number(high,low)")))
    check("1/NAT scope",
          params.get("NAT Port Scope(Start,End)") == "35840,37887",
          params.get("NAT Port Scope(Start,End)"))
    check("1/User-Group", params.get("User-Group") == "pppoe-sl-nat1n-4",
          params.get("User-Group"))

    params2 = to_params(nodes[1]) if len(nodes) > 1 else {}
    check("2/up-bytes '(h,l)'",
          params2.get("Up bytes number(high,low)") == 1000,
          str(params2.get("Up bytes number(high,low)")))
    check("2/IPv6 brak", not params2.get("User IPv6 NDRA Prefix"),
          str(params2.get("User IPv6 NDRA Prefix")))

    try:
        from .huawei_access import build_clients
        from .client import ClientPPPoE
        clients = build_clients([to_params(n) for n in nodes], ClientPPPoE,
                                None, "AGR34", "gnmi")
        check("build_clients", len(clients) == 2, str(sorted(clients)))
        client = clients.get("10.16.66.51")
        check("client exists", client is not None)
        if client is not None:
            check("client band", client.band == "614400/102400",
                  str(client.band))
            check("client uptime",
                  client.uptime == 21 * 3600 + 45 * 60 + 14, str(client.uptime))
            check("client sid", getattr(client, "session_id", None) ==
                  "AGR34-H0040229250086363979bAAAABO",
                  str(getattr(client, "session_id", None)))
            check("rx=down", client.rx_bytes == 2569344, str(client.rx_bytes))
            check("tx=up", client.tx_bytes == 5414604, str(client.tx_bytes))
    except Exception as exc:
        check("build_clients import", False, repr(exc))

    store = TelemetryStore(expire_factor=0.1, min_expire=0.5)
    store.set_interval("T", 1)
    store.ingest_params("T", [to_params(n) for n in nodes])
    check("store users", len(store.users("T")) == 2,
          str(len(store.users("T"))))
    time.sleep(1.0)
    check("store TTL", len(store.users("T")) == 0,
          str(len(store.users("T"))))

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


# ------------------------------------------------------------------ CLI
class _PrintLogger:
    def display(self, level="i", message=None, target=None, color=None, **kwargs):
        if message is None:
            message = kwargs.get("messages", "G")
        print("%s %-4s %-12s %s" % (time.strftime("%H:%M:%S"), level,
                                    target or "", message))


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="gNMI dial-in (gnmic)")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=57400)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--path")
    parser.add_argument("--encoding", default="json")
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--mode", default="columns",
                        choices=("columns", "once", "get", "sample"),
                        help="columns (domyslne, omija limit rozmiaru), "
                             "once=subscribe ONCE, get=single GetRequest, "
                             "sample=stream N sekund")
    parser.add_argument("--wait", type=int, default=90,
                        help="ile sekund zbierac w --mode sample")
    parser.add_argument("--once", action="store_true",
                        help="alias dla --mode once (kompatybilnosc)")
    parser.add_argument("--raw", action="store_true")
    parser.add_argument("--keys", action="store_true")
    parser.add_argument("--limit", type=int, default=3)
    parser.add_argument("--timeout", default="300s",
                        help="timeout zadania gRPC (flaga gnmic, np. 300s)")
    parser.add_argument("--max-msg-size", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--ifaces", action="store_true")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.probe:
        parser.print_help()
        return 2

    address = "%s:%s" % (args.probe, args.port)
    mode = "once" if args.once else args.mode

    cfg = {"binary": "/usr/local/bin/gnmic", "username": args.user,
           "password": args.password, "password_via_env": True,
           "encoding": args.encoding,
           "path": args.path or "/huawei-bras-user-manage:bras-user-manage/"
                                "access-tables/access-table",
           "tls": {"enabled": args.tls},
           "timeout": args.timeout, "max_msg_size": args.max_msg_size,
           "sample_interval": "60s"}

    # --- columns: ominiecie limitu rozmiaru (macierz kolumn) ---
    if mode == "columns":
        try:
            from . import gnmi_columns as _cols
        except Exception as exc:
            print("brak application.gnmi_columns: %s" % exc)
            return 2
        nodes = _cols.fetch(cfg, address, logger=_PrintLogger(), name="probe")
        print("userow w odpowiedzi: %d" % len(nodes))
        if not nodes:
            return 1
        if args.keys:
            for path_keys, leaf, _ in flatten_leaves(nodes[0]):
                print("  %-48s -> %s"
                      % ("/".join(path_keys + (leaf,)),
                         _canonical(leaf, path_keys) or "(raw)"))
            return 0
        for node in nodes[: args.limit]:
            params = to_params(node)
            print("\n--- %s (%s) ---"
                  % (params.get("User name"), params.get("User IP address")))
            for key in sorted(params):
                if not key.startswith("raw/"):
                    print("  %-32s %s" % (key, params[key]))
        return 0

    # --- get / once / sample (bez zmian semantyki) ---
    cmd = [cfg["binary"], "-a", address]
    if cfg["username"]:
        cmd += ["-u", cfg["username"]]
    cmd += ["--encoding", cfg["encoding"], "--format", "json",
            "--timeout", str(args.timeout),
            "--max-msg-size", str(args.max_msg_size)]
    cmd += ["--skip-verify"] if args.tls else ["--insecure"]

    env = dict(os.environ)
    if cfg["password"]:
        env["GNMIC_PASSWORD"] = cfg["password"]

    if mode == "sample":
        cmd += ["subscribe", "--path", cfg["path"], "--mode", "stream",
                "--stream-mode", "sample",
                "--sample-interval", cfg["sample_interval"]]
        print("tryb sample - uruchom recznie:\n  $ %s" % " ".join(cmd))
        return 0

    if mode == "once":
        cmd += ["subscribe", "--path", cfg["path"], "--mode", "once"]
    else:
        cmd += ["get", "--path", cfg["path"]]

    print("$ %s" % " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=int(interval_seconds(args.timeout, 300)) + 120,
                          env=env)
    if proc.returncode != 0:
        print("rc=%s\n%s" % (proc.returncode, (proc.stderr or "")[:2000]))
        return 1
    if args.raw:
        print(proc.stdout[:4000])
        return 0

    payload = json.loads(proc.stdout)
    nodes = extract_from_gnmic(payload)
    print("userow w odpowiedzi: %d" % len(nodes))
    if not nodes:
        for path_keys, leaf, _ in flatten_leaves(payload):
            print("  /".join(path_keys + (leaf,)))
        return 1
    if args.keys:
        for path_keys, leaf, _ in flatten_leaves(nodes[0]):
            print("  %-48s -> %s" % ("/".join(path_keys + (leaf,)),
                                     _canonical(leaf, path_keys) or "(raw)"))
        return 0
    for node in nodes[: args.limit]:
        params = to_params(node)
        print("\n--- %s (%s) ---"
              % (params.get("User name"), params.get("User IP address")))
        for key in sorted(params):
            if not key.startswith("raw/"):
                print("  %-32s %s" % (key, params[key]))
    if args.ifaces:
        ifaces = sorted({str(to_params(n).get("User access interface") or "")
                         .lower() for n in nodes} - {""})
        print("\n[[inputs.gnmi.subscription]] dla telegrafa:")
        for iface in ifaces:
            full = iface
            for short, long_name in (("ve", "Virtual-Ethernet"),
                                     ("ge", "GigabitEthernet"),
                                     ("et", "Eth-Trunk")):
                if full.startswith(short):
                    full = long_name + full[len(short):]
                    break
            print('    path              = "/huawei-ifm:ifm/interfaces/'
                  'interface[name=%s]/common-statistics"' % full)
    return 0

if __name__ == "__main__":
    sys.exit(main())