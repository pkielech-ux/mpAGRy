"""application/gnmi_dialin.py

gNMI (gnmic) -> TelemetryStore -> AccessUsers (zamiennik display_access_users).

Wersja naprawiona:
  * TelemetryAccessUsers JEST zdefiniowana (wcześniej NameError w store.users()).
  * TelemetryStore: warmup_left(), count(), get_access_users(), param_list(),
    age(), expire_after() - pełne API używane przez huawei_access/router.
  * to_params(): maska 255.255.255.255 nigdy nie trafia do "User IP address",
    prefiks IPv6 "/0" (leasing Released) naprawiany na /64.
  * TelemetryStore przyjmuje (config, logger) albo samo logger - kompatybilnie.

CLI:
  python3 -m application.gnmi_dialin --selftest
  python3 -m application.gnmi_dialin --probe 192.168.100.34 --user X --password Y --once --limit 2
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
PREFIX_RE = re.compile(r"^([0-9a-fA-F:.]+)/(\d{1,3})$")


# ------------------------------------------------------------------ pomoc
def interval_seconds(value, default=900.0):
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


def normalize_ip6_prefix(value, default_len=64):
    """'2a00::1/0' (leasing Released) -> '2a00::/64'. Zwraca None gdy smiec."""
    if value in (None, ""):
        return None
    text = str(value).strip().lower().replace(" ", "")
    if text in ("-", "::", "none"):
        return None
    match = PREFIX_RE.match(text)
    if match:
        addr, length = match.group(1), int(match.group(2))
        if length == 0:
            length = default_len
        text = "%s/%d" % (addr, length)
    try:
        import ipaddress
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        try:
            import ipaddress
            return str(ipaddress.ip_network(text + "/%d" % default_len, strict=False))
        except ValueError:
            return None


MASK_VALUES = {"255.255.255.255", "255.255.255.0", "255.255.0.0",
               "255.0.0.0", "0.0.0.0"}


# ------------------------------------------------------------------ mapowanie lisci
FIELD_ALIASES = {
    "User access index": {"userindex", "userid", "index", "cid", "accessindex",
                          "accessuserindex"},
    "User name": {"username", "name", "login", "accountname", "accessusername"},
    "Domain name": {"domainname", "domain"},
    "State": {"state", "userstate", "accessstate", "status"},
    "User access type": {"useraccesstype", "accesstype", "type"},
    "User access interface": {"useraccessinterface", "accessinterface",
                             "interfacename", "interface", "ifname"},
    "User access PeVlan/CeVlan": {"useraccesspevlancevlan", "pevlancevlan",
                                  "vlancevlan", "pevlanstart"},
    "User MAC": {"usermac", "macaddress", "mac", "usermacaddress",
                 "accessmacaddress"},
    "Calling-station-id": {"callingstationid", "callingstation", "clngstaid"},
    "User IP address": {"useripaddress", "ipaddress", "framedipaddress",
                        "framedip", "ipv4address", "userip", "accessipaddress"},
    "User IP netmask": {"useripnetmask", "netmask", "ipnetmask", "usripaddrmask",
                        "usr-ipaddr-mask"},
    "User IPv6 NDRA Prefix": {"useripv6ndraprefix", "ipv6ndraprefix",
                              "ndraprefix", "ipv6prefix", "framedipv6prefix",
                              "ipv6llaaddrprefix", "ipv6llaaddrpre"},
    "User IPv6 PD Prefix": {"useripv6pdprefix", "ipv6pdprefix", "pdprefix",
                            "delegatedipv6prefix", "delegatedprefix",
                            "ipv6pdaddrprefix", "ipv6pdaddrpre"},
    "IPv6 DUID": {"ipv6duid", "duid", "v6duiid"},
    "User-Group": {"usergroup", "groupname", "usergroupname", "usrgrpname"},
    "Inbound cir": {"inboundcir", "cirin", "upcir", "inputcir", "upstreamcir",
                    "carcir"},
    "Outbound cir": {"outboundcir", "cirout", "downcir", "outputcir",
                     "downstreamcir", "sqcir"},
    "Inbound pir": {"inboundpir", "pirin", "uppir", "carpir"},
    "Outbound pir": {"outboundpir", "pirout", "downpir", "sqpir"},
    "Accounting session ID": {"accountingsessionid", "acctsessionid",
                              "sessionid", "acctsession"},
    "Accounting state": {"accountingstate", "acctstate"},
    "Online time (h:min:sec)": {"onlinetime", "onlinetimehminsec", "sessiontime",
                                "onlinetimehms", "acconlinetime"},
    "Access start time": {"accessstarttime", "starttime", "logintime",
                          "accstarttime"},
    "Accounting start time": {"accountingstarttime", "acctstarttime"},
    "Session time limit": {"sessiontimelimit", "sessiontimeout", "timelimit",
                           "timlimt"},
    "Time remained(s)": {"timeremained", "timeremaineds", "timeremain",
                         "timremain"},
    "NAT IP address": {"natipaddress", "natpublicaddress", "nataddress",
                       "natipaddr"},
    "NAT Port Scope(Start,End)": {"natportscope", "natportscopestartend",
                                  "natportrange", "natports"},
    "Ipv4 Realtime speed inbound": {"ipv4realtimespeedinbound", "ipv4rtspeedinbound"},
    "Ipv4 Realtime speed outbound": {"ipv4realtimespeedoutbound", "ipv4rtspeedoutbound"},
    "Ipv6 Realtime speed inbound": {"ipv6realtimespeedinbound", "ipv6rtspeedinbound"},
    "Ipv6 Realtime speed outbound": {"ipv6realtimespeedoutbound",
                                     "ipv6rtspeedoutbound"},
    "Up bytes number(high,low)": {"upbytesnumberhighlow", "upbytes",
                                  "inboundbytes", "bytesin", "upoctets",
                                  "ip4flwupstbyt"},
    "Down bytes number(high,low)": {"downbytesnumberhighlow", "downbytes",
                                    "outboundbytes", "bytesout", "downoctets",
                                    "ip4flwdnstbyt"},
    "Up packets number(high,low)": {"uppacketsnumberhighlow", "uppackets",
                                    "inboundpackets", "packetsin",
                                    "ip4flwupstpkt"},
    "Down packets number(high,low)": {"downpacketsnumberhighlow", "downpackets",
                                      "outboundpackets", "packetsout",
                                      "ip4flwdnstpkt"},
    "IPV6 Up bytes number(high,low)": {"ipv6upbytesnumberhighlow", "ipv6upbytes",
                                       "ipv6inboundbytes", "ip6flwupstbyt"},
    "IPV6 Down bytes number(high,low)": {"ipv6downbytesnumberhighlow",
                                         "ipv6downbytes", "ipv6outboundbytes",
                                         "ip6flwdnstbyt"},
    "IPV6 Up packets number(high,low)": {"ipv6uppacketsnumberhighlow",
                                         "ipv6uppackets", "ip6flwupstpkt"},
    "IPV6 Down packets number(high,low)": {"ipv6downpacketsnumberhighlow",
                                           "ipv6downpackets", "ip6flwdnstpkt"},
    "Remain IPv6 lease(sec)": {"remainipv6leasesec", "ipv6leaseremain",
                               "ip6remleas"},
    "User gateway address": {"usergatewayaddress", "gatewayaddress",
                             "gatewayaddr"},
    "User Primary-DNS": {"userprimarydns", "primarydns", "dnsaddr"},
    "User Secondary-DNS": {"usersecondarydns", "secondarydns"},
    "Vpn-Instance": {"vpninstance", "vrf"},
    "MTU": {"mtu", "ipv4mtu"}, "MRU": {"mru"},
    "RADIUS-server-template": {"radiusservertemplate", "rdstemplatename"},
    "Author result": {"authorresult"}, "Authen result": {"authenresult"},
}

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


def to_params(node):
    """Dict usera z gNMI -> {klucz kanoniczny: wartosc}."""
    if not isinstance(node, dict):
        return {}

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
            if number is not None:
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

        if canonical == "User IP address":
            text = str(scalar).strip().split("/")[0]
            # puste IP bywa zastepowane maska - nigdy nie wpuszczamy maski
            if text in MASK_VALUES or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", text):
                continue
            params[canonical] = text
            continue

        if canonical in ("User IPv6 NDRA Prefix", "User IPv6 PD Prefix"):
            prefix = normalize_ip6_prefix(scalar)
            if prefix:
                params[canonical] = prefix
            continue

        params[canonical] = scalar if isinstance(scalar, bool) else str(scalar)

    if nat_start is not None or nat_end is not None:
        params["NAT Port Scope(Start,End)"] = "%s,%s" % (nat_start or "-",
                                                        nat_end or "-")
    if "Calling-station-id" not in params and params.get("User MAC"):
        params["Calling-station-id"] = params["User MAC"]
    # PD bez ND jest bezuzyteczne (tak samo jak w SSH)
    if params.get("User IPv6 PD Prefix") and not params.get("User IPv6 NDRA Prefix"):
        params.pop("User IPv6 PD Prefix", None)
    return params


def _shallow_keys(node, max_depth=2, _depth=0):
    if not isinstance(node, dict) or _depth > max_depth:
        return
    for key, value in node.items():
        yield norm_key(key)
        if _depth < max_depth and isinstance(value, dict):
            yield from _shallow_keys(value, max_depth, _depth + 1)


def _shallow_is_user(node):
    if not isinstance(node, dict):
        return False
    keys = set(_shallow_keys(node, 2))
    if not (keys & USERNAME_KEYS):
        return False
    return bool(keys & (IP_KEYS | INDEX_KEYS))


def is_user_node(node):
    if not isinstance(node, dict):
        return False
    for value in node.values():
        if isinstance(value, list) and any(
                isinstance(item, dict) and _shallow_is_user(item)
                for item in value):
            return False
    return _shallow_is_user(node)


def _find_user_lists(node, out, depth=0, limit=40000):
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


def extract_user_nodes(obj, _depth=0, _limit=40000):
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


# ------------------------------------------------------------------ AccessUsers
class TelemetryAccessUsers(dict):
    """API zgodne z huawei_access.AccessUsers (drop-in)."""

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


# ------------------------------------------------------------------ store
class TelemetryStore:
    """Wspolny magazyn probek gNMI z TTL (per router)."""

    def __init__(self, config=None, logger=None, expire_factor=None,
                 min_expire=None):
        self.config = config if isinstance(config, dict) else {}
        cfg = (self.config.get("gnmi") or {}) if self.config else {}
        self.logger = logger
        self._lock = threading.RLock()
        self._routers = {}
        self._meta = {}
        self._interval = {}
        self._first = {}
        self.expire_factor = float(expire_factor if expire_factor is not None
                                   else cfg.get("expire_factor") or 3.0)
        self.min_expire = float(min_expire if min_expire is not None
                                else cfg.get("min_expire") or 300.0)
        self.default_interval = interval_seconds(cfg.get("sample_interval"), 900)
        self.warmup = float(cfg.get("warmup") or 900)
        self.warmup_enabled = bool(cfg.get("warmup_enabled", True))

    # ---------------------------------------------------------- interwal
    def set_interval(self, router, seconds):
        self._interval[router] = max(10.0, float(seconds or self.default_interval))

    def expire_after(self, router):
        return max(self.min_expire,
                   self._interval.get(router, self.default_interval)
                   * self.expire_factor)

    # ---------------------------------------------------------- zapis
    def ingest_params(self, router, params_list, source="gnmi"):
        if not router:
            return 0
        now = time.time()
        added = 0
        with self._lock:
            bucket = self._routers.setdefault(router, {})
            for params in params_list or []:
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
            meta["notifications"] += 1
            meta["last_ingest"] = now
            meta["last_ingest_size"] = len(params_list or [])
            meta["source"] = source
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
            for key in [k for k, (_, seen, _) in bucket.items()
                        if (now - seen) > expire]:
                bucket.pop(key, None)
            return list(bucket.values())

    def count(self, router):
        return len(self._live(router))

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
        result.notifications = meta.get("notifications") or 0
        if not result.updated_at:
            seen = [s for _, s, _ in rows]
            result.updated_at = max(seen) if seen else None
        return result

    def param_list(self, router, require_pppoe=True):
        try:
            return self.users(router, require_pppoe).param_list()
        except Exception as exc:
            if self.logger is not None:
                self.logger.display("e2", "[gNMI] param_list: %s" % exc, router)
            return []

    def get_access_users(self, router, username=None):
        """(TelemetryAccessUsers, fresh) - uzywane przez Router.display_access_users."""
        access = self.users(router)
        if username is not None:
            wanted = str(username).strip().lower()
            filtered = TelemetryAccessUsers("gnmi", router)
            for name, params in access.items():
                if str(name).lower() == wanted:
                    filtered[name] = params
            for name, dups in access.duplicates.items():
                if str(name).lower() == wanted:
                    filtered.duplicates[name] = dups
            filtered.updated_at = access.updated_at
            access = filtered
        age = self.age(router)
        fresh = bool(access) and (age is None or age <= self.expire_after(router))
        return access, fresh

    def age(self, router):
        meta = self._meta.get(router) or {}
        last = meta.get("last_ingest")
        if not last:
            return None
        return round(time.time() - last, 1)

    # ---------------------------------------------------------- warmup
    def warmup_left(self, router):
        """Ile sekund zostalo 'karencji' zanim wolno zejsc na SSH."""
        if not self.warmup_enabled or self.warmup <= 0:
            return 0.0
        if self.count(router) > 0:
            return 0.0
        now = time.time()
        with self._lock:
            first = self._first.get(router)
            if first is None:
                self._first[router] = now
                return self.warmup
            left = self.warmup - (now - first)
        return max(0.0, left)

    def reset_warmup(self, router):
        with self._lock:
            self._first.pop(router, None)

    # ---------------------------------------------------------- status
    def status(self):
        with self._lock:
            out, now = {}, time.time()
            for router, bucket in self._routers.items():
                expire = self.expire_after(router)
                meta = dict(self._meta.get(router) or {})
                meta["users"] = sum(1 for _, seen, _ in bucket.values()
                                    if (now - seen) <= expire)
                meta["stored"] = len(bucket)
                meta["age"] = self.age(router)
                meta["expire_after"] = expire
                meta["warmup_left"] = self.warmup_left(router)
                out[router] = meta
            return out

    def drop(self, router):
        with self._lock:
            self._routers.pop(router, None)
            self._meta.pop(router, None)
            self._first.pop(router, None)


STORE = TelemetryStore()


def get_store(ctx=None):
    if ctx is not None:
        found = getattr(ctx, "telemetry_store", None)
        if found is not None:
            return found
    return STORE


# ------------------------------------------------------------------ watek gNMI
class GnmiRouter(threading.Thread):
    """Watek per router: tryb 'columns' (domyslny) albo 'subscribe'."""

    def __init__(self, name, address, cfg, logger=None, store=None):
        super().__init__(name="GNMI-%s" % name, daemon=True)
        self.router, self.address, self.cfg = name, address, cfg or {}
        self.logger = logger or Logger()
        self.store = store or STORE
        self.mode = str(self.cfg.get("mode") or "columns").lower()
        self.sample_interval = self.cfg.get("sample_interval") or "900s"
        self.binary = self.cfg.get("binary") or "/usr/local/bin/gnmic"
        self.username = self.cfg.get("username") or None
        self.password = self.cfg.get("password") or None
        self._stop_event = threading.Event()
        self._proc = None
        self._stderr_tail = []
        self.last_error = None
        self.runs = 0
        self.users = 0
        self._backoff = float(self.cfg.get("restart_delay") or 10)
        self.store.set_interval(self.router,
                                interval_seconds(self.sample_interval, 900))

    def log(self, level, text):
        self.logger.display(level, text, self.router)

    def _env(self):
        env = dict(os.environ)
        if self.password:
            env["GNMIC_PASSWORD"] = self.password
        return env

    # ---------------------------------------------------------- columns
    def _run_columns(self):
        from . import gnmi_columns
        interval = interval_seconds(self.sample_interval, 900)
        workers = max(1, int(self.cfg.get("columns_workers") or 1))
        batch = max(1, int(self.cfg.get("columns_batch") or 4))
        self.log("1v", "gNMI columns start (%s, co %.0fs, workers=%d, batch=%d)"
                 % (self.address, interval, workers, batch))
        wait = 3.0
        while not self._stop_event.is_set():
            started = time.time()
            try:
                nodes = gnmi_columns.fetch(
                    self.cfg, self.address, self.logger, self.router,
                    workers=workers, batch=batch,
                )
            except Exception as exc:
                self.store.mark_error(self.router, exc)
                self.last_error = str(exc)
                wait = min(300.0, max(10.0, wait * 2))
                self.log("e2", "kolumny: %s - ponowie za %.0fs" % (exc, wait))
                self._stop_event.wait(wait)
                continue

            params_list = [to_params(node) for node in nodes]
            params_list = [p for p in params_list if p.get("User name")]
            if params_list:
                self.store.ingest_params(self.router, params_list,
                                         source="gnmi-columns")
                self.store.reset_warmup(self.router)
                self.users = len(params_list)
                self.runs += 1
                wait = interval
                self.log("1v", "kolumny: %d userow w %.0fs (w cache: %d), "
                               "nastepny odczyt za %.0fs"
                         % (len(params_list), time.time() - started,
                            self.store.count(self.router), interval))
            else:
                self.store.mark_error(self.router, "kolumny: 0 userow")
                wait = min(300.0, max(15.0, wait * 2))
                self.log("e1", "kolumny: 0 userow - ponowie za %.0fs" % wait)
            self._stop_event.wait(wait)

    # ---------------------------------------------------------- subscribe
    def _command(self):
        cmd = [self.binary, "-a", self.address]
        if self.username:
            cmd += ["-u", self.username]
        cmd += ["--encoding", str(self.cfg.get("encoding") or "json"),
                "--format", "json"]
        cmd += ["--skip-verify"] if (self.cfg.get("tls") or {}).get("enabled") \
            else ["--insecure"]
        cmd += ["subscribe", "--path", self.cfg.get("path")
                or "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table",
                "--mode", "stream", "--stream-mode", "sample",
                "--sample-interval", str(self.sample_interval)]
        return cmd

    def _run_subscribe(self):
        if not shutil.which(self.binary) and not os.path.exists(self.binary):
            self.last_error = "brak gnmic: %s" % self.binary
            self.log("err", self.last_error)
            return
        while not self._stop_event.is_set():
            try:
                proc = subprocess.Popen(self._command(), stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True,
                                        bufsize=1, env=self._env())
            except OSError as exc:
                self.log("err", "start gnmic: %s" % exc)
                self._stop_event.wait(self._backoff)
                continue
            self._proc = proc
            threading.Thread(target=self._drain, args=(proc,), daemon=True).start()
            for line in proc.stdout:
                if self._stop_event.is_set():
                    break
                text = (line or "").strip()
                if not text or text[0] not in "{[":
                    continue
                try:
                    self.store.ingest_payload(self.router, json.loads(text))
                except Exception as exc:
                    self.log("e3", "ingest: %s" % exc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
            self._proc = None
            if self._stop_event.is_set():
                break
            tail = self._stderr_tail[-1] if self._stderr_tail else "-"
            self.log("e1", "gnmic rc=%s - restart za %.0fs | %s"
                     % (proc.returncode, self._backoff, tail))
            self._stop_event.wait(self._backoff)

    def _drain(self, proc):
        try:
            for line in proc.stderr:
                text = (line or "").rstrip()
                if text:
                    self._stderr_tail.append(text[:300])
                    del self._stderr_tail[:-20]
        except Exception:
            pass

    def run(self):
        if self.mode == "subscribe":
            return self._run_subscribe()
        return self._run_columns()

    def stop(self):
        self._stop_event.set()
        proc = self._proc
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass

    def status(self):
        return {"router": self.router, "address": self.address,
                "mode": self.mode,
                "running": bool(self._proc is not None
                                and self._proc.poll() is None) or self.is_alive(),
                "runs": self.runs, "users": self.users,
                "age": self.store.age(self.router),
                "last_error": self.last_error,
                "stderr": self._stderr_tail[-3:]}


class GnmiDialinManager:
    """Uruchamia GnmiRouter per router z cfg['gnmi']['routers']."""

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
            if not merged.get("host") and not merged.get("address"):
                continue
            address = merged.get("address") or "%s:%s" % (
                merged.get("host"), merged.get("port") or 57400)
            out[name] = (address, merged)
        if not out and cfg.get("host"):
            out["default"] = ("%s:%s" % (cfg["host"], cfg.get("port") or 57400),
                              dict(shared))
        return out

    def start(self):
        if not self.enabled:
            self.logger.display("2v", "gNMI wylaczony (gnmi.enabled=false)", "GNMI")
            return []
        for name, (address, cfg) in self._router_configs().items():
            if name in self.threads:
                continue
            thread = GnmiRouter(name, address, cfg, self.logger, self.store)
            thread.start()
            self.threads[name] = thread
            self.logger.display("i", "gNMI: %s -> %s (%s, %s)"
                                % (name, address, cfg.get("sample_interval"),
                                   cfg.get("mode") or "columns"), "GNMI")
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


# ------------------------------------------------------------------ FastAPI
def create_telemetry_router(ctx=None):
    from fastapi import APIRouter, Body, HTTPException, Query, Request

    router = APIRouter(prefix="/telemetry", tags=["telemetry"])
    store = get_store(ctx)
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
        return {"status": "ok", "router": router_name, "kind": kind,
                "received": nodes, "stored": params,
                "users": store.count(router_name),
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
        return {"router": router_name, "count": len(access),
                "age": store.age(router_name),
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
SAMPLE = {
    "updates": [{
        "Path": "huawei-bras-user-manage:bras-user-manage/access-tables"
                "/access-table[access-index=1041]",
        "values": {
            "huawei-bras-user-manage:bras-user-manage/access-tables/access-table": {
                "access-index": 1041,
                "access-interface": "Virtual-Ethernet0/1/2.2935",
                "access-user-basic-info": {
                    "access-user-name": "300003950839_EtSjmp@multiplay.pl",
                    "access-ipaddress": "10.31.209.96",
                    "usr-ipaddr-mask": "255.255.255.255",
                    "access-type": "PPPoE",
                    "usr-grp-name": "pppoe-sl-nat1n-1",
                    "ipv6lla-addr-prefix": "2A00:C020:80FE:2DD::/64",
                    "ipv6-pd-addr-prefix": "2A00:C020:80FE:2DC::/0",
                    "nat-ipaddr": "178.219.138.44",
                    "nat-start-port": 11264,
                    "nat-end-port": 13311,
                },
                "access-user-aaa-info": {
                    "acct-session-id": "AGR34-H004022935010016026e2AAAAQx",
                    "acc-onlinetime": "13:44:15",
                    "acc-starttime": "2026-11-18 17:44:41",
                    "acct-state": "acct-accting",
                    "clng-sta-id": "d0:f9:9b:4e:d1:56",
                },
                "access-user-acl-qos-info": {
                    "user-qos-inbound-info": {"car-cir": "102400"},
                    "user-qos-outbound-info": {"sq-cir": "512000"},
                },
                "access-user-flow-statistic-info": {
                    "ip4-flw-up-st-byt-hi": 0, "ip4-flw-up-st-byt-lo": 193057652,
                    "ip4-flw-dn-st-byt-hi": 0, "ip4-flw-dn-st-byt-lo": 1040224380,
                    "ip6-flw-dn-st-byt-hi": 1, "ip6-flw-dn-st-byt-lo": 993239559,
                },
            }
        },
    }]
}


def selftest():
    ok = True

    def check(title, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-34s %s" % (title, detail))
        else:
            ok = False
            print("[FAIL] %-34s %s" % (title, detail))

    nodes = extract_from_gnmic(SAMPLE)
    check("extract users", len(nodes) == 1, str(len(nodes)))
    params = to_params(nodes[0]) if nodes else {}
    check("name", params.get("User name") ==
          "300003950839_EtSjmp@multiplay.pl", params.get("User name"))
    check("ip != mask", params.get("User IP address") == "10.31.209.96",
          params.get("User IP address"))
    check("ipv6 pd /0 -> /64", params.get("User IPv6 PD Prefix") ==
          "2a00:c020:80fe:2dc::/64", params.get("User IPv6 PD Prefix"))
    check("session id", params.get("Accounting session ID") ==
          "AGR34-H004022935010016026e2AAAAQx")
    check("counter", params.get("Up bytes number(high,low)") == 193057652)

    store = TelemetryStore({"gnmi": {"warmup": 5, "expire_factor": 0.2,
                                     "min_expire": 1}})
    store.set_interval("T", 1)
    store.ingest_params("T", [params])
    check("store users", store.count("T") == 1, str(store.count("T")))
    access, fresh = store.get_access_users("T")
    check("get_access_users", len(access) == 1 and fresh is True)
    check("warmup_left 0", store.warmup_left("T") == 0.0,
          str(store.warmup_left("T")))
    store2 = TelemetryStore({"gnmi": {"warmup": 30}})
    check("warmup start", store2.warmup_left("X") > 0,
          str(store2.warmup_left("X")))
    time.sleep(1.3)
    check("TTL", store.count("T") == 0, str(store.count("T")))

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="gNMI dial-in (gnmic)")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=57400)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--limit", type=int, default=2)
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.probe:
        parser.print_help()
        return 2

    from . import gnmi_columns
    cfg = {"binary": "/usr/local/bin/gnmic", "username": args.user,
           "password": args.password, "encoding": "json",
           "tls": {"enabled": False}}
    nodes = gnmi_columns.fetch(cfg, "%s:%s" % (args.probe, args.port), None,
                               "probe")
    print("userow: %d" % len(nodes))
    for node in nodes[:args.limit]:
        params = to_params(node)
        print("\n--- %s (%s) ---" % (params.get("User name"),
                                     params.get("User IP address")))
        for key in sorted(params):
            if not key.startswith("raw/"):
                print("  %-32s %s" % (key, params[key]))
    return 0 if nodes else 1


if __name__ == "__main__":
    sys.exit(main())