"""Dial-In gNMI (gnmic) -> TelemetryStore -> build_clients.

Enkodowanie JSON (router nie wspiera proto), access-table jako lista -> czytamy
kolumnami (gnmi_columns). TTL: 'seen' + expire_after (2.5 x sample_interval).

CLI:
  python3 -m application.gnmi_dialin --selftest
  python3 -m application.gnmi_dialin --probe 192.168.100.34 --once --limit 2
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

from .client import (norm_prefix, parse_bytes_value, clean_ip4)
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
    "User name": {"username", "name", "login", "accountname", "accessusername"},
    "Domain name": {"domainname", "domain"},
    "State": {"state", "userstate", "accessstate", "status"},
    "User access type": {"useraccesstype", "accesstype", "type", "usertype"},
    "User access interface": {"useraccessinterface", "accessinterface",
                              "interfacename", "interface", "ifname"},
    "User access PeVlan/CeVlan": {"useraccesspevlancevlan", "pevlancevlan", "vlans"},
    "User MAC": {"usermac", "macaddress", "mac", "usermacaddress", "accessmacaddress"},
    "Calling-station-id": {"callingstationid", "callingstation", "clngstaid"},
    "User IP address": {"useripaddress", "ipaddress", "framedipaddress", "framedip",
                        "ipv4address", "userip", "ip", "accessipaddress"},
    "User IP netmask": {"useripnetmask", "netmask", "ipnetmask"},
    "User IPv6 NDRA Prefix": {"useripv6ndraprefix", "ipv6ndraprefix", "ndraprefix",
                              "ipv6prefix", "framedipv6prefix", "ipv6llaaddrprefix",
                              "ipv6llaaddrpre"},
    "User IPv6 PD Prefix": {"useripv6pdprefix", "ipv6pdprefix", "pdprefix",
                            "delegatedipv6prefix", "delegatedprefix",
                            "ipv6pdaddrprefix", "ipv6pdaddrpre"},
    "IPv6 DUID": {"ipv6duid", "duid"},
    "User-Group": {"usergroup", "groupname", "usergroupname", "usrgrpname"},
    "Inbound cir": {"inboundcir", "cirin", "upcir", "inputcir", "carcir"},
    "Outbound cir": {"outboundcir", "cirout", "downcir", "outputcir", "sqcir"},
    "Inbound pir": {"inboundpir", "pirin", "uppir", "carpir"},
    "Outbound pir": {"outboundpir", "pirout", "downpir", "sqpir"},
    "Accounting session ID": {"accountingsessionid", "acctsessionid", "sessionid",
                              "acctsession"},
    "Accounting state": {"accountingstate", "acctstate"},
    "Online time (h:min:sec)": {"onlinetime", "onlinetimehminsec", "sessiontime",
                                "acconlinetime"},
    "Access start time": {"accessstarttime", "starttime", "logintime", "accstarttime"},
    "Accounting start time": {"accountingstarttime", "acctstarttime"},
    "Session time limit": {"sessiontimelimit", "sessiontimeout", "timelimit", "timlimt"},
    "Time remained(s)": {"timeremained", "timeremaineds", "timeremain", "timremain"},
    "NAT IP address": {"natipaddress", "natpublicaddress", "nataddress", "natipaddr"},
    "NAT Port Scope(Start,End)": {"natportscope", "natportscopestartend",
                                  "natportrange", "natports"},
    "Ipv4 Realtime speed inbound": {"ipv4realtimespeedinbound", "ipv4rtspeedinbound"},
    "Ipv4 Realtime speed outbound": {"ipv4realtimespeedoutbound", "ipv4rtspeedoutbound"},
    "Ipv6 Realtime speed inbound": {"ipv6realtimespeedinbound", "ipv6rtspeedinbound"},
    "Ipv6 Realtime speed outbound": {"ipv6realtimespeedoutbound", "ipv6rtspeedoutbound"},
    "Up bytes number(high,low)": {"upbytesnumberhighlow", "upbytes", "ip4flwupstbyt"},
    "Down bytes number(high,low)": {"downbytesnumberhighlow", "downbytes",
                                    "ip4flwdnstbyt"},
    "Up packets number(high,low)": {"uppacketsnumberhighlow", "uppackets",
                                    "ip4flwupstpkt"},
    "Down packets number(high,low)": {"downpacketsnumberhighlow", "downpackets",
                                      "ip4flwdnstpkt"},
    "IPV6 Up bytes number(high,low)": {"ipv6upbytesnumberhighlow", "ipv6upbytes",
                                       "ip6flwupstbyt"},
    "IPV6 Down bytes number(high,low)": {"ipv6downbytesnumberhighlow",
                                         "ipv6downbytes", "ip6flwdnstbyt"},
    "IPV6 Up packets number(high,low)": {"ipv6uppacketsnumberhighlow", "ipv6uppackets",
                                         "ip6flwupstpkt"},
    "IPV6 Down packets number(high,low)": {"ipv6downpacketsnumberhighlow",
                                           "ipv6downpackets", "ip6flwdnstpkt"},
    "Remain IPv6 lease(sec)": {"remainipv6leasesec", "ipv6leaseremain"},
    "User gateway address": {"usergatewayaddress", "gatewayaddress", "gatewayaddr"},
    "User Primary-DNS": {"userprimarydns", "primarydns", "dnsaddr"},
    "User Secondary-DNS": {"usersecondarydns", "secondarydns"},
    "Vpn-Instance": {"vpninstance", "vrf"},
    "MTU": {"mtu"}, "MRU": {"mru"},
    "RADIUS-server-template": {"radiusservertemplate", "radiusserver",
                               "rdstemplatename"},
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
            if low in ("accessindex",):
                params["User access index"] = scalar
                continue
            params.setdefault("raw/" + "/".join(path_keys + (leaf,)), scalar)
            continue

        if canonical in COUNTER_FIELDS:
            params[canonical] = parse_bytes_value(value)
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

    # IPv6: zawsze postac sieci; gNMI "Released" daje /0 -> /64
    nd = norm_prefix(params.get("User IPv6 NDRA Prefix"))
    pd = norm_prefix(params.get("User IPv6 PD Prefix"))
    if nd:
        params["User IPv6 NDRA Prefix"] = nd
    else:
        params.pop("User IPv6 NDRA Prefix", None)
    if pd:
        params["User IPv6 PD Prefix"] = pd
    else:
        params.pop("User IPv6 PD Prefix", None)

    ip = clean_ip4(params.get("User IP address"))
    if ip:
        params["User IP address"] = ip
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
                isinstance(item, dict) and _shallow_is_user(item) for item in value):
            return False
    return _shallow_is_user(node)


def _find_user_lists(node, out, depth=0, limit=20000):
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
    def __init__(self, expire_factor=2.5, min_expire=120.0):
        self._lock = threading.RLock()
        self.expire_factor = float(expire_factor)
        self.min_expire = float(min_expire)
        self._routers = {}
        self._meta = {}
        self._interval = {}
        self.started_at = time.time()

    def set_interval(self, router, seconds):
        self._interval[router] = max(10.0, float(seconds or 300))

    def expire_after(self, router):
        return max(self.min_expire,
                   self._interval.get(router, 300.0) * self.expire_factor)

    def warmup_left(self, router):
        """Ile sekund zostalo do konca okresu 'grace' (bez fallbacku na SSH)."""
        cfg_left = self._meta.get(router, {}).get("warmup_until")
        if cfg_left:
            return max(0, int(cfg_left - time.time()))
        interval = self._interval.get(router, 300.0)
        deadline = self.started_at + interval + 30
        return max(0, int(deadline - time.time()))

    def set_warmup(self, router, seconds):
        with self._lock:
            meta = self._meta.setdefault(router, {})
            meta["warmup_until"] = time.time() + float(seconds)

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
            meta.pop("warmup_until", None)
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
        return self.users(router, require_pppoe).param_list()

    def age(self, router):
        meta = self._meta.get(router) or {}
        last = meta.get("last_ingest")
        return None if not last else round(time.time() - last, 1)

    def has_data(self, router):
        return bool(self._live(router))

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


STORE = TelemetryStore()


# ------------------------------------------------------------------ subskrybent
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
        self.interval = interval_seconds(self.cfg.get("sample_interval") or "900s", 900)
        self.sample_interval = self.cfg.get("sample_interval") or "900s"
        self.mode = str(self.cfg.get("mode") or "columns").lower()
        self.workers = int(self.cfg.get("columns_workers") or 1)
        self.restart_delay = float(self.cfg.get("restart_delay") or 30)
        self.restart_delay_max = float(self.cfg.get("restart_delay_max") or 300)
        self._stop = threading.Event()
        self._backoff = self.restart_delay
        self.last_error = None
        self.rounds = 0
        self.last_users = 0
        self.store.set_interval(self.router, self.interval)

    def log(self, level, text):
        self.logger.display(level, text, self.router)

    def _next_backoff(self):
        wait = self._backoff
        self._backoff = min(self._backoff * 2, self.restart_delay_max)
        return wait

    def run(self):
        try:
            from . import gnmi_columns
        except Exception as exc:
            self.last_error = "brak gnmi_columns: %s" % exc
            self.log("err", self.last_error)
            return

        self.log("1v", "gNMI columns start (%s, co %ss, workers=%s, batch=%s)"
                 % (self.address, self.interval, self.workers,
                    self.cfg.get("columns_batch") or 4))
        self.store.set_warmup(self.router, self.interval + 60)

        while not self._stop.is_set():
            started = time.time()
            try:
                nodes = gnmi_columns.fetch(
                    self.cfg, self.address, self.logger, self.router,
                    paths=self.cfg.get("columns") or None,
                    with_qos=bool(self.cfg.get("columns_qos", True)),
                    with_flow=bool(self.cfg.get("columns_flow", True)))
                params_list = [to_params(node) for node in nodes]
                params_list = [p for p in params_list if p.get("User name")]
                self.store.ingest_params(self.router, params_list, source="gnmi-columns")
                self.rounds += 1
                self.last_users = len(nodes)
                self.last_error = None
                self._backoff = self.restart_delay
                warn = self._fix_ipv6(params_list)
                if warn:
                    self.log("e1", "prefiksy IPv6: poprawiono %d pol /0 -> /64" % warn)
                if nodes:
                    self.log("1v", "kolumny: %d userow w %.1fs (w cache: %d), "
                                   "nastepny odczyt za %ss"
                             % (len(nodes), time.time() - started,
                                len(self.store.users(self.router)), self.interval))
                else:
                    self.store.mark_error(self.router, "kolumny: 0 userow")
                    wait = self._next_backoff()
                    self.log("e1", "kolumny: 0 userow - ponowie za %.0fs" % wait)
                    self._stop.wait(wait)
                    continue
            except Exception as exc:
                self.last_error = str(exc)
                self.store.mark_error(self.router, exc)
                wait = self._next_backoff()
                self.log("e2", "kolumny: %s - ponowie za %.0fs" % (exc, wait))
                self._stop.wait(wait)
                continue
            self._stop.wait(max(30.0, self.interval - (time.time() - started)))

    def _fix_ipv6(self, params_list):
        """gNMI dla leasingu 'Released' podaje /0 - wymuszamy /64 na kopii w store."""
        fixed = 0
        for params in params_list:
            for key in ("User IPv6 NDRA Prefix", "User IPv6 PD Prefix"):
                value = params.get(key)
                if value and str(value).endswith("/0"):
                    from .client import norm_prefix
                    params[key] = norm_prefix(value)
                    fixed += 1
        return fixed

    def stop(self):
        self._stop.set()

    def status(self):
        return {"router": self.router, "address": self.address,
                "running": not self._stop.is_set(),
                "rounds": self.rounds, "users": self.last_users,
                "last_error": self.last_error,
                "sample_interval": self.sample_interval,
                "workers": self.workers,
                "cache_users": len(self.store.users(self.router)),
                "age": self.store.age(self.router),
                "warmup_left": self.store.warmup_left(self.router)}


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
            out["default"] = ("%s:%s" % (cfg["host"], cfg.get("port") or 57400), merged)
        return out

    def start(self):
        if not self.enabled:
            self.logger.display("2v", "gNMI dial-in wylaczony (gnmi.enabled=false)", "GNMI")
            return []
        for name, (address, cfg) in self._router_configs().items():
            if name in self.threads:
                continue
            thread = GnmiRouter(name, address, cfg, self.logger, self.store)
            thread.start()
            self.threads[name] = thread
            self.logger.display("i", "gNMI: %s -> %s (%s)"
                                % (name, address, cfg.get("sample_interval")), "GNMI")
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
    store = getattr(ctx, "telemetry_store", None) if ctx is not None else None
    store = store or STORE
    manager = getattr(ctx, "gnmi", None) if ctx is not None else None

    @router.post("/ingest")
    async def ingest(request: Request, router_name: str = Query(None, alias="router"),
                     body: dict = Body(...)):
        if not router_name:
            raise HTTPException(status_code=422, detail="brak ?router=NAZWA")
        try:
            nodes, params = store.ingest_payload(router_name, body, source="telegraf")
        except Exception as exc:
            store.mark_error(router_name, exc)
            raise HTTPException(status_code=400, detail=str(exc))
        return {"status": "ok", "router": router_name, "received": nodes,
                "stored": params, "users": len(store.users(router_name)),
                "age": store.age(router_name)}

    @router.get("/status")
    def status():
        data = {"store": store.status()}
        if manager is not None:
            data["gnmi"] = manager.status()
        return data

    @router.get("/users")
    def users(router_name: str = Query(None, alias="router"), login: str = None,
              limit: int = Query(50, le=5000)):
        if not router_name:
            raise HTTPException(status_code=422, detail="brak ?router=NAZWA")
        access = store.users(router_name)
        rows = [{"login": name, **params} for name, params in access.items()
                if not login or login.lower() in str(name).lower()]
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
    "updates": [{
        "Path": "huawei-bras-user-manage:bras-user-manage/access-tables",
        "values": {"huawei-bras-user-manage:bras-user-manage": {
            "access-tables": {"access-table": [
                {"access-index": 10344,
                 "access-interface": "Virtual-Ethernet0/1/2.3015",
                 "access-user-basic-info": {
                     "access-user-name": "200000320990_N7NYpB@multiplay.pl",
                     "access-ipaddress": "10.16.66.51",
                     "ipv6lla-addr-prefix": "2A00:C020:80FE:261B::/64",
                     "ipv6-pd-addr-prefix": "2A00:C020:80FE:261C::/64",
                     "access-type": "PPPoE",
                     "usr-grp-name": "pppoe-sl-nat1n-4",
                     "nat-ipaddr": "178.219.138.229",
                     "nat-start-port": 35840, "nat-end-port": 37887},
                 "access-user-aaa-info": {
                     "acct-session-id": "AGR34-H0040229250086363979bAAAABO",
                     "acc-onlinetime": "21:45:14",
                     "clng-sta-id": "6c:11:ba:ab:f1:fb"},
                 "access-user-acl-qos-info": {
                     "user-qos-inbound-info": {"car-cir": "102400", "car-pir": "0"},
                     "user-qos-outbound-info": {"sq-cir": "614400", "sq-pir": "614400"}},
                 "access-user-flow-statistic-info": {
                     "ip4-flw-up-st-byt-hi": 0, "ip4-flw-up-st-byt-lo": 5414604,
                     "ip4-flw-dn-st-byt-hi": 0, "ip4-flw-dn-st-byt-lo": 2569344,
                     "ip6-flw-dn-st-byt-hi": 0, "ip6-flw-dn-st-byt-lo": 236}},
                {"access-index": 10345,
                 "access-interface": "Virtual-Ethernet0/1/2.2967",
                 "access-user-basic-info": {
                     "access-user-name": "200000823689_pvwGdB@multiplay.pl",
                     "access-ipaddress": "10.31.218.205",
                     "access-type": "PPPoE"},
                 "access-user-aaa-info": {
                     "acct-session-id": "AGR34-H0040229250086363979bAAAABP",
                     "acc-onlinetime": "10:00:00"},
                 "access-user-flow-statistic-info": {
                     "ip4-flw-up-st-byt-hi": 0, "ip4-flw-up-st-byt-lo": 1000,
                     "ip4-flw-dn-st-byt-hi": 0, "ip4-flw-dn-st-byt-lo": 2000}},
            ]}}}}],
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

    params = to_params(nodes[0]) if nodes else {}
    check("User name", params.get("User name") == "200000320990_N7NYpB@multiplay.pl",
          str(params.get("User name")))
    check("User IP", params.get("User IP address") == "10.16.66.51")
    check("IPv6 ND", params.get("User IPv6 NDRA Prefix") == "2a00:c020:80fe:261b::/64")
    check("IPv6 PD", params.get("User IPv6 PD Prefix") == "2a00:c020:80fe:261c::/64")
    check("Inbound cir", params.get("Inbound cir") == "102400")
    check("Session ID", params.get("Accounting session ID")
          == "AGR34-H0040229250086363979bAAAABO")
    check("up bytes", params.get("Up bytes number(high,low)") == 5414604)
    check("NAT scope", params.get("NAT Port Scope(Start,End)") == "35840,37887")
    check("User-Group", params.get("User-Group") == "pppoe-sl-nat1n-4")

    params2 = to_params(nodes[1]) if len(nodes) > 1 else {}
    check("IPv4-only ok", params2.get("User IP address") == "10.31.218.205"
          and not params2.get("User IPv6 NDRA Prefix"),
          str(params2.get("User IPv6 NDRA Prefix")))

    store = TelemetryStore(expire_factor=0.1, min_expire=0.5)
    store.set_interval("T", 1)
    store.ingest_params("T", [to_params(n) for n in nodes])
    check("store users", len(store.users("T")) == 2, str(len(store.users("T"))))
    check("warmup_left", isinstance(store.warmup_left("T"), int))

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
    parser.add_argument("--path")
    parser.add_argument("--encoding", default="json")
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--raw", action="store_true")
    parser.add_argument("--keys", action="store_true")
    parser.add_argument("--limit", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--mode", default="columns", choices=("columns", "get"))
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if not args.probe:
        parser.print_help()
        return 2

    cfg = {"binary": "/usr/local/bin/gnmic", "username": args.user,
           "password": args.password, "encoding": args.encoding,
           "path": args.path or "/huawei-bras-user-manage:bras-user-manage/"
                                "access-tables/access-table",
           "tls": {"enabled": args.tls}, "sample_interval": "60s",
           "columns_timeout": "%ss" % args.timeout}
    if args.mode == "columns":
        from . import gnmi_columns
        try:
            nodes = gnmi_columns.fetch(cfg, "%s:%s" % (args.probe, args.port),
                                       None, "probe")
        except Exception as exc:
            print("BLAD: %s" % exc)
            return 1
        print("userow: %d" % len(nodes))
        for node in nodes[: args.limit]:
            params = to_params(node)
            print("\n--- %s (%s) ---" % (params.get("User name"),
                                         params.get("User IP address")))
            for key in sorted(params):
                if not key.startswith("raw/"):
                    print("  %-32s %s" % (key, params[key]))
        return 0 if nodes else 1

    cmd = [cfg["binary"], "-a", "%s:%s" % (args.probe, args.port)]
    if args.user:
        cmd += ["-u", args.user]
    cmd += ["--encoding", "json", "--insecure", "get", "--path", cfg["path"]]
    env = dict(os.environ)
    if args.password:
        env["GNMIC_PASSWORD"] = args.password
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=args.timeout, env=env)
    if proc.returncode != 0:
        print("rc=%s\n%s" % (proc.returncode, (proc.stderr or "")[:2000]))
        return 1
    payload = json.loads(proc.stdout)
    nodes = extract_from_gnmic(payload)
    print("userow: %d" % len(nodes))
    return 0 if nodes else 1


if __name__ == "__main__":
    sys.exit(main())