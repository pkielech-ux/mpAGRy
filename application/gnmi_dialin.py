"""gNMI dial-in: AccessUsers z NE8000 -> wspólny TelemetryStore."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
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
    "User access index": {"accessindex", "userindex", "userid", "index", "cid"},
    "User name": {"accessusername", "username", "name", "login"},
    "Domain name": {"domainname", "domain"},
    "State": {"state", "userstate", "accessstate", "status"},
    "User access type": {"accesstype", "useraccesstype", "type"},
    "User access interface": {"accessinterface", "useraccessinterface",
                              "interfacename", "interface", "ifname"},
    "User MAC": {"accessmacaddress", "usermac", "macaddress", "mac"},
    "Calling-station-id": {"clngstaid", "callingstationid", "callingstation"},
    "User IP address": {"accessipaddress", "useripaddress", "ipaddress",
                        "framedipaddress", "ipv4address", "userip", "ip"},
    "User IP netmask": {"usripaddressmask", "useripnetmask", "netmask"},
    "User IPv6 NDRA Prefix": {"ipv6llaaddrprefix", "ipv6ndraprefix",
                              "ndraprefix", "ipv6prefix", "framedipv6prefix"},
    "User IPv6 PD Prefix": {"ipv6pdaddrprefix", "ipv6pdprefix", "pdprefix",
                            "delegatedipv6prefix"},
    "User-Group": {"usrgrpname", "usergroup", "groupname"},
    "Inbound cir": {"carcir", "inboundcir", "cirin", "upcir", "inputcir"},
    "Outbound cir": {"sqcir", "outboundcir", "cirout", "downcir", "outputcir"},
    "Inbound pir": {"carpir", "inboundpir", "pirin", "uppir"},
    "Outbound pir": {"sqpir", "outboundpir", "pirout", "downpir"},
    "Accounting session ID": {"acctsessionid", "accountingsessionid",
                              "sessionid", "acctsession"},
    "Accounting state": {"acctstate", "accountingstate"},
    "Online time (h:min:sec)": {"acconlinetime", "onlinetime", "sessiontime"},
    "Access start time": {"accstarttime", "accessstarttime", "starttime"},
    "Accounting start time": {"accstarttime", "accountingstarttime"},
    "Session time limit": {"timlimt", "sessiontimelimit", "sessiontimeout"},
    "Time remained(s)": {"timremain", "timeremained", "timeremaineds"},
    "NAT IP address": {"natipaddr", "natipaddress", "natpublicaddress"},
    "NAT Port Scope(Start,End)": {"natportscope", "natportrange", "natports"},
    "Up bytes number(high,low)": {"ip4flwupstbyt", "upbytesnumberhighlow"},
    "Down bytes number(high,low)": {"ip4flwdnstbyt", "downbytesnumberhighlow"},
    "Up packets number(high,low)": {"ip4flwupstpkt", "uppacketsnumberhighlow"},
    "Down packets number(high,low)": {"ip4flwdnstpkt", "downpacketsnumberhighlow"},
    "IPV6 Up bytes number(high,low)": {"ip6flwupstbyt"},
    "IPV6 Down bytes number(high,low)": {"ip6flwdnstbyt"},
    "IPV6 Up packets number(high,low)": {"ip6flwupstpkt"},
    "IPV6 Down packets number(high,low)": {"ip6flwdnstpkt"},
    "User gateway address": {"gatewayaddr", "usergatewayaddress"},
    "User Primary-DNS": {"dnsaddr", "userprimarydns"},
    "User Secondary-DNS": {"dnssecaddr", "usersecondarydns"},
    "RADIUS-server-template": {"rdstemplatename", "radiusservertemplate"},
    "Ipv4 Realtime speed inbound": {
        "ipv4realtimespeedinbound", "ipv4rtspeedinbound",
        "ip4acctupflw",
    },
    "Ipv4 Realtime speed outbound": {
        "ipv4realtimespeedoutbound", "ipv4rtspeedoutbound",
        "ip4acctdnflw",
    },
    "Ipv6 Realtime speed inbound": {
        "ipv6realtimespeedinbound", "ipv6rtspeedinbound",
        "ip6acctupflw",
    },
    "Ipv6 Realtime speed outbound": {
        "ipv6realtimespeedoutbound", "ipv6rtspeedoutbound",
        "ip6acctdnflw",
    },
}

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
    for candidate in candidates:
        if not candidate:
            continue
        for canonical, aliases in FIELD_ALIASES.items():
            if candidate in aliases:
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
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict):
        for hi in ("high", "High", "hi"):
            if hi in value:
                low = value.get("low", value.get("Low", 0)) or 0
                try:
                    return (int(value[hi]) << 32) + int(low)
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

GNMI_LEAF_MAP = {
    # IPv4: liczniki bajtow i pakietow
    "ip4flwupstbyt": "Up bytes number(high,low)",
    "ip4flwdnstbyt": "Down bytes number(high,low)",
    "ip4flwupstpkt": "Up packets number(high,low)",
    "ip4flwdnstpkt": "Down packets number(high,low)",

    # IPv6: liczniki bajtow i pakietow
    "ip6flwupstbyt": "IPV6 Up bytes number(high,low)",
    "ip6flwdnstbyt": "IPV6 Down bytes number(high,low)",
    "ip6flwupstpkt": "IPV6 Up packets number(high,low)",
    "ip6flwdnstpkt": "IPV6 Down packets number(high,low)",

    # Realtime: inbound=upload, outbound=download
    "ip4acctupflw": "Ipv4 Realtime speed inbound",
    "ip4acctdnflw": "Ipv4 Realtime speed outbound",
    "ip6acctupflw": "Ipv6 Realtime speed inbound",
    "ip6acctdnflw": "Ipv6 Realtime speed outbound",
}


def is_user_node(node):
    """Rozpoznaje pelny access-table, zachowujac wszystkie sekcje usera."""
    if not isinstance(node, dict):
        return False

    # Pelny access-table. Zwracamy True od razu, zeby ekstrakcja nie schodzila
    # tylko do access-user-basic-info.
    basic = node.get("access-user-basic-info")
    if isinstance(basic, dict):
        username = (
            basic.get("access-user-name")
            or basic.get("user-name")
            or basic.get("username")
        )
        if username:
            return True

    # Fallback dla pojedynczych, prostych rekordow.
    keys = {str(key).lower() for key in node}
    has_name = bool(keys & {
        "user-name", "username", "access-user-name", "login",
    })
    has_identity = bool(keys & {
        "access-index", "user-index", "userindex", "index", "cid",
        "access-ipaddress", "ip-address", "ipaddress",
        "user-ip-address", "framed-ip-address", "ip",
    })
    return has_name and has_identity


def to_params(node):
    if not isinstance(node, dict):
        return {}

        # extract_from_gnmic() moze zwrocic opakowanie access-table zamiast
        # samego rekordu usera. Odwijamy je przed jakakolwiek konwersja.
    if "access-user-basic-info" not in node:
        queue = [node]
        visited = set()

        while queue:
            current = queue.pop(0)
            if not isinstance(current, dict):
                continue

            marker = id(current)
            if marker in visited:
                continue
            visited.add(marker)

            if "access-user-basic-info" in current:
                node = current
                break

            for value in current.values():
                if isinstance(value, dict):
                    queue.append(value)

    params = {}
    nat_start = None
    nat_end = None

    if not isinstance(node, dict):
        return {}
    params = {}
    nat_start = nat_end = None
    # Liczniki odczytujemy bezposrednio z galezi flow-statistic-info.
    # Nie przechodza przez aliasy ani przez spłaszczanie YANG.
    direct_counters = {
        "ip4-flw-up-st-byt": "Up bytes number(high,low)",
        "ip4-flw-dn-st-byt": "Down bytes number(high,low)",
        "ip4-flw-up-st-pkt": "Up packets number(high,low)",
        "ip4-flw-dn-st-pkt": "Down packets number(high,low)",
        "ip6-flw-up-st-byt": "IPV6 Up bytes number(high,low)",
        "ip6-flw-dn-st-byt": "IPV6 Down bytes number(high,low)",
        "ip6-flw-up-st-pkt": "IPV6 Up packets number(high,low)",
        "ip6-flw-dn-st-pkt": "IPV6 Down packets number(high,low)",
    }

    flow = node.get("access-user-flow-statistic-info") or {}

    for leaf, canonical in direct_counters.items():
        value = flow.get(leaf)

        # Wariant bez zlozenia hi/lo: liście '-hi' i '-lo' osobno.
        if value is None:
            high = flow.get(leaf + "-hi")
            low = flow.get(leaf + "-lo")
            if high is not None or low is not None:
                value = {
                    "high": high or 0,
                    "low": low or 0,
                }

        if value is not None:
            number = _counter_value(value)
            if number is not None:
                params[canonical] = number


    for path_keys, leaf, value in flatten_leaves(node):
        # Jawne mapowanie nazw z gNMI przed aliasami.
        canonical = GNMI_LEAF_MAP.get(norm_key(leaf))
        if canonical is None:
            canonical = _canonical(leaf, path_keys)

        # Liczniki przed _scalar(): dict high/low nie moze zostac odrzucony.
        if canonical in COUNTER_FIELDS:
            number = _counter_value(value)
            if number is not None:
                params[canonical] = number
            continue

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
            params.setdefault(
                "raw/" + "/".join(path_keys + (leaf,)),
                scalar,
            )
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

        params[canonical] = (
            scalar if isinstance(scalar, bool) else str(scalar)
        )

    if nat_start is not None or nat_end is not None:
        params["NAT Port Scope(Start,End)"] = "%s,%s" % (
            nat_start or "-", nat_end or "-")
    if "Calling-station-id" not in params and params.get("User MAC"):
        params["Calling-station-id"] = params["User MAC"]
    if params.get("User IPv6 PD Prefix") and not params.get("User IPv6 NDRA Prefix"):
        params.pop("User IPv6 PD Prefix", None)
    return params


def _shallow_is_user(node):
    if not isinstance(node, dict):
        return False
    keys = set()
    for path_keys, leaf, _ in flatten_leaves(node):
        keys.add(norm_key(leaf))
    has_name = bool(keys & {"accessusername", "username", "name", "login"})
    has_ip = bool(keys & {"accessipaddress", "useripaddress", "ipaddress",
                          "framedipaddress", "userip", "ip"})
    return has_name and has_ip


def extract_user_nodes(obj, _depth=0, _limit=20000):
    found = []

    def walk(node, depth=0):
        if depth > 24 or len(found) >= _limit:
            return
        if isinstance(node, list):
            for item in node:
                walk(item, depth + 1)
            return
        if not isinstance(node, dict):
            return
        if _shallow_is_user(node):
            found.append(node)
            return
        for value in node.values():
            walk(value, depth + 1)

    walk(obj, _depth)
    return found


def extract_from_gnmic(payload):
    found = []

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
        if updates is not None:
            if not isinstance(updates, list):
                updates = [updates]
            for update in updates:
                if not isinstance(update, dict):
                    continue
                values = update.get("values")
                if values is None and ("Path" in update or "path" in update):
                    values = {
                        key: value for key, value in update.items()
                        if key not in ("Path", "path", "timestamp")
                    }
                if values is not None:
                    found.extend(extract_user_nodes(values))
            return
        found.extend(extract_user_nodes(obj))

    for obj in (payload if isinstance(payload, list) else [payload]):
        walk(obj)
    if not found:
        found.extend(extract_user_nodes(payload))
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
        return [user for user, params in self.items()
                if params.get(param) == value]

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


class TelemetryStore:
    def __init__(self, expire_factor=2.5, min_expire=120.0):
        self._lock = threading.RLock()
        self.expire_factor = float(expire_factor)
        self.min_expire = float(min_expire)
        self._routers = {}
        self._meta = {}
        self._interval = {}

    def set_interval(self, router, seconds):
        self._interval[router] = max(10.0, float(seconds or 300))

    def expire_after(self, router):
        return max(self.min_expire,
                   self._interval.get(router, 300.0) * self.expire_factor)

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
                ip = str(params.get("User IP address") or "").split("/")[0]
                index = params.get("User access index")
                key = str(index if index not in (None, "") else name + "|" + ip)
                if key not in bucket:
                    added += 1
                bucket[key] = (params, now, router)

            meta = self._meta.setdefault(router, {
                "notifications": 0, "errors": 0, "last_error": None,
                "last_ingest": None, "last_ingest_size": 0, "source": source,
            })
            meta["notifications"] = int(meta.get("notifications", 0)) + 1
            meta["last_ingest"] = now
            meta["last_ingest_size"] = len(params_list or [])
            meta["source"] = source
            meta["last_error"] = None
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

    def _live(self, router):
        expire = self.expire_after(router)
        now = time.time()
        with self._lock:
            bucket = self._routers.get(router) or {}
            for key in [key for key, (_, seen, _) in bucket.items()
                        if now - seen > expire]:
                bucket.pop(key, None)
            return list(bucket.values())

    def users(self, router, require_pppoe=True):
        """Zwraca AccessUsers zawierajace PPPoE i IPOE."""
        from .client import normalize_access_type

        rows = self._live(router)
        result = TelemetryAccessUsers("gnmi", router)

        known_type = any(
            normalize_access_type(params.get("User access type"))
            for params, _, _ in rows
        )

        for params, _, _ in rows:
            access_type = normalize_access_type(
                params.get("User access type")
            )

            if require_pppoe and known_type:
                if access_type not in ("pppoe", "ipoe"):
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
            seen = [seen for _, seen, _ in rows]
            result.updated_at = max(seen) if seen else None

        return result


    def param_list(self, router, require_pppoe=True):
        return self.users(router, require_pppoe).param_list()

    def age(self, router):
        meta = self._meta.get(router) or {}
        last = meta.get("last_ingest")
        return None if not last else round(time.time() - last, 1)

    def status(self):
        with self._lock:
            out, now = {}, time.time()
            for router, bucket in self._routers.items():
                expire = self.expire_after(router)
                meta = dict(self._meta.get(router) or {})
                meta["users"] = sum(
                    1 for _, seen, _ in bucket.values() if now - seen <= expire
                )
                meta["stored"] = len(bucket)
                meta["age"] = self.age(router)
                meta["expire_after"] = expire
                out[router] = meta
            return out

    def drop(self, router):
        with self._lock:
            self._routers.pop(router, None)
            self._meta.pop(router, None)


STORE = TelemetryStore()


class GnmiRouter(threading.Thread):
    def __init__(self, name, address, cfg, logger=None, store=None):
        super().__init__(name="GNMI-%s" % name, daemon=True)
        self.router = name
        self.address = address
        self.cfg = cfg or {}
        self.logger = logger or Logger()
        self.store = store or STORE
        self.binary = self.cfg.get("binary") or "/usr/local/bin/gnmic"
        self.username = self.cfg.get("username") or None
        self.password = self.cfg.get("password") or None
        self.encoding = self.cfg.get("encoding") or "json"
        self.paths = list(self.cfg.get("paths") or [
            self.cfg.get("path")
            or "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table"
        ])
        self.sample_interval = self.cfg.get("sample_interval") or "300s"
        self.mode = str(self.cfg.get("mode") or "columns").lower()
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
        cmd += ["--encoding", self.encoding, "--format", "json"]
        if self.use_tls and self.skip_verify:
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
        from . import gnmi_columns
        wait = 5.0
        while not self._stop.is_set():
            started = time.time()
            try:
                nodes = gnmi_columns.fetch(
                    self.cfg, self.address, self.logger, self.router,
                    paths=self.cfg.get("columns") or None,
                    with_qos=bool(self.cfg.get("columns_qos", True)),
                    with_flow=bool(self.cfg.get("columns_flow", True)),
                )
                params_list = [to_params(node) for node in nodes]
                params_list = [p for p in params_list if p.get("User name")]
                self.store.ingest_params(self.router, params_list,
                                         source="gnmi-columns")
                self.notifications += 1
                self.lines += len(nodes)
                if nodes:
                    wait = max(30.0, interval_seconds(self.sample_interval, 300))
                    self._backoff = self.restart_delay
                    self.log("1v", "kolumny: %d userow w %.1fs (w cache: %d)"
                             % (len(nodes), time.time() - started,
                                len(self.store.users(self.router))))
                else:
                    self.store.mark_error(self.router, "kolumny: 0 userow")
                    wait = self._next_backoff()
                    self.log("e1", "kolumny: 0 userow - ponowie za %.0fs" % wait)
            except Exception as exc:
                self.store.mark_error(self.router, exc)
                self.last_error = str(exc)
                wait = self._next_backoff()
                self.log("e2", "kolumny: %s - ponowie za %.0fs" % (exc, wait))
            self._stop.wait(wait)

    def run(self):
        if self.mode == "columns":
            return self._run_columns()
        if not shutil.which(self.binary) and not os.path.exists(self.binary):
            self.last_error = "brak gnmic: %s" % self.binary
            self.log("err", self.last_error)
            return

        self.log("1v", "gNMI dial-in start (%s, %s, %s)"
                 % (self.address, self.encoding, self.sample_interval))
        while not self._stop.is_set():
            try:
                proc = subprocess.Popen(
                    self.command(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    env=self._env(),
                )
            except OSError as exc:
                self.last_error = "start gnmic: %s" % exc
                self.log("err", self.last_error)
                self._stop.wait(self._next_backoff())
                continue

            self._proc = proc
            threading.Thread(
                target=self._drain_stderr,
                args=(proc,),
                daemon=True,
                name="GNMI-err-%s" % self.router,
            ).start()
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
            wait = self._next_backoff()
            self.log("e1", "gnmic rc=%s - restart za %.0fs | %s"
                     % (proc.returncode, wait, tail))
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
        total = len(self.store.users(self.router))
        if self.notifications <= 3 or self.notifications % 10 == 0:
            self.log("1v", "notyfikacja #%d: %d userow w JSON, %d w cache"
                     % (self.notifications, nodes, total))
        elif nodes == 0:
            self.log("e3", "notyfikacja bez userow (payload %d B)" % len(text))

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
            "router": self.router,
            "address": self.address,
            "running": bool(self._proc is not None and self._proc.poll() is None),
            "pid": getattr(self._proc, "pid", None),
            "lines": self.lines,
            "notifications": self.notifications,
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
        shared = {key: value for key, value in cfg.items() if key != "routers"}
        for name, entry in (cfg.get("routers") or {}).items():
            merged = dict(shared)
            merged.update(entry or {})
            merged.setdefault(
                "path",
                "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table",
            )
            address = merged.get("address") or "%s:%s" % (
                merged.get("host") or name,
                merged.get("port") or 57400,
            )
            out[name] = (address, merged)
        if not out and cfg.get("host"):
            merged = dict(shared)
            merged.setdefault(
                "path",
                "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table",
            )
            out["default"] = (
                "%s:%s" % (cfg["host"], cfg.get("port") or 57400),
                merged,
            )
        return out

    def start(self):
        if not self.enabled:
            self.logger.display(
                "2v", "gNMI dial-in wylaczony (gnmi.enabled=false)", "GNMI"
            )
            return []
        for name, (address, cfg) in self._router_configs().items():
            if name in self.threads:
                continue
            thread = GnmiRouter(name, address, cfg, self.logger, self.store)
            thread.start()
            self.threads[name] = thread
            self.logger.display(
                "i", "gNMI: %s -> %s (%s)" % (name, address, cfg.get("sample_interval")),
                "GNMI",
            )
        return list(self.threads.values())

    def stop(self):
        for thread in self.threads.values():
            try:
                thread.stop()
            except Exception:
                pass
        self.threads = {}

    def status(self):
        return {
            "enabled": self.enabled,
            "routers": {name: thread.status() for name, thread in self.threads.items()},
            "store": self.store.status(),
        }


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
        return {
            "status": "ok",
            "router": router_name,
            "kind": kind,
            "received": nodes,
            "stored": params,
            "users": len(store.users(router_name)),
            "age": store.age(router_name),
        }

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
        return {
            "router": router_name,
            "count": len(access),
            "age": access.age,
            "duplicates": len(access.duplicates),
            "users": rows[:limit],
        }

    @router.post("/reload")
    def reload():
        if manager is None:
            raise HTTPException(status_code=503, detail="brak managera gNMI")
        manager.stop()
        manager.start()
        return {"status": "ok", "routers": list(manager.threads)}

    return router