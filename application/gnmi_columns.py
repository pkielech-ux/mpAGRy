"""application/gnmi_columns.py

Odczyt access-table z NE8000 "kolumnami" (obejscie limitu rozmiaru odpowiedzi).

Fakty zweryfikowane na AGR34 (NE8000-M8):
  * klucz listy to 'access-index' (NIE 'user-index'):
        access-table[access-index=1041]              -> pelne dane usera
        access-table/access-user-basic-info/access-user-name  -> wszyscy userzy
    (bo w odpowiedzi Path zawiera '[access-index=N]/...')
  * cala tabela (~6k userow x ~190 lisci = 20-40 MB) NIE przechodzi:
        DataLoss: Response message too big
    --max-msg-size tego nie zmienia (limit po stronie routera).
  * kazda "kolumna" (~6k wartosci) to ~2 MB -> miesci sie bez problemu.

Strategia:
  1) pobieramy CORE_PATHS (male kolumny pojedynczych lisci),
  2) opcjonalnie QOS_PATHS (4 liscie ciec) i FLOW (grupa lub 16 lisci),
  3) kazda odpowiedz parsujemy po '[access-index=N]/' i skladamy w dict
     index -> {drzewo lisci},
  4) '*-hi'/'*-lo' skladamy w {'high':..,'low':..} (gnmi_dialin._counter_value),
  5) wyjscie: lista dictow w TYM SAMYM ksztalcie co pojedynczy 'get'
     (z 'access-index' w srodku) -> gnmi_dialin.to_params() bez zmian.

CLI:
  python3 -m application.gnmi_columns --selftest
  python3 -m application.gnmi_columns --probe 192.168.100.34 --limit 2
  python3 -m application.gnmi_columns --probe 192.168.100.34 --only-name --count
  python3 -m application.gnmi_columns --probe 192.168.100.34 --paths
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

PATH_IDX_RE = re.compile(r"\[access-index=(\d+)\](?:/(.*))?$")
MODULE_RE = re.compile(r"^[a-z0-9-]+:(?=[A-Za-z])")

TABLE_PATH = ("/huawei-bras-user-manage:bras-user-manage/access-tables/"
              "access-table")

DEFAULT_TIMEOUT = "120s"
DEFAULT_MAX_MSG = 64 * 1024 * 1024

# --- kolumny pojedynczych lisci (kazda ~2 MB) ------------------------------
CORE_PATHS = (
    "access-user-basic-info/access-user-name",
    "access-user-basic-info/access-ipaddress",
    "access-user-basic-info/ipv6lla-addr-prefix",
    "access-user-basic-info/ipv6-pd-addr-prefix",
    "access-interface",
    "access-user-basic-info/access-mac-address",
    "access-user-basic-info/access-type",
    "access-user-basic-info/domain-name",
    "access-user-basic-info/usr-grp-name",
    "access-user-basic-info/nat-ipaddr",
    "access-user-basic-info/nat-start-port",
    "access-user-basic-info/nat-end-port",
    "access-user-basic-info/gate-way-addr",
    "access-user-basic-info/used-flag",
    "access-user-aaa-info/acct-session-id",
    "access-user-aaa-info/acc-onlinetime",
    "access-user-aaa-info/acc-starttime",
    "access-user-aaa-info/acct-state",
    "access-user-aaa-info/clng-sta-id",
    "access-user-aaa-info/tim-limt",
    "access-user-aaa-info/tim-remain",
    "access-user-aaa-info/ipv4-mtu",
    "access-user-aaa-info/mru",
    "access-user-aaa-info/dns-addr",
    "access-user-aaa-info/ip4-acct-up-flw",
    "access-user-aaa-info/ip4-acct-dn-flw",
    "access-user-aaa-info/ip6-acct-up-flw",
    "access-user-aaa-info/ip6-acct-dn-flw",
    "access-user-aaa-info/rds-template-name",
)

# --- QoS: CIR/PIR per kierunek -------------------------------------------
QOS_PATHS = (
    "access-user-acl-qos-info/user-qos-inbound-info/car-cir",
    "access-user-acl-qos-info/user-qos-inbound-info/car-pir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-cir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-pir",
)

# --- liczniki: 8 par hi/lo ------------------------------------------------
FLOW_BASES = ("ip4-flw-up-st-byt", "ip4-flw-dn-st-byt",
              "ip4-flw-up-st-pkt", "ip4-flw-dn-st-pkt",
              "ip6-flw-up-st-byt", "ip6-flw-dn-st-byt",
              "ip6-flw-up-st-pkt", "ip6-flw-dn-st-pkt")

FLOW_PATHS = tuple("access-user-flow-statistic-info/%s%s" % (b, s)
                   for b in FLOW_BASES for s in ("-hi", "-lo"))

FLOW_GROUP = "access-user-flow-statistic-info"


# ------------------------------------------------------------------ pomoc
def _set_nested(target, keys, value):
    node = target
    for key in keys[:-1]:
        nxt = node.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            node[key] = nxt
        node = nxt
    node[keys[-1]] = value


def _deep_merge(target, keys, source):
    if not keys:
        if isinstance(source, dict):
            for key, value in source.items():
                name = MODULE_RE.sub("", key)
                if isinstance(value, dict):
                    _deep_merge(target, [name], value)
                else:
                    target[name] = value
        return
    head = keys[0]
    if len(keys) == 1:
        if isinstance(source, dict):
            bucket = target.get(head)
            if not isinstance(bucket, dict):
                bucket = {}
                target[head] = bucket
            for key, value in source.items():
                name = MODULE_RE.sub("", key)
                if isinstance(value, dict):
                    _deep_merge(bucket, [name], value)
                else:
                    bucket[name] = value
        else:
            target[head] = source
        return
    bucket = target.get(head)
    if not isinstance(bucket, dict):
        bucket = {}
        target[head] = bucket
    _deep_merge(bucket, keys[1:], source)


def _parse_payload(payload, merged):
    """{access-index: {drzewo lisci}} z odpowiedzi gnmic (get)."""
    objects = payload if isinstance(payload, list) else [payload]
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        updates = obj.get("updates") or obj.get("update") or []
        for update in updates if isinstance(updates, list) else [updates]:
            if not isinstance(update, dict):
                continue
            path = update.get("Path") or update.get("path") or ""
            match = PATH_IDX_RE.search(str(path))
            if not match:
                continue
            index = int(match.group(1))
            suffix = (match.group(2) or "").strip("/")
            keys = [k for k in suffix.split("/") if k] if suffix else []
            values = update.get("values") or {}
            for value in values.values():
                _deep_merge(merged.setdefault(index, {}), keys, value)


def _collapse_pairs(node):
    """'x-hi' + 'x-lo' -> x = {'high':.., 'low':..} (rekurencyjnie)."""
    if isinstance(node, list):
        return [_collapse_pairs(item) for item in node]
    if not isinstance(node, dict):
        return node
    out, consumed = {}, set()
    for key, value in node.items():
        if key in consumed:
            continue
        if isinstance(value, (dict, list)):
            out[key] = _collapse_pairs(value)
            continue
        if key.endswith("-hi"):
            base = key[:-3]
            low_key = base + "-lo"
            if low_key in node:
                out[base] = {"high": value, "low": node[low_key]}
                consumed.add(low_key)
                continue
        out[key] = value
    return out


# ------------------------------------------------------------------ gnmic
def _binary(cfg):
    return (cfg.get("binary") or "/usr/local/bin/gnmic")


def _base_cmd(cfg, address):
    cmd = [_binary(cfg), "-a", address]
    if cfg.get("username"):
        cmd += ["-u", cfg["username"]]
    if cfg.get("password") and not cfg.get("password_via_env", True):
        cmd += ["-p", cfg["password"]]
    cmd += ["--encoding", str(cfg.get("encoding") or "json"),
            "--format", "json",
            "--timeout", str(cfg.get("columns_timeout")
                             or cfg.get("timeout") or DEFAULT_TIMEOUT),
            "--max-msg-size", str(int(cfg.get("max_msg_size")
                                      or DEFAULT_MAX_MSG))]
    if (cfg.get("tls") or {}).get("enabled"):
        cmd += ["--skip-verify"]
    else:
        cmd += ["--insecure"]
    return cmd


def _env(cfg):
    env = dict(os.environ)
    if cfg.get("password"):
        env["GNMIC_PASSWORD"] = cfg["password"]
    return env


class ColumnError(Exception):
    pass

def _timeout_seconds(cfg):
    """'300s'/'5m' -> sekundy (bez mylacego re.sub po cyfrach)."""
    raw = str((cfg or {}).get("columns_timeout")
              or (cfg or {}).get("timeout") or "120s").strip().lower()
    try:
        if raw.endswith("ms"):
            return float(raw[:-2]) / 1000.0
        if raw.endswith("m"):
            return float(raw[:-1]) * 60.0
        if raw.endswith("h"):
            return float(raw[:-1]) * 3600.0
        if raw.endswith("s"):
            return float(raw[:-1])
        return float(raw)
    except ValueError:
        return 120.0

def _classify(stderr):
    """Krotki kod przyczyny bledu gnmic - do logu i do decyzji o przerwaniu."""
    low = (stderr or "").lower()
    if "unauthenticated" in low or "authentication failed" in low:
        return "AUTH"
    if "session" in low and ("limit" in low or "maximum" in low or "max sessions" in low):
        return "SESSIONS"
    if "flag provided but not defined" in low or "unknown flag" in low:
        return "FLAG"
    if "resourceexhausted" in low or "message too big" in low or "response message too big" in low:
        return "SIZE"
    if "deadline" in low or "timeout" in low:
        return "TIMEOUT"
    if "invalidargument" in low:
        return "PATH"
    if "notfound" in low:
        return "EMPTY"
    if "connection refused" in low or "no such host" in low or "connect:" in low:
        return "CONNECT"
    return "OTHER"

def fetch_column(cfg, address, column, logger=None, name="", timeout=None):
    """Jedno zadanie 'get' po kolumne/grupe -> {index: drzewo}.

    Przy bledzie loguje CZTERY ostatnie linie stderr (a nie tylko ostatnia),
    z krotkim kodem przyczyny: AUTH | SESSIONS | FLAG | SIZE | TIMEOUT | PATH | EMPTY.
    """
    path = TABLE_PATH + "/" + column.strip("/")
    cmd = _base_cmd(cfg, address) + ["get", "--path", path]
    env = _env(cfg)
    limit = timeout or int(_timeout_seconds(cfg) + 60)

    started = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=limit, env=env)
    lasted = time.time() - started

    if proc.returncode != 0:
        lines = [l.strip() for l in (proc.stderr or "").splitlines() if l.strip()]
        tail = " | ".join(lines[-4:]) if lines else "rc=%s" % proc.returncode
        kind = _classify(proc.stderr)
        if logger is not None:
            logger.display("e3", "kolumna %s: [%s] %s (%.1fs)"
                           % (column, kind, tail[:400], lasted), name or None)
        raise ColumnError("[%s] %s" % (kind, tail))

    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise ColumnError("nie-JSON: %s" % exc)

    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        logger.display("2v", "kolumna %-56s %5d wpisow %6.2f MB %5.1fs"
                       % (column, len(merged),
                          len(proc.stdout) / 1024.0 / 1024.0, lasted),
                       name or None)
    return merged

def _merge_into(target, part):
    for index, tree in part.items():
        _deep_merge(target.setdefault(index, {}), [], tree)

def fetch(cfg, address, logger=None, name="", paths=None,
          with_qos=True, with_flow=True, allow_flow_group=True,
          keep_empty=False, workers=None, preflight=True):
    """Pelna tabela -> lista dictow (ksztalt jak pojedynczy 'get').

    preflight=True: najpierw 1 tania kolumna. AUTH/SESSIONS/CONNECT/FLAG
    -> przerywamy natychmiast (bez 49 identycznych bledow).
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    cfg = cfg or {}
    name = name or cfg.get("name") or "gnmi"
    paths = list(paths or cfg.get("columns") or CORE_PATHS)
    if with_qos:
        paths += list(QOS_PATHS)

    workers = int(workers or cfg.get("columns_workers") or 3)
    workers = max(1, min(workers, 6))

    merged, errors = {}, []

    # --- preflight: 1 kolumna, 5 typow bledow krytycznych ---
    if preflight:
        probe_col = "access-interface"
        try:
            _merge_into(merged, fetch_column(cfg, address, probe_col,
                                             logger, name))
            paths = [p for p in paths if p != probe_col]
        except ColumnError as exc:
            kind = str(exc)[1:str(exc).find("]")] if str(exc).startswith("[") else "OTHER"
            if kind in ("AUTH", "SESSIONS", "CONNECT", "FLAG"):
                hint = {
                    "AUTH": "haslo: GNMIC_PASSWORD / MPAGR_GNMI_PASSWORD "
                            "lub konto grpc-mng na routerze",
                    "SESSIONS": "limit sesji gRPC: display grpc session ; "
                                "reset grpc session all ; zmniejsz "
                                "gnmi.columns_workers",
                    "CONNECT": "adres/port 57400 lub firewall",
                    "FLAG": "twoja wersja gnmic nie zna ktorejs flagi "
                            "(-max-msg-size? -timeout?) - sprawdz: gnmic --version",
                }[kind]
                if logger is not None:
                    logger.display("err", "%s: preflight nie przeszedl [%s] - %s"
                                   % (name, kind, hint), name)
                raise ColumnError("preflight [%s]: aborted" % kind)
            errors.append("%s: %s" % (probe_col, exc))

    def _one(column):
        try:
            return column, fetch_column(cfg, address, column, logger, name), None
        except ColumnError as exc:
            return column, None, str(exc)

    def _drain(items):
        if workers <= 1:
            for column in items:
                c, part, err = _one(column)
                if part:
                    _merge_into(merged, part)
                else:
                    errors.append("%s: %s" % (c, err))
            return
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(_one, c) for c in items]
            for fut in as_completed(futures):
                c, part, err = fut.result()
                if part:
                    _merge_into(merged, part)
                else:
                    errors.append("%s: %s" % (c, err))

    _drain(paths)

    if with_flow:
        grouped = False
        if allow_flow_group:
            try:
                _merge_into(merged, fetch_column(cfg, address, FLOW_GROUP,
                                                 logger, name))
                grouped = True
            except ColumnError as exc:
                if logger is not None:
                    logger.display("e3", "grupa %s nie przeszla -> 16 lisci (%s)"
                                   % (FLOW_GROUP, str(exc)[:120]), name)
        if not grouped:
            _drain(list(FLOW_PATHS))

    nodes = []
    for index in sorted(merged):
        tree = _collapse_pairs(merged[index])
        if not isinstance(tree, dict):
            continue
        tree.setdefault("access-index", index)
        if not keep_empty and not tree.get("access-user-basic-info", {}) \
                .get("access-user-name") and not tree.get("access-user-name"):
            continue
        nodes.append(tree)

    if logger is not None:
        logger.display("1v", "kolumny: %d userow, %d bledow (workers=%d)"
                       % (len(nodes), len(errors), workers), name)
        for item in errors[:5]:
            logger.display("e3", "  %s" % item[:200], name)
    return nodes

# ------------------------------------------------------------------ selftest
SELFTEST_PAYLOAD = [
    {"updates": [
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=0]/access-user-basic-info/"
                 "access-user-name",
         "values": {"huawei-bras-user-manage:bras-user-manage/access-tables/"
                    "access-table/access-user-basic-info/access-user-name":
                    "200000223710_5nQtMN@multiplay.pl"}},
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=1]/access-user-basic-info/"
                 "access-user-name",
         "values": {"huawei-bras-user-manage:bras-user-manage/access-tables/"
                    "access-table/access-user-basic-info/access-user-name":
                    "300001660580_D9q47V@multiplay.pl"}},
    ]},
    {"updates": [
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=0]/access-user-flow-statistic-info",
         "values": {"huawei-bras-user-manage:bras-user-manage/access-tables/"
                    "access-table/access-user-flow-statistic-info": {
                        "ip4-flw-up-st-byt-hi": 0,
                        "ip4-flw-up-st-byt-lo": 193057652,
                        "ip4-flw-dn-st-byt-hi": 0,
                        "ip4-flw-dn-st-byt-lo": 1040224380,
                        "ip6-flw-dn-st-byt-hi": 1,
                        "ip6-flw-dn-st-byt-lo": 993239559}}},
    ]},
    {"updates": [
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=0]/access-user-aaa-info/"
                 "acct-session-id",
         "values": {"huawei-bras-user-manage:bras-user-manage/access-tables/"
                    "access-table/access-user-aaa-info/acct-session-id":
                    "AGR34-H004022935010016026e2AAAAQx"}},
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=0]/access-user-basic-info/"
                 "access-ipaddress",
         "values": {"huawei-bras-user-manage:bras-user-manage/access-tables/"
                    "access-table/access-user-basic-info/access-ipaddress":
                    "10.31.209.96"}},
    ]},
]


def selftest():
    ok = True

    def check(title, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-34s %s" % (title, detail))
        else:
            ok = False
            print("[FAIL] %-34s %s" % (title, detail))

    merged = {}
    for payload in SELFTEST_PAYLOAD:
        _parse_payload(payload, merged)

    check("indeksy", sorted(merged) == [0, 1], str(sorted(merged)))
    tree0 = _collapse_pairs(merged.get(0, {}))
    tree0.setdefault("access-index", 0)
    check("hi/lo zlozone",
          tree0["access-user-flow-statistic-info"]
          .get("ip4-flw-up-st-byt") == {"high": 0, "low": 193057652},
          str(tree0["access-user-flow-statistic-info"]
              .get("ip4-flw-up-st-byt")))

    try:
        from .gnmi_dialin import to_params
        from .huawei_access import build_clients
        from .client import ClientPPPoE

        tree0.setdefault("access-user-basic-info", {}).setdefault(
            "access-user-type", "PPPoE")
        params = to_params(tree0)
        check("to_params name", params.get("User name") ==
              "200000223710_5nQtMN@multiplay.pl", params.get("User name"))
        check("to_params ip", params.get("User IP address") == "10.31.209.96",
              params.get("User IP address"))
        check("to_params session", params.get("Accounting session ID") ==
              "AGR34-H004022935010016026e2AAAAQx",
              params.get("Accounting session ID"))
        check("to_params up bytes",
              params.get("Up bytes number(high,low)") == 193057652,
              str(params.get("Up bytes number(high,low)")))
        check("to_params ipv6 dn bytes",
              params.get("IPV6 Down bytes number(high,low)") ==
              (1 << 32) + 993239559,
              str(params.get("IPV6 Down bytes number(high,low)")))

        clients = build_clients([params], ClientPPPoE, None, "AGR34", "gnmi")
        client = clients.get("10.31.209.96")
        check("build_clients", client is not None, str(sorted(clients)))
        if client is not None:
            check("session_id", getattr(client, "session_id", None) ==
                  "AGR34-H004022935010016026e2AAAAQx",
                  str(getattr(client, "session_id", None)))
    except Exception as exc:
        check("integracja", False, repr(exc))

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


# ------------------------------------------------------------------ CLI
def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="access-table kolumnami")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=57400)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--timeout", default=DEFAULT_TIMEOUT)
    parser.add_argument("--max-msg-size", type=int, default=DEFAULT_MAX_MSG)
    parser.add_argument("--limit", type=int, default=2)
    parser.add_argument("--paths", action="store_true",
                        help="wypisz liste pobieranych kolumn")
    parser.add_argument("--only-name", action="store_true",
                        help="pobierz TYLKO kolumne access-user-name")
    parser.add_argument("--count", action="store_true",
                        help="policz userow (bez wypisywania pol)")
    parser.add_argument("--no-flow", action="store_true")
    parser.add_argument("--no-qos", action="store_true")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()

    if args.paths:
        print("CORE_PATHS (%d):" % len(CORE_PATHS))
        for item in CORE_PATHS:
            print("  " + item)
        print("\nQOS_PATHS (%d):" % len(QOS_PATHS))
        for item in QOS_PATHS:
            print("  " + item)
        print("\nFLOW_GROUP: %s" % FLOW_GROUP)
        print("FLOW_PATHS (%d):" % len(FLOW_PATHS))
        for item in FLOW_PATHS:
            print("  " + item)
        return 0

    if not args.probe:
        parser.print_help()
        return 2

    cfg = {"binary": "/usr/local/bin/gnmic", "username": args.user,
           "password": args.password, "password_via_env": True,
           "encoding": "json", "tls": {"enabled": False},
           "columns_timeout": args.timeout,
           "max_msg_size": args.max_msg_size}
    address = "%s:%s" % (args.probe, args.port)

    class _Log:
        def display(self, level="i", message=None, target=None,
                    color=None, **kwargs):
            if message is None:
                message = kwargs.get("messages", "")
            print("%s %-4s %-10s %s" % (time.strftime("%H:%M:%S"), level,
                                        target or "", message))

    paths = ["access-user-basic-info/access-user-name"] if args.only_name else None
    started = time.time()
    nodes = fetch(cfg, address, logger=_Log(), name="probe", paths=paths,
                  with_qos=not args.no_qos, with_flow=not args.no_flow)
    lasted = time.time() - started

    print("\nuserow: %d  |  czas: %.1fs" % (len(nodes), lasted))
    if args.count:
        return 0 if nodes else 1

    from .gnmi_dialin import to_params
    for node in nodes[: args.limit]:
        params = to_params(node)
        print("\n--- %s (%s) idx=%s ---"
              % (params.get("User name"), params.get("User IP address"),
                 params.get("User access index")))
        for key in sorted(params):
            if not key.startswith("raw/"):
                print("  %-34s %s" % (key, params[key]))
    return 0 if nodes else 1


if __name__ == "__main__":
    sys.exit(main())