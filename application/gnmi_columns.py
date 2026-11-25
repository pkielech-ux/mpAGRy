"""application/gnmi_columns.py

Odczyt access-table z NE8000 "kolumnami" (limit rozmiaru odpowiedzi routera).

Fakty (zweryfikowane na AGR34/AGR35, NE8000-M8):
  * klucz listy to 'access-index': access-table[access-index=1041]
  * cala tabela (19k userow x 190 lisci) nie przechodzi: DataLoss: Response
    message too big -- dlatego czytamy pojedyncze liscie (~2-6 MB).
  * wiele lisci mozna pobrac JEDNYM wywolaniem gnmic (--path x N) - mniej
    sesji gRPC = mniejsze obciazenie CPU routera.

Tryby:
  columns_mode: "core"  -> tylko pola potrzebne do porownania i diagnostyki
                "full"  -> core + DNS/MTU/MRU/lease/timery + liczniki

CLI:
  python3 -m application.gnmi_columns --selftest
  python3 -m application.gnmi_columns --probe 192.168.100.34 --user X --password Y
  python3 -m application.gnmi_columns --probe HOST --paths
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

PATH_IDX_RE = re.compile(r"\[access-index=(\d+)\](?:/(.*))?$")
MODULE_RE = re.compile(r"^[a-z0-9-]+:(?=[A-Za-z])")

TABLE_PATH = ("/huawei-bras-user-manage:bras-user-manage/access-tables/"
              "access-table")

DEFAULT_TIMEOUT = "180s"
DEFAULT_MAX_MSG = 64 * 1024 * 1024

# --- minimum do porownania (compare) + diagnostyki (client show) ------------
CORE_PATHS = (
    "access-interface",
    "access-user-basic-info/access-user-name",
    "access-user-basic-info/access-ipaddress",
    "access-user-basic-info/ipv6lla-addr-prefix",
    "access-user-basic-info/ipv6-pd-addr-prefix",
    "access-user-basic-info/access-type",
    "access-user-basic-info/usr-grp-name",
    "access-user-basic-info/nat-ipaddr",
    "access-user-basic-info/nat-start-port",
    "access-user-basic-info/nat-end-port",
    "access-user-basic-info/used-flag",
    "access-user-basic-info/access-mac-address",
    "access-user-aaa-info/acct-session-id",
    "access-user-aaa-info/acc-onlinetime",
    "access-user-aaa-info/acc-starttime",
    "access-user-aaa-info/clng-sta-id",
    "access-user-acl-qos-info/user-qos-inbound-info/car-cir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-cir",
)

# --- dodatki trybu "full" (dane prezentacyjne, mozna ograniczyc interwalem) -
EXTRA_PATHS = (
    "access-user-basic-info/domain-name",
    "access-user-basic-info/gate-way-addr",
    "access-user-basic-info/usr-ipaddr-mask",
    "access-user-aaa-info/acct-state",
    "access-user-aaa-info/ipv4-mtu",
    "access-user-aaa-info/mru",
    "access-user-aaa-info/dns-addr",
    "access-user-aaa-info/rds-template-name",
    "access-user-aaa-info/tim-limt",
    "access-user-aaa-info/tim-remain",
    "access-user-acl-qos-info/user-qos-inbound-info/car-pir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-pir",
)

FLOW_BASES = ("ip4-flw-up-st-byt", "ip4-flw-dn-st-byt",
              "ip4-flw-up-st-pkt", "ip4-flw-dn-st-pkt",
              "ip6-flw-up-st-byt", "ip6-flw-dn-st-byt",
              "ip6-flw-up-st-pkt", "ip6-flw-dn-st-pkt")
FLOW_PATHS = tuple("access-user-flow-statistic-info/%s%s" % (b, s)
                   for b in FLOW_BASES for s in ("-hi", "-lo"))
FLOW_GROUP = "access-user-flow-statistic-info"


class ColumnError(Exception):
    pass


# ------------------------------------------------------------------ sciezki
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
    objects = payload if isinstance(payload, list) else [payload]
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        updates = obj.get("updates") or obj.get("update") or []
        for update in (updates if isinstance(updates, list) else [updates]):
            if not isinstance(update, dict):
                continue
            path = update.get("Path") or update.get("path") or ""
            match = PATH_IDX_RE.search(str(path))
            if not match:
                continue
            index = int(match.group(1))
            suffix = (match.group(2) or "").strip("/")
            keys = [k for k in suffix.split("/") if k] if suffix else []
            for value in (update.get("values") or {}).values():
                _deep_merge(merged.setdefault(index, {}), keys, value)


def _collapse_pairs(node):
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
    return cfg.get("binary") or "/usr/local/bin/gnmic"


def _timeout_text(cfg):
    return str(cfg.get("columns_timeout") or cfg.get("timeout")
               or DEFAULT_TIMEOUT)


def _timeout_seconds(cfg):
    text = _timeout_text(cfg)
    match = re.match(r"(\d+)", text)
    return int(match.group(1)) if match else 180


def _base_cmd(cfg, address):
    cmd = [_binary(cfg), "-a", address]
    if cfg.get("username"):
        cmd += ["-u", cfg["username"]]
    cmd += ["--encoding", str(cfg.get("encoding") or "json"),
            "--format", "json",
            "--timeout", _timeout_text(cfg),
            "--max-msg-size", str(int(cfg.get("max_msg_size") or DEFAULT_MAX_MSG))]
    if (cfg.get("tls") or {}).get("enabled"):
        cmd += ["--skip-verify"]
    else:
        cmd += ["--insecure"]
    return cmd


def _env(cfg):
    env = dict(os.environ)
    if cfg.get("password"):
        env["GNMIC_PASSWORD"] = str(cfg["password"])
    return env


def _run(cfg, address, paths, logger=None, name=""):
    """Jedno wywolanie gnmic get dla 1..N sciezek -> {index: drzewo}."""
    cmd = _base_cmd(cfg, address) + ["get"]
    for path in paths:
        cmd += ["--path", TABLE_PATH + "/" + str(path).strip("/")]
    started = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=_timeout_seconds(cfg) + 120,
                          env=_env(cfg))
    lasted = time.time() - started
    if proc.returncode != 0:
        tail = (proc.stderr or "").strip().splitlines()
        message = tail[-1] if tail else "rc=%s" % proc.returncode
        raise ColumnError(message)
    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise ColumnError("nie-JSON: %s" % exc)
    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        logger.display("2v", "batch %d  kolumn %5d wpisow %6.2f MB %5.1fs [%s]"
                       % (len(paths), len(merged),
                          len(proc.stdout) / 1024.0 / 1024.0, lasted,
                          ", ".join(p.split("/")[-1] for p in paths[:3])),
                       name or None)
    return merged


def fetch_column(cfg, address, column, logger=None, name="", timeout=None):
    """Pobiera JEDNA kolumne. Zwraca {access-index: drzewo lisci}.

    Uzywana takze jako fallback, gdy batch nie przejdzie (jeden zly lisc nie
    psuje calego cyklu).
    """
    cfg = dict(cfg or {})
    if timeout:
        cfg["columns_timeout"] = timeout
    return _run(cfg, address, [column], logger, name)


def default_paths(cfg):
    """Lista sciezek wg columns_mode ('core' | 'full')."""
    mode = str((cfg or {}).get("columns_mode") or "core").lower()
    paths = list((cfg or {}).get("columns") or CORE_PATHS)
    if mode == "full":
        paths += list(EXTRA_PATHS)
    return paths


def fetch(cfg, address, logger=None, name="", workers=None, batch=None,
          with_flow=None, paths=None):
    """Pelna tabela -> lista dictow (ksztalt jak pojedynczy 'get')."""
    cfg = cfg or {}
    name = name or cfg.get("name") or "gnmi"
    workers = max(1, int(workers if workers is not None
                         else cfg.get("columns_workers") or 1))
    batch = max(1, int(batch if batch is not None
                       else cfg.get("columns_batch") or 4))
    paths = list(paths or default_paths(cfg))

    if with_flow is None:
        with_flow = str(cfg.get("columns_flow", "auto")).lower() not in (
            "0", "false", "no", "off")
    if with_flow:
        paths += list(FLOW_PATHS)

    merged, errors = {}, []

    def run_batch(chunk):
        try:
            return _run(cfg, address, chunk, logger, name), None
        except ColumnError as exc:
            # fallback: po jednej kolumnie, zeby znalezc tylko winnego
            part = {}
            for column in chunk:
                try:
                    for index, tree in fetch_column(cfg, address, column,
                                                    logger, name).items():
                        _deep_merge(part.setdefault(index, {}), [], tree)
                except ColumnError as inner:
                    errors.append("%s: %s" % (column, inner))
            return part, str(exc)

    chunks = [paths[i:i + batch] for i in range(0, len(paths), batch)]
    if workers > 1 and len(chunks) > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(run_batch, chunks))
    else:
        results = [run_batch(chunk) for chunk in chunks]

    for part, _ in results:
        for index, tree in part.items():
            _deep_merge(merged.setdefault(index, {}), [], tree)

    nodes = []
    for index in sorted(merged):
        tree = _collapse_pairs(merged[index])
        if not isinstance(tree, dict):
            continue
        tree.setdefault("access-index", index)
        nodes.append(tree)

    if logger is not None:
        logger.display("1v", "kolumny: %d userow, %d bledow (workers=%d, batch=%d)"
                       % (len(nodes), len(errors), workers, batch), name)
        for item in errors[:5]:
            logger.display("e3", "  %s" % item[:180], name)
    return nodes


# ------------------------------------------------------------------ selftest
SELFTEST = [
    {"updates": [
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=0]/access-user-basic-info/"
                 "access-user-name",
         "values": {"x": "200000223710_5nQtMN@multiplay.pl"}},
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=1]/access-user-basic-info/"
                 "access-user-name",
         "values": {"x": "300001660580_D9q47V@multiplay.pl"}},
    ]},
    {"updates": [
        {"Path": "huawei-bras-user-manage:bras-user-manage/access-tables/"
                 "access-table[access-index=0]/access-user-flow-statistic-info",
         "values": {"y": {"ip4-flw-up-st-byt-hi": 0,
                          "ip4-flw-up-st-byt-lo": 193057652}}},
    ]},
]


def selftest():
    ok = True

    def check(title, condition, detail=""):
        nonlocal ok
        if condition:
            print("[OK  ] %-30s %s" % (title, detail))
        else:
            ok = False
            print("[FAIL] %-30s %s" % (title, detail))

    merged = {}
    for payload in SELFTEST:
        _parse_payload(payload, merged)
    check("indeksy", sorted(merged) == [0, 1], str(sorted(merged)))
    tree = _collapse_pairs(merged[0])
    check("hi/lo", tree["access-user-flow-statistic-info"]["ip4-flw-up-st-byt"]
          == {"high": 0, "low": 193057652})
    from .gnmi_dialin import to_params
    tree.setdefault("access-user-basic-info", {})["access-type"] = "PPPoE"
    params = to_params(tree)
    check("name", params.get("User name") == "200000223710_5nQtMN@multiplay.pl")
    check("bytes", params.get("Up bytes number(high,low)") == 193057652)

    print("\n%s" % ("SELFTEST OK" if ok else "SELFTEST FAILED"))
    return 0 if ok else 1


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="access-table kolumnami")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=57400)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--limit", type=int, default=2)
    parser.add_argument("--paths", action="store_true")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()
    if args.paths:
        for item in CORE_PATHS:
            print("core  " + item)
        for item in EXTRA_PATHS:
            print("extra " + item)
        return 0
    if not args.probe:
        parser.print_help()
        return 2

    cfg = {"binary": "/usr/local/bin/gnmic", "username": args.user,
           "password": args.password, "encoding": "json",
           "tls": {"enabled": False}, "columns_mode": "core"}
    nodes = fetch(cfg, "%s:%s" % (args.probe, args.port), None, "probe")
    print("userow: %d" % len(nodes))
    from .gnmi_dialin import to_params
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