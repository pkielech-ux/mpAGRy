"""Odczyt access-table z NE8000 "kolumnami" (obejscie limitu rozmiaru odpowiedzi).

Klucz listy to access-index. Cala tabela nie przechodzi (DataLoss: Response too big),
wiec pobieramy pojedyncze liscie/grupy (~2-10 MB) i skladamy.

CLI:
  python3 -m application.gnmi_columns --selftest
  python3 -m application.gnmi_columns --probe 192.168.100.34 --count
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
NUMBER_RE = re.compile(r"^\s*([\d.,]+)\s*([KMGTPE]?i?B)?\s*$", re.I)

TABLE_PATH = "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table"
DEFAULT_TIMEOUT = "120s"
DEFAULT_MAX_MSG = 64 * 1024 * 1024

_UNITS = {"": 1, "b": 1, "kb": 1000, "kib": 1024, "mb": 1000 ** 2, "mib": 1024 ** 2,
          "gb": 1000 ** 3, "gib": 1024 ** 3, "tb": 1000 ** 4, "tib": 1024 ** 4,
          "pb": 1000 ** 5, "pib": 1024 ** 5}

CORE_PATHS = (
    "access-user-basic-info/access-user-name",
    "access-user-basic-info/access-ipaddress",
    "access-user-basic-info/ipv6lla-addr-prefix",
    "access-user-basic-info/ipv6-pd-addr-prefix",
    "access-user-basic-info/access-interface",
    "access-user-basic-info/access-type",
    "access-user-basic-info/access-mac-address",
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
    "access-user-aaa-info/rds-template-name",
    "access-user-aaa-info/ip4-acct-up-flw",
    "access-user-aaa-info/ip4-acct-dn-flw",
    "access-user-aaa-info/ip6-acct-up-flw",
    "access-user-aaa-info/ip6-acct-dn-flw",
)

QOS_PATHS = (
    "access-user-acl-qos-info/user-qos-inbound-info/car-cir",
    "access-user-acl-qos-info/user-qos-inbound-info/car-pir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-cir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-pir",
)

FLOW_BASES = ("ip4-flw-up-st-byt", "ip4-flw-dn-st-byt",
              "ip4-flw-up-st-pkt", "ip4-flw-dn-st-pkt",
              "ip6-flw-up-st-byt", "ip6-flw-dn-st-byt",
              "ip6-flw-up-st-pkt", "ip6-flw-dn-st-pkt")

FLOW_PATHS = tuple("access-user-flow-statistic-info/%s%s" % (b, s)
                   for b in FLOW_BASES for s in ("-hi", "-lo"))
FLOW_GROUP = "access-user-flow-statistic-info"


# ------------------------------------------------------------------ pomoc
class ColumnError(Exception):
    pass


def _as_float(value):
    """'8.5 GiB' / '1234' / 1024 / '(0,999)' -> float (bajty)."""
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("\u00a0", "")
    pair = re.fullmatch(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)", text)
    if pair:
        return float((int(pair.group(1)) << 32) + int(pair.group(2)))
    match = NUMBER_RE.match(text)
    if not match:
        digits = re.search(r"\d+", text)
        return float(digits.group()) if digits else 0.0
    number = float(match.group(1).replace(",", "."))
    return number * _UNITS.get((match.group(2) or "").lower(), 1)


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
def _base_cmd(cfg, address):
    cmd = [cfg.get("binary") or "/usr/local/bin/gnmic", "-a", address]
    if cfg.get("username"):
        cmd += ["-u", cfg["username"]]
    if cfg.get("password") and not cfg.get("password_via_env", True):
        cmd += ["-p", cfg["password"]]
    cmd += ["--encoding", str(cfg.get("encoding") or "json"),
            "--format", "json",
            "--timeout", str(cfg.get("columns_timeout") or cfg.get("timeout")
                             or DEFAULT_TIMEOUT),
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


def preflight(cfg, address, timeout=20.0):
    """capabilities - szybka diagnoza AUTH/SESJE zanim ruszymy kolumny."""
    cmd = _base_cmd(cfg, address) + ["capabilities"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, env=_env(cfg))
    except Exception as exc:
        raise ColumnError("preflight [SPAWN]: %s" % exc)
    if proc.returncode == 0:
        return True
    tail = " ".join((proc.stderr or "").strip().splitlines()[-3:])
    low = tail.lower()
    if "unauthenticated" in low:
        raise ColumnError("preflight [AUTH]: %s" % tail[:200])
    if "invalid authentication" in low:
        raise ColumnError("preflight [AUTH]: %s" % tail[:200])
    raise ColumnError("preflight [%s]: %s" % (proc.returncode, tail[:200]))


def fetch_column(cfg, address, column, logger=None, name="", timeout=None):
    """Jedno 'get' po kolumne/grupe -> {index: drzewo}."""
    path = TABLE_PATH + "/" + str(column).strip("/")
    cmd = _base_cmd(cfg, address) + ["get", "--path", path]
    raw_timeout = str(cfg.get("columns_timeout") or cfg.get("timeout") or "120")
    limit = timeout or (int(re.sub(r"[^0-9]", "", raw_timeout) or 120) + 60)
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=limit, env=_env(cfg))
    except subprocess.TimeoutExpired:
        raise ColumnError("timeout %ss" % limit)
    except Exception as exc:
        raise ColumnError("%s: %s" % (type(exc).__name__, exc))
    lasted = time.time() - started

    if proc.returncode != 0:
        tail = " ".join((proc.stderr or "").strip().splitlines()[-2:])
        raise ColumnError(tail[:200] or "rc=%s" % proc.returncode)

    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise ColumnError("nie-JSON: %s" % exc)

    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        logger.display("2v", "kolumna %-52s %6d wpisow %7.2f MB %5.1fs"
                       % (column, len(merged), len(proc.stdout) / 1048576.0, lasted),
                       name or None)
    return merged


def _merge_into(target, part):
    for index, tree in part.items():
        _deep_merge(target.setdefault(index, {}), [], tree)


def _batched(paths, size):
    size = max(1, int(size or 1))
    for index in range(0, len(paths), size):
        yield paths[index:index + size]


def fetch(cfg, address, logger=None, name="", paths=None, with_qos=True,
          with_flow=True, allow_flow_group=True, keep_empty=False,
          do_preflight=True):
    """Pelna tabela -> lista dictow (ksztalt jak pojedynczy 'get')."""
    cfg = cfg or {}
    name = name or cfg.get("name") or "gnmi"
    if do_preflight and cfg.get("preflight", True):
        preflight(cfg, address)

    paths = list(paths or cfg.get("columns") or CORE_PATHS)
    if with_qos:
        paths += list(QOS_PATHS)

    merged, errors = {}, []
    batch_size = int(cfg.get("columns_batch") or 4)
    for batch in _batched(paths, batch_size):
        column = ",".join(batch) if len(batch) > 1 else batch[0]
        try:
            _merge_into(merged, fetch_column(cfg, address, column, logger, name))
        except ColumnError as exc:
            if len(batch) > 1:
                for single in batch:
                    try:
                        _merge_into(merged, fetch_column(cfg, address, single,
                                                         logger, name))
                    except ColumnError as exc2:
                        errors.append("%s: %s" % (single, exc2))
            else:
                errors.append("%s: %s" % (batch[0], exc))

    if with_flow and allow_flow_group:
        try:
            _merge_into(merged, fetch_column(cfg, address, FLOW_GROUP, logger, name))
        except ColumnError:
            allow_flow_group = False
    if with_flow and not allow_flow_group:
        for column in FLOW_PATHS:
            try:
                _merge_into(merged, fetch_column(cfg, address, column, logger, name))
            except ColumnError as exc:
                errors.append("%s: %s" % (column, exc))

    nodes = []
    for index in sorted(merged):
        tree = _collapse_pairs(merged[index])
        if not isinstance(tree, dict):
            continue
        tree.setdefault("access-index", index)
        if not keep_empty and not (tree.get("access-user-basic-info") or {}
                                   .get("access-user-name")):
            continue
        nodes.append(tree)

    if logger is not None:
        logger.display("1v", "kolumny: %d userow, %d bledow (workers=%s, batch=%s)"
                       % (len(nodes), len(errors),
                          cfg.get("columns_workers", 1), batch_size), name)
        for item in errors[:5]:
            logger.display("e3", "  %s" % item[:180], name)
    return nodes


# ------------------------------------------------------------------ selftest
SELFTEST_PAYLOAD = [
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
         "values": {"y": {"ip4-flw-up-st-byt-hi": 0, "ip4-flw-up-st-byt-lo": 193057652,
                          "ip6-flw-dn-st-byt-hi": 1, "ip6-flw-dn-st-byt-lo": 993239559}}},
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

    tree = _collapse_pairs(merged.get(0, {}))
    tree.setdefault("access-index", 0)
    check("hi/lo zlozone",
          tree["access-user-flow-statistic-info"].get("ip4-flw-up-st-byt")
          == {"high": 0, "low": 193057652},
          str(tree["access-user-flow-statistic-info"].get("ip4-flw-up-st-byt")))
    check("_as_float GiB", _as_float("8.5 GiB") == int(8.5 * 1024 ** 3),
          str(_as_float("8.5 GiB")))
    check("_as_float int", _as_float("1234") == 1234.0)

    try:
        from .gnmi_dialin import to_params
        params = to_params(tree)
        check("to_params name",
              params.get("User name") == "200000223710_5nQtMN@multiplay.pl",
              str(params.get("User name")))
        check("to_params up bytes",
              params.get("Up bytes number(high,low)") == 193057652,
              str(params.get("Up bytes number(high,low)")))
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
    parser.add_argument("--paths", action="store_true")
    parser.add_argument("--only-name", action="store_true")
    parser.add_argument("--count", action="store_true")
    parser.add_argument("--no-flow", action="store_true")
    parser.add_argument("--no-qos", action="store_true")
    parser.add_argument("--batch", type=int, default=4)
    parser.add_argument("--workers", type=int, default=1)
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
        return 0
    if not args.probe:
        parser.print_help()
        return 2

    cfg = {"binary": "/usr/local/bin/gnmic", "username": args.user,
           "password": args.password, "password_via_env": True,
           "encoding": "json", "tls": {"enabled": False},
           "columns_timeout": args.timeout, "max_msg_size": args.max_msg_size,
           "columns_batch": args.batch, "columns_workers": args.workers,
           "preflight": True}
    address = "%s:%s" % (args.probe, args.port)

    class _Log:
        def display(self, level="i", message=None, target=None, color=None, **kwargs):
            if message is None:
                message = kwargs.get("messages", "")
            print("%s %-4s %-10s %s" % (time.strftime("%H:%M:%S"), level,
                                        target or "", message))

    paths = (["access-user-basic-info/access-user-name"] if args.only_name else None)
    started = time.time()
    try:
        nodes = fetch(cfg, address, logger=_Log(), name="probe", paths=paths,
                      with_qos=not args.no_qos, with_flow=not args.no_flow)
    except ColumnError as exc:
        print("przerwano: %s" % exc)
        return 1
    print("\nuserow: %d  |  czas: %.1fs" % (len(nodes), time.time() - started))
    if args.count:
        return 0 if nodes else 1

    from .gnmi_dialin import to_params
    for node in nodes[: args.limit]:
        params = to_params(node)
        print("\n--- %s (%s) idx=%s ---" % (params.get("User name"),
                                            params.get("User IP address"),
                                            params.get("User access index")))
        for key in sorted(params):
            if not key.startswith("raw/"):
                print("  %-34s %s" % (key, params[key]))
    return 0 if nodes else 1


if __name__ == "__main__":
    sys.exit(main())