"""Odczyt access-table z NE8000 kolumnami (bez limitu wielkości odpowiedzi)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time

PATH_IDX_RE = re.compile(r"\[access-index=(\d+)\](?:/(.*))?$")
MODULE_RE = re.compile(r"^[a-z0-9-]+:(?=[A-Za-z])")

TABLE_PATH = (
    "/huawei-bras-user-manage:bras-user-manage/access-tables/access-table"
)
DEFAULT_TIMEOUT = "120s"
DEFAULT_MAX_MSG = 64 * 1024 * 1024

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
    "access-user-aaa-info/rds-template-name",
)

QOS_PATHS = (
    "access-user-acl-qos-info/user-qos-inbound-info/car-cir",
    "access-user-acl-qos-info/user-qos-inbound-info/car-pir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-cir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-pir",
)

FLOW_BASES = (
    "ip4-flw-up-st-byt", "ip4-flw-dn-st-byt",
    "ip4-flw-up-st-pkt", "ip4-flw-dn-st-pkt",
    "ip6-flw-up-st-byt", "ip6-flw-dn-st-byt",
    "ip6-flw-up-st-pkt", "ip6-flw-dn-st-pkt",
)
FLOW_PATHS = tuple(
    "access-user-flow-statistic-info/%s%s" % (base, suffix)
    for base in FLOW_BASES for suffix in ("-hi", "-lo")
)
FLOW_GROUP = "access-user-flow-statistic-info"


class ColumnError(Exception):
    pass


def _set_nested(target, keys, value):
    node = target
    for key in keys[:-1]:
        node = node.setdefault(key, {})
        if not isinstance(node, dict):
            raise ValueError("Niejednolita struktura: %s" % "/".join(keys))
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
    bucket = target.get(head)
    if not isinstance(bucket, dict):
        bucket = {}
        target[head] = bucket
    if len(keys) == 1:
        if isinstance(source, dict):
            for key, value in source.items():
                name = MODULE_RE.sub("", key)
                if isinstance(value, dict):
                    _deep_merge(bucket, [name], value)
                else:
                    bucket[name] = value
        else:
            target[head] = source
        return
    _deep_merge(bucket, keys[1:], source)


def _parse_payload(payload, merged):
    objects = payload if isinstance(payload, list) else [payload]
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        updates = obj.get("updates") or obj.get("update") or []
        if not isinstance(updates, list):
            updates = [updates]
        for update in updates:
            if not isinstance(update, dict):
                continue
            path = str(update.get("Path") or update.get("path") or "")
            match = PATH_IDX_RE.search(path)
            if not match:
                continue
            index = int(match.group(1))
            suffix = (match.group(2) or "").strip("/")
            keys = [key for key in suffix.split("/") if key]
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


def _base_cmd(cfg, address):
    cmd = [
        cfg.get("binary") or "/usr/local/bin/gnmic",
        "-a", address,
    ]
    if cfg.get("username"):
        cmd += ["-u", cfg["username"]]
    if cfg.get("password") and not cfg.get("password_via_env", True):
        cmd += ["-p", cfg["password"]]
    cmd += [
        "--encoding", str(cfg.get("encoding") or "json"),
        "--format", "json",
        "--timeout", str(cfg.get("columns_timeout") or DEFAULT_TIMEOUT),
        "--max-msg-size", str(int(cfg.get("max_msg_size") or DEFAULT_MAX_MSG)),
    ]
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


def fetch_column(cfg, address, column, logger=None, name=""):
    """Jedna kolumna/grupa -> {access-index: drzewo pól}."""
    path = TABLE_PATH + "/" + column.strip("/")
    cmd = _base_cmd(cfg, address) + ["get", "--path", path]
    started = time.time()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=int(cfg.get("subprocess_timeout", 240)),
            env=_env(cfg),
        )
    except subprocess.TimeoutExpired as exc:
        raise ColumnError("timeout %ss: %s" % (column, exc))
    except OSError as exc:
        raise ColumnError("%s: %s" % (column, exc))

    lasted = time.time() - started
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = tail[-1] if tail else "rc=%s" % proc.returncode
        if logger is not None:
            logger.display(
                "e3",
                "kolumna %s: %s (%.1fs)" % (column, detail[:200], lasted),
                name or None,
            )
        raise ColumnError(detail)

    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise ColumnError("%s: nie-JSON: %s" % (column, exc))

    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        logger.display(
            "2v",
            "kolumna %-56s %6d wpisow %6.2f MB %5.1fs"
            % (column, len(merged), len(proc.stdout) / 1048576.0, lasted),
            name or None,
        )
    return merged


def _merge_into(target, part):
    for index, tree in part.items():
        _deep_merge(target.setdefault(index, {}), [], tree)


def preflight(cfg, address, logger=None, name=""):
    cmd = _base_cmd(cfg, address) + ["capabilities"]
    proc = subprocess.run(cmd, capture_output=True, text=True,
                          timeout=int(cfg.get("preflight_timeout", 20)),
                          env=_env(cfg))
    text = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        detail = text.strip().splitlines()
        message = detail[-1] if detail else "preflight failed"
        if logger is not None:
            logger.display("e2", "preflight: %s" % message[:220], name or None)
        raise ColumnError(message)
    if logger is not None:
        logger.display("2v", "gNMI preflight: capabilities OK", name or None)


def fetch(cfg, address, logger=None, name="", paths=None,
          with_qos=True, with_flow=True, allow_flow_group=True,
          keep_empty=False):
    """Pełna tabela jako lista rekordów zgodnych z gnmi_dialin.to_params()."""
    cfg = cfg or {}
    name = name or cfg.get("name") or "gnmi"
    paths = list(paths or cfg.get("columns") or CORE_PATHS)
    if with_qos:
        paths += list(QOS_PATHS)

    if cfg.get("preflight", True):
        preflight(cfg, address, logger, name)

    merged, errors = {}, []

    for column in paths:
        try:
            _merge_into(merged, fetch_column(cfg, address, column,
                                             logger, name))
        except ColumnError as exc:
            errors.append("%s: %s" % (column, exc))

    if with_flow and allow_flow_group:
        try:
            _merge_into(merged, fetch_column(cfg, address, FLOW_GROUP,
                                             logger, name))
        except ColumnError:
            allow_flow_group = False
    if with_flow and not allow_flow_group:
        for column in FLOW_PATHS:
            try:
                _merge_into(merged, fetch_column(cfg, address, column,
                                                 logger, name))
            except ColumnError as exc:
                errors.append("%s: %s" % (column, exc))

    nodes = []
    for index in sorted(merged):
        tree = _collapse_pairs(merged[index])
        if not isinstance(tree, dict):
            continue
        tree.setdefault("access-index", index)
        if not keep_empty:
            basic = tree.get("access-user-basic-info") or {}
            if not basic.get("access-user-name"):
                continue
        nodes.append(tree)

    if logger is not None:
        logger.display(
            "1v",
            "kolumny: %d userow, %d bledow (workers=%s, batch=%s)"
            % (len(nodes), len(errors),
               cfg.get("columns_workers", 1), cfg.get("columns_batch", 4)),
            name,
        )
        for item in errors[:5]:
            logger.display("e3", "  %s" % item[:200], name)
    return nodes