"""application/gnmi_columns.py

Odczyt access-table z NE8000 "kolumnami" (obejscie limitu rozmiaru odpowiedzi).

Fakty zweryfikowane na AGR34/AGR35 (NE8000-M8):
  * klucz listy to 'access-index' (NIE 'user-index'):
        access-table[access-index=1041]                       -> pelne dane usera
        access-table/access-user-basic-info/access-user-name   -> wszyscy userzy
    (w odpowiedzi Path zawiera '[access-index=N]/...')
  * cala tabela (~19k userow x ~190 lisci) NIE przechodzi:
        DataLoss: Response message too big
    --max-msg-size tego nie zmienia (limit po stronie routera).
  * kazda "kolumna" to ~2-6 MB -> miesci sie bez problemu.

Funkcje publiczne:
  fetch_column(cfg, address, column, ...)      - jedno 'get' po jedna kolumne
  fetch_columns(cfg, address, columns, ...)    - kilka kolumn w jednym 'get'
  fetch(cfg, address, ...)                     - pelna tabela -> lista dictow
  preflight(cfg, address, ...)                 - 'gnmic capabilities' (AUTH/TLS)
  short_col(column)                            - krotka nazwa do logow

CLI:
  python3 -m application.gnmi_columns --selftest
  python3 -m application.gnmi_columns --probe 192.168.100.34 --user X --password Y --limit 2
  python3 -m application.gnmi_columns --probe 192.168.100.34 --user X --password Y --only-name --count
  python3 -m application.gnmi_columns --paths
"""
from __future__ import annotations

import argparse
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
DEFAULT_BINARY = "/usr/local/bin/gnmic"
DEFAULT_BATCH = 1

EMPTY_SET_HINTS = ("empty set returned", "notfound desc = empty set")

# --- kolumny pojedynczych lisci (kazda ~2-6 MB) -----------------------------
# Zestaw zalecany: 18 kolumn. Pelniejszy zestaw -> EXTRA_PATHS (dopisac w cfg).
CORE_PATHS = (
    "access-user-basic-info/access-user-name",
    "access-user-basic-info/access-ipaddress",
    "access-user-basic-info/ipv6lla-addr-prefix",
    "access-user-basic-info/ipv6-pd-addr-prefix",
    "access-interface",
    "access-user-basic-info/access-mac-address",
    "access-user-basic-info/access-type",
    "access-user-basic-info/usr-grp-name",
    "access-user-basic-info/nat-ipaddr",
    "access-user-basic-info/nat-start-port",
    "access-user-basic-info/nat-end-port",
    "access-user-aaa-info/acct-session-id",
    "access-user-aaa-info/acc-onlinetime",
    "access-user-aaa-info/acc-starttime",
    "access-user-aaa-info/tim-limt",
    "access-user-aaa-info/tim-remain",
)

# --- opcjonalne dodatki (wlaczac swiadomie: +1 kolumna = +pelne przejscie) --
EXTRA_PATHS = (
    "access-user-basic-info/domain-name",
    "access-user-basic-info/gate-way-addr",
    "access-user-basic-info/used-flag",
    "access-user-aaa-info/acct-state",
    "access-user-aaa-info/clng-sta-id",
    "access-user-aaa-info/ipv4-mtu",
    "access-user-aaa-info/mru",
    "access-user-aaa-info/dns-addr",
    "access-user-aaa-info/rds-template-name",
    "access-user-aaa-info/ip4-acct-up-flw",
    "access-user-aaa-info/ip4-acct-dn-flw",
    "access-user-aaa-info/ip6-acct-up-flw",
    "access-user-aaa-info/ip6-acct-dn-flw",
)

# --- QoS: CIR/PIR per kierunek ----------------------------------------------
QOS_PATHS = (
    "access-user-acl-qos-info/user-qos-inbound-info/car-cir",
    "access-user-acl-qos-info/user-qos-inbound-info/car-pir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-cir",
    "access-user-acl-qos-info/user-qos-outbound-info/sq-pir",
)

# --- liczniki: 8 par hi/lo --------------------------------------------------
FLOW_BASES = ("ip4-flw-up-st-byt", "ip4-flw-dn-st-byt",
              "ip4-flw-up-st-pkt", "ip4-flw-dn-st-pkt",
              "ip6-flw-up-st-byt", "ip6-flw-dn-st-byt",
              "ip6-flw-up-st-pkt", "ip6-flw-dn-st-pkt")

FLOW_PATHS = tuple("access-user-flow-statistic-info/%s%s" % (b, s)
                   for b in FLOW_BASES for s in ("-hi", "-lo"))

FLOW_GROUP = "access-user-flow-statistic-info"


class ColumnError(Exception):
    """Blad pojedynczej kolumny / batcha - nie przerywa calego cyklu."""


# ------------------------------------------------------------------ logi
_PREFIX_SHORT = {
    "access-user-basic-info": "basic",
    "access-user-aaa-info": "aaa",
    "access-user-acl-qos-info": "qos",
    "access-user-flow-statistic-info": "flow",
}


def short_col(col):
    """'access-user-basic-info/access-user-name' -> 'basic/access-user-name'."""
    parts = [p for p in str(col or "").strip("/").split("/") if p]
    if not parts:
        return "-"
    if len(parts) == 1:
        return _PREFIX_SHORT.get(parts[0], parts[0])
    head = _PREFIX_SHORT.get(parts[0],
                             parts[0].replace("access-user-", ""))
    tail = parts[-1]
    if len(parts) > 2:
        mid = (parts[-2].replace("user-qos-", "")
               .replace("qos-", "").replace("-info", ""))
        tail = "%s/%s" % (mid, tail)
    return "%s/%s" % (head, tail)


def _diagnose(text):
    """Krotki, konkretny powod bledu zamiast surowego stderr gnmic."""
    text = str(text or "").strip()
    low = text.lower()
    if "unauthenticated" in low:
        return ("AUTH: zle haslo / limit sesji gRPC / lockout AAA [%s]"
                % text[:160])
    if "too big" in low or "data loss" in low:
        return ("SIZE: odpowiedz za duza - zmniejsz columns_batch [%s]"
                % text[:160])
    if "deadline exceeded" in low:
        return "TIMEOUT: podnies columns_timeout [%s]" % text[:160]
    if "invalidargument" in low or "argument 'path" in low:
        return "PATH: sprawdz nazwe liscia [%s]" % text[:160]
    if "refused" in low or "no route" in low:
        return "NET: brak polaczenia z gNMI [%s]" % text[:160]
    tail = text.splitlines()[-1] if text else "brak opisu"
    return tail[:200]


# ------------------------------------------------------------------ argumenty
def _binary(cfg):
    return str(cfg.get("binary") or DEFAULT_BINARY)


def _timeout_seconds(cfg):
    text = str(cfg.get("columns_timeout") or cfg.get("timeout")
               or DEFAULT_TIMEOUT)
    match = re.match(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|m|h)?\s*$", text, re.I)
    if not match:
        return 120
    value = float(match.group(1))
    unit = (match.group(2) or "s").lower()
    return int(value * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit])


def _base_cmd(cfg, address):
    cmd = [_binary(cfg), "-a", address]
    if cfg.get("username"):
        cmd += ["-u", str(cfg["username"])]
    if cfg.get("password") and not cfg.get("password_via_env", True):
        cmd += ["-p", str(cfg["password"])]
    cmd += ["--encoding", str(cfg.get("encoding") or "json"),
            "--format", "json",
            "--timeout", "%ds" % _timeout_seconds(cfg),
            "--max-msg-size", str(int(cfg.get("max_msg_size")
                                      or DEFAULT_MAX_MSG))]
    tls = cfg.get("tls") or {}
    if tls.get("enabled"):
        if tls.get("skip_verify", True):
            cmd += ["--skip-verify"]
    else:
        cmd += ["--insecure"]
    return cmd


def _env(cfg):
    env = dict(os.environ)
    if cfg.get("password"):
        env["GNMIC_PASSWORD"] = str(cfg["password"])
    return env


# ------------------------------------------------------------------ parsowanie
def _deep_merge(target, keys, source):
    """Wklada 'source' pod sciezke 'keys' w 'target' (bez nadpisywania konfliktow)."""
    if not keys:
        if isinstance(source, dict):
            for key, value in source.items():
                name = MODULE_RE.sub("", str(key))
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
                name = MODULE_RE.sub("", str(key))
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
    """{access-index: {drzewo lisci}} z odpowiedzi gnmic (get, --format json)."""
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


def _merge_into(target, part):
    for index, tree in (part or {}).items():
        _deep_merge(target.setdefault(index, {}), [], tree)


# ------------------------------------------------------------------ jedna kolumna
def fetch_column(cfg, address, column, logger=None, name="", timeout=None):
    """Jedno 'get' po JEDNA kolumne -> {access-index: drzewo lisci}.

    Zwraca {} (bez wyjatku) gdy router odpowie "Empty set returned" - to
    normalne dla lisci, ktorych zaden user nie ma ustawionych.

    Raises:
        ColumnError - z czytelnym powodem (AUTH / SIZE / TIMEOUT / PATH).
    """
    cfg = cfg or {}
    column = str(column or "").strip().strip("/")
    if not column:
        return {}

    path = TABLE_PATH + "/" + column
    limit = _timeout_seconds(cfg)
    cmd = _base_cmd(cfg, address) + ["get", "--path", path]

    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=limit + 60, env=_env(cfg))
    except subprocess.TimeoutExpired:
        raise ColumnError("%s: subprocess timeout (%ds)"
                          % (short_col(column), limit + 60))
    except OSError as exc:
        raise ColumnError("%s: %s" % (short_col(column), exc))

    lasted = time.time() - started
    raw_out = proc.stdout or ""
    raw_err = (proc.stderr or "").strip()

    if proc.returncode != 0:
        low = (raw_err or raw_out).lower()
        if any(hint in low for hint in EMPTY_SET_HINTS):
            if logger is not None:
                logger.display("2v", "gNMI 1 [%-44s] pusto (Empty set) %5.1fs"
                               % (short_col(column), lasted), name or None)
            return {}
        raise ColumnError("%s: %s" % (short_col(column),
                                      _diagnose(raw_err or raw_out)))

    try:
        payload = json.loads(raw_out)
    except ValueError as exc:
        raise ColumnError("%s: nie-JSON (%s) %s"
                          % (short_col(column), exc, raw_out[:120]))

    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        logger.display("2v", "gNMI 1 [%-44s] %5d wpisow %6.2f MB %5.1fs"
                       % (short_col(column), len(merged),
                          len(raw_out) / 1024.0 / 1024.0, lasted), name or None)
    return merged


# ------------------------------------------------------------------ kilka kolumn
def fetch_columns(cfg, address, columns, logger=None, name="", timeout=None):
    """Kilka kolumn w JEDNYM 'get' -> {access-index: drzewo}.

    Mniej sesji gRPC/TLS i mniej narzutu na router. Jesli router odrzuci
    batch (za duza odpowiedz), wywolujacy (fetch) spada na pojedyncze kolumny.
    """
    cfg = cfg or {}
    columns = [str(c).strip().strip("/") for c in (columns or [])
               if str(c).strip()]
    if not columns:
        return {}
    if len(columns) == 1:
        return fetch_column(cfg, address, columns[0], logger, name, timeout)

    limit = _timeout_seconds(cfg)
    cmd = _base_cmd(cfg, address) + ["get"]
    for column in columns:
        cmd += ["--path", TABLE_PATH + "/" + column]

    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=limit + 60, env=_env(cfg))
    except subprocess.TimeoutExpired:
        raise ColumnError("batch %d: subprocess timeout (%ds)"
                          % (len(columns), limit + 60))
    except OSError as exc:
        raise ColumnError("batch %d: %s" % (len(columns), exc))

    lasted = time.time() - started
    raw_out = proc.stdout or ""
    raw_err = (proc.stderr or "").strip()

    if proc.returncode != 0:
        low = (raw_err or raw_out).lower()
        if any(hint in low for hint in EMPTY_SET_HINTS):
            return {}
        raise ColumnError("batch %d: %s" % (len(columns),
                                            _diagnose(raw_err or raw_out)))

    try:
        payload = json.loads(raw_out)
    except ValueError as exc:
        raise ColumnError("batch %d: nie-JSON (%s)" % (len(columns), exc))

    merged = {}
    _parse_payload(payload, merged)
    if logger is not None:
        names = ", ".join(short_col(c) for c in columns)
        logger.display("2v", "gNMI %d [%-62s] %5d wpisow %6.2f MB %5.1fs"
                       % (len(columns), names, len(merged),
                          len(raw_out) / 1024.0 / 1024.0, lasted), name or None)
    return merged


# ------------------------------------------------------------------ preflight
def preflight(cfg, address, logger=None, name=""):
    """'gnmic capabilities' - szybka diagnoza AUTH/TLS przed odczytem."""
    cfg = cfg or {}
    cmd = [_binary(cfg), "-a", address]
    if cfg.get("username"):
        cmd += ["-u", str(cfg["username"])]
    if cfg.get("password") and not cfg.get("password_via_env", True):
        cmd += ["-p", str(cfg["password"])]
    tls = cfg.get("tls") or {}
    cmd += ["--skip-verify"] if tls.get("enabled") else ["--insecure"]
    cmd += ["--timeout", "15s", "capabilities"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=30, env=_env(cfg))
    except (OSError, subprocess.TimeoutExpired) as exc:
        message = "capabilities: %s" % exc
        if logger is not None:
            logger.display("e2", "gNMI preflight: %s" % message, name or None)
        return False, message

    out = (proc.stdout or "") + (proc.stderr or "")
    low = out.lower()
    if proc.returncode == 0 and ("supported models" in low or "version:" in low):
        if logger is not None:
            logger.display("2v", "gNMI preflight: capabilities OK", name or None)
        return True, "ok"

    message = _diagnose(out)
    if logger is not None:
        logger.display("e2", "gNMI preflight: %s" % message, name or None)
    return False, message


# ------------------------------------------------------------------ cala tabela
def fetch(cfg, address, logger=None, name="", paths=None,
          with_qos=True, with_flow=True, allow_flow_group=True,
          keep_empty=False, batch_size=None, cycle=0):
    """Pelna tabela -> lista dictow (ksztalt jak pojedynczy 'get').

    batch_size  - ile kolumn pakowac w jedno zapytanie (1 = pojedynczo)
    cycle       - numer cyklu (steruje columns_flow_every / columns_qos_every)
    """
    cfg = cfg or {}
    name = name or cfg.get("name") or "gnmi"

    paths = list(paths or cfg.get("columns") or CORE_PATHS)
    batch_size = max(1, int(batch_size or cfg.get("columns_batch")
                            or DEFAULT_BATCH))
    cycle = max(0, int(cycle or 0))

    qos_every = max(1, int(cfg.get("columns_qos_every", 1) or 1))
    if with_qos and (cycle % qos_every == 0):
        paths += list(QOS_PATHS)

    if cfg.get("preflight"):
        preflight(cfg, address, logger, name)

    merged, errors = {}, []

    # --- kolumny podstawowe (z batchem i fallbackiem na pojedyncze)
    if batch_size > 1:
        for offset in range(0, len(paths), batch_size):
            chunk = paths[offset:offset + batch_size]
            try:
                _merge_into(merged, fetch_columns(cfg, address, chunk,
                                                  logger, name))
                continue
            except ColumnError as exc:
                if logger is not None:
                    logger.display("e3", "batch %d kolumn nie przeszedl (%s) "
                                         "-> pojedynczo" % (len(chunk), exc),
                                   name or None)
            for column in chunk:
                try:
                    _merge_into(merged, fetch_column(cfg, address, column,
                                                     logger, name))
                except ColumnError as exc:
                    errors.append(str(exc))
    else:
        for column in paths:
            try:
                _merge_into(merged, fetch_column(cfg, address, column,
                                                 logger, name))
            except ColumnError as exc:
                errors.append(str(exc))

    # --- liczniki (najciezsza czesc: ~10 MB) z kadencja
    flow_every = max(1, int(cfg.get("columns_flow_every", 1) or 1))
    do_flow = with_flow and (cycle % flow_every == 0)
    if do_flow and allow_flow_group:
        try:
            _merge_into(merged, fetch_column(cfg, address, FLOW_GROUP,
                                             logger, name))
        except ColumnError as exc:
            if logger is not None:
                logger.display("e3", "grupa %s nie przeszla (%s) -> 16 lisci"
                               % (FLOW_GROUP, exc), name or None)
            allow_flow_group = False
    if do_flow and not allow_flow_group:
        for column in FLOW_PATHS:
            try:
                _merge_into(merged, fetch_column(cfg, address, column,
                                                 logger, name))
            except ColumnError as exc:
                errors.append(str(exc))

    # --- zloz hi/lo i dodaj access-index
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
        logger.display("1v", "gNMI cycle: %d userow, %d bledow "
                             "(batch=%s, flow_every=%s, qos_every=%s)"
                       % (len(nodes), len(errors), batch_size,
                          flow_every, qos_every), name or None)
        for item in errors[:5]:
            logger.display("e3", "  %s" % item[:180], name or None)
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

    # 1. short_col
    check("short_col basic",
          short_col("access-user-basic-info/access-user-name")
          == "basic/access-user-name",
          short_col("access-user-basic-info/access-user-name"))
    check("short_col qos",
          short_col("access-user-acl-qos-info/user-qos-inbound-info/car-cir")
          == "qos/inbound/car-cir",
          short_col("access-user-acl-qos-info/user-qos-inbound-info/car-cir"))
    check("short_col flow group",
          short_col("access-user-flow-statistic-info") == "flow",
          short_col("access-user-flow-statistic-info"))

    # 2. parsowanie
    merged = {}
    for payload in SELFTEST_PAYLOAD:
        _parse_payload(payload, merged)

    check("indeksy", sorted(merged) == [0, 1], str(sorted(merged)))

    tree0 = _collapse_pairs(merged.get(0, {}))
    tree0.setdefault("access-index", 0)
    flow = tree0.get("access-user-flow-statistic-info") or {}
    check("hi/lo zlozone",
          flow.get("ip4-flw-up-st-byt") == {"high": 0, "low": 193057652},
          str(flow.get("ip4-flw-up-st-byt")))

    # 3. integracja z to_params / build_clients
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
class _Log:
    def display(self, level="i", message=None, target=None, color=None,
                **kwargs):
        if message is None:
            message = kwargs.get("messages", "")
        print("%s %-4s %-10s %s" % (time.strftime("%H:%M:%S"), level,
                                    target or "", message))


def main(argv=None):
    parser = argparse.ArgumentParser(description="access-table kolumnami")
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--probe")
    parser.add_argument("--port", type=int, default=57400)
    parser.add_argument("--user")
    parser.add_argument("--password")
    parser.add_argument("--timeout", default=DEFAULT_TIMEOUT)
    parser.add_argument("--max-msg-size", type=int, default=DEFAULT_MAX_MSG)
    parser.add_argument("--batch", type=int, default=DEFAULT_BATCH)
    parser.add_argument("--cycle", type=int, default=0,
                        help="numer cyklu (0 = pobierz flow i qos)")
    parser.add_argument("--limit", type=int, default=2)
    parser.add_argument("--paths", action="store_true",
                        help="wypisz liste pobieranych kolumn")
    parser.add_argument("--only-name", action="store_true",
                        help="pobierz TYLKO kolumne access-user-name")
    parser.add_argument("--count", action="store_true",
                        help="policz userow (bez wypisywania pol)")
    parser.add_argument("--preflight", action="store_true",
                        help="najpierw gnmic capabilities")
    parser.add_argument("--no-flow", action="store_true")
    parser.add_argument("--no-qos", action="store_true")
    args = parser.parse_args(argv)

    if args.selftest:
        return selftest()

    if args.paths:
        print("CORE_PATHS (%d):" % len(CORE_PATHS))
        for item in CORE_PATHS:
            print("  " + item)
        print("\nEXTRA_PATHS (%d) - opcjonalne:" % len(EXTRA_PATHS))
        for item in EXTRA_PATHS:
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

    cfg = {
        "binary": DEFAULT_BINARY,
        "username": args.user,
        "password": args.password,
        "password_via_env": True,
        "encoding": "json",
        "tls": {"enabled": False},
        "columns_timeout": args.timeout,
        "max_msg_size": args.max_msg_size,
        "columns_batch": args.batch,
        "columns_flow_every": 1,
        "columns_qos_every": 1,
        "preflight": bool(args.preflight),
    }
    address = "%s:%s" % (args.probe, args.port)

    paths = ["access-user-basic-info/access-user-name"] if args.only_name else None
    started = time.time()
    nodes = fetch(cfg, address, logger=_Log(), name="probe", paths=paths,
                  with_qos=not args.no_qos, with_flow=not args.no_flow,
                  batch_size=args.batch, cycle=args.cycle)
    lasted = time.time() - started

    print("\nuserow: %d  |  czas: %.1fs" % (len(nodes), lasted))
    if args.count:
        return 0 if nodes else 1

    from .gnmi_dialin import to_params
    for node in nodes[: args.limit]:
        params = to_params(node)
        print("\n--- %s (%s) idx=%s ---"
              % (params.get("User name"), params.get("User IP address"),
                 params.get("Access index") or params.get("User access index")))
        for key in sorted(params):
            if not key.startswith("raw/"):
                print("  %-34s %s" % (key, params[key]))
    return 0 if nodes else 1


if __name__ == "__main__":
    sys.exit(main())