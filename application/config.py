"""Ładowanie data/config.json (z domyślnymi wartościami i interpolacją ${ENV})."""
from __future__ import annotations

import copy
import json
import os
import re
import threading
from pathlib import Path

from .paths import DATA, resolve

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")

DEFAULTS = {
    "verbose": True,
    "sleep_time": 90,
    "compare_blocked_time": 25,
    "dry_run": False,
    "redis": {
        "host": "127.0.0.1", "port": 6379, "db": 0, "password": None,
        "prefix": "mpagr", "socket_timeout": 5, "restart_cmd": None,
    },
    "log": {
        "dir": "log", "file": "mpagr.log", "level": "INFO", "console": True,
        "colors": True, "max_bytes": 10485760, "backups": 5,
        "keep_recent": 500, "target_width": 14,
    },
    "api": {"enable": True, "host": "127.0.0.1", "port": 8088, "token": None},
    "router": {},
    "pppoe": {
        "source": "router",
        "watch_interval": None,
        "min_uptime": 300,
        "coa_min_uptime": 0,
        "action_cooldown": 600,
        "actions_via_queue": False,
        "disconnect_missing": True,
        "reconnect_on": ["pppoe_ip6", "pppoe_ip6_dp", "username"],
        "sources": ["isas", "mms", "wwnet", "test", "deny"],
        "missing_guard": {"enabled": True, "max_actions": 25, "max_ratio": 0.30},
        "queues": {"max_per_loop": 100},
        "accel": {"enabled": False, "host": "localhost", "port": 2001,
                  "binary": "/usr/bin/accel-cmd"},
    },
    "radius": {
        "secret": None,
        "dictionary": "data/dictionary",
        "timeout": 30,
        "retries": 2,
        "coa_attributes": {
            "down": "Huawei-Output-Average-Rate",
            "up": "Huawei-Input-Average-Rate",
            "unit": "Huawei-AVpair",
        },
    },
    "mysql": {},
    "pgsql": {},
}


def _expand_env(value):
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, str):
        def sub(match):
            name, default = match.group(1), match.group(2)
            return os.environ.get(name, default if default is not None else "")
        return ENV_RE.sub(sub, value)
    return value


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


class ConfigLoader:
    """Zgodne ze starym API: ConfigLoader().getConfig()."""

    def __init__(self, path=None):
        self.path = resolve(path or os.environ.get("MPAGR_CONFIG") or (DATA / "config.json"))
        self._config = None
        self._lock = threading.Lock()

    def load(self, force: bool = False) -> dict:
        with self._lock:
            if self._config is not None and not force:
                return self._config
            raw = {}
            if Path(self.path).exists():
                with open(self.path, encoding="utf-8") as handle:
                    raw = json.load(handle)
            else:
                print(f"[mpagr] brak pliku konfiguracyjnego: {self.path} - używam domyślnych")
            config = _expand_env(_merge(DEFAULTS, raw))
            config["_path"] = str(self.path)
            self._config = config
            return config

    def getConfig(self) -> dict:
        return self.load()

    def get(self, dotted: str, default=None):
        node = self.load()
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def __getitem__(self, item):
        return self.load()[item]

    def __contains__(self, item):
        return item in self.load()