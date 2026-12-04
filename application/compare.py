"""Porównanie stanu routera z bazą: DeepDiff/reguły -> COA / Disconnect / raport.

Zasady:
  * band zmienia się > band_epsilon (domyślnie 3%) => CoA
  * zmiana IPv4/IPv6/PD/login => Disconnect (tylko wartości użyteczne)
  * brak IPv6/PD (None, ::/0, Released) NIE jest powodem rozłączenia
  * odblokowany klient dostaje CoA, nadal zablokowany - nie
  * po udanej akcji jej sygnatura nie jest wykonywana ponownie,
    dopóki nie zmieni się jej wejściowa zawartość.
"""
from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass, field

from .client import clean_ip4, norm_prefix
from .logger import Logger


@dataclass
class Action:
    kind: str
    username: str
    ip: str
    router: str | None = None
    reason: str = ""
    down: int | None = None
    up: int | None = None
    session_id: str | None = None
    old: dict = field(default_factory=dict)
    new: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)

    def to_dict(self):
        return {
            "kind": self.kind, "username": self.username, "ip": self.ip,
            "router": self.router, "reason": self.reason,
            "down": self.down, "up": self.up, "session_id": self.session_id,
        }

    def __repr__(self):
        return "<Action %s %s@%s (%s)>" % (self.kind, self.username,
                                           self.ip, self.reason)


class Diff:
    def __init__(self):
        self.actions: list[Action] = []
        self.changed: list[dict] = []
        self.ignored: list[dict] = []
        self.missing: list[dict] = []
        self.orphaned: list[dict] = []
        self.blocked_reason: str | None = None
        self.reported_orphans: list = []
        self.orphan_policy = "report"

    def add(self, action):
        signature = (
            action.kind, str(action.router or "").lower(),
            str(action.ip or "").lower(), str(action.username or "").lower(),
            action.down, action.up, str(action.reason or ""),
        )
        for existing in self.actions:
            current = (
                existing.kind, str(existing.router or "").lower(),
                str(existing.ip or "").lower(),
                str(existing.username or "").lower(),
                existing.down, existing.up, str(existing.reason or ""),
            )
            if current == signature:
                return False
        self.actions.append(action)
        return True

    def to_dict(self):
        return {
            "ts": time.time(), "orphan_policy": self.orphan_policy,
            "actions": [action.to_dict() for action in self.actions],
            "changed": self.changed[:200], "ignored": self.ignored[:200],
            "missing_count": len(self.missing),
            "orphaned_count": len(self.orphaned),
            "reported_orphans": len(self.reported_orphans),
            "blocked_reason": self.blocked_reason,
        }

    def summary(self):
        coa = sum(1 for action in self.actions if action.kind == "coa")
        disconnect = sum(1 for action in self.actions if action.kind == "disconnect")
        return ("coa=%s disconnect=%s ignored=%s missing_db=%s orphaned=%s%s" % (
            coa, disconnect, len(self.ignored), len(self.missing),
            len(self.orphaned),
            " BLOCKED:" + self.blocked_reason if self.blocked_reason else ""))


class Comparator:
    def __init__(self, config: dict, logger=None):
        self.config = config or {}
        self.logger = logger or Logger()
        cfg = (self.config.get("pppoe") or {})
        self.reconnect_on = set(cfg.get(
            "reconnect_on", ["pppoe_ip6", "pppoe_ip6_dp", "username"]))
        policy = str(cfg.get("orphan_policy") or
                     ("terminate" if cfg.get("disconnect_missing", False)
                      else "report")).lower()
        self.orphan_policy = policy if policy in ("report", "terminate", "ignore") \
            else "report"
        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))
        self.min_uptime = int(cfg.get("min_uptime", 300))
        self.band_epsilon = float(cfg.get("band_epsilon",
                                          cfg.get("band_tolerance", 0.03)))
        self.dedupe_successful_actions = bool(cfg.get(
            "dedupe_successful_actions", True))
        self._done = set()
        guard = cfg.get("missing_guard", {}) or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

    # -------------------------------------------------------------- sygnatura
    @staticmethod
    def _signature(action):
        return (
            action.kind, str(action.router or "").lower(),
            str(action.ip or "").lower(), str(action.username or "").lower(),
            action.down, action.up, str(action.reason or ""),
        )

    def mark_executed(self, results):
        """Zapamiętuje TYLKO akcje zakończone sukcesem."""
        for record in results or []:
            if str((record or {}).get("status") or "") not in ("ok", "done"):
                continue
            action = Action(
                kind=record.get("kind") or record.get("action") or "disconnect",
                username=record.get("username") or record.get("login") or "",
                ip=record.get("ip") or "",
                router=record.get("router"),
                reason=record.get("reason") or "",
                down=record.get("down"),
                up=record.get("up"),
                session_id=record.get("session_id"),
            )
            self._done.add(self._signature(action))

    def _add(self, diff, action):
        signature = self._signature(action)
        if self.dedupe_successful_actions and signature in self._done:
            diff.ignored.append({
                "ip": action.ip, "username": action.username,
                "fields": ["dedup: akcja juz wykonana"],
                "reason": "dedup: ta sama zmiana byla juz wykonana",
            })
            return False
        return diff.add(action)

    # -------------------------------------------------------------- normalizacja
    @staticmethod
    def _norm_band(value):
        if value in (None, ""):
            return None
        try:
            down, up = str(value).strip().split("/", 1)
            return "%s/%s" % (int(float(down)), int(float(up)))
        except (ValueError, TypeError):
            return str(value).strip()

    def _comparable(self, client):
        return {
            "username": str(getattr(client, "username", "") or "").strip().lower(),
            "pppoe_ip": clean_ip4(getattr(client, "pppoe_ip", None)),
            "pppoe_ip6": norm_prefix(getattr(client, "pppoe_ip6", None)),
            "pppoe_ip6_dp": norm_prefix(getattr(client, "pppoe_ip6_dp", None)),
            "band": self._norm_band(getattr(client, "band", None)),
        }

    def _canonical_clients(self, clients):
        result = {}
        for key, client in (clients or {}).items():
            ip = clean_ip4(getattr(client, "pppoe_ip", None) or key)
            result[ip or str(key)] = client
        return result

    @staticmethod
    def _band_delta(old, new):
        if old in (None, "") or new in (None, ""):
            return 1.0
        try:
            old_down, old_up = (float(x) for x in str(old).split("/", 1))
            new_down, new_up = (float(x) for x in str(new).split("/", 1))
        except (ValueError, TypeError):
            return 1.0

        def delta(a, b):
            if a == b:
                return 0.0
            if a == 0 or b == 0:
                return 1.0
            return abs(a - b) / max(abs(a), abs(b), 1.0)

        return max(delta(old_down, new_down), delta(old_up, new_up))

    # -------------------------------------------------------------- główna logika
    def compare(self, actual, desired, allow_missing=True):
        diff = Diff()
        diff.orphan_policy = self.orphan_policy
        actual = self._canonical_clients(actual)
        desired = self._canonical_clients(desired)

        actual_keys, desired_keys = set(actual), set(desired)
        common = actual_keys & desired_keys
        actual_left = actual_keys - desired_keys
        desired_left = desired_keys - actual_keys

        def login_index(clients):
            index = {}
            for ip, client in clients.items():
                login = str(getattr(client, "username", "") or "").strip().lower()
                if login:
                    index.setdefault(login, []).append(ip)
            return index

        actual_logins, desired_logins = login_index(actual), login_index(desired)
        paired = []
        for login in sorted(set(actual_logins) & set(desired_logins)):
            old_ips, new_ips = actual_logins[login], desired_logins[login]
            if len(old_ips) != 1 or len(new_ips) != 1:
                continue
            old_ip, new_ip = old_ips[0], new_ips[0]
            if old_ip != new_ip and old_ip in actual_left and new_ip in desired_left:
                paired.append((old_ip, actual[old_ip], desired[new_ip]))
                actual_left.remove(old_ip)
                desired_left.remove(new_ip)

        for ip in sorted(common):
            self._compare_pair(ip, actual[ip], desired[ip], diff)
        for old_ip, old_client, new_client in paired:
            self._compare_pair(old_ip, old_client, new_client, diff)

        orphaned = sorted(actual_left)
        diff.orphaned = [{
            "ip": ip,
            "username": getattr(actual[ip], "username", ""),
            "router": getattr(actual[ip], "router", None),
        } for ip in orphaned]

        if orphaned:
            if not allow_missing:
                diff.blocked_reason = (
                    "niepełne dane (padło źródło/router) - pomijam akcje dla sierot")
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
            elif self.orphan_policy == "terminate":
                too_many = len(orphaned) > self.guard_max
                too_large_ratio = len(orphaned) > self.guard_ratio * max(1, len(actual))
                if self.guard_enabled and (too_many or too_large_ratio):
                    diff.blocked_reason = "guard: %s sierot z %s sesji" % (
                        len(orphaned), len(actual))
                    self.logger.display("e1", diff.blocked_reason, "COMPARE")
                else:
                    for ip in orphaned:
                        client = actual[ip]
                        self._add(diff, Action(
                            "disconnect", getattr(client, "username", ""), ip,
                            getattr(client, "router", None),
                            "sesja nie występuje w źródłach DB",
                            session_id=getattr(client, "session_id", None)))

        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({
                "ip": ip,
                "username": getattr(client, "username", ""),
                "src": getattr(client, "src", None),
            })

        disconnected = {action.ip for action in diff.actions
                        if action.kind == "disconnect"}
        diff.actions = [action for action in diff.actions
                        if not (action.kind == "coa" and action.ip in disconnected)]
        return diff

    def _compare_pair(self, ip, old, new, diff):
        left, right = self._comparable(old), self._comparable(new)
        if left["band"] is None or right["band"] is None:
            left.pop("band", None)
            right.pop("band", None)

        fields = [field for field in left
                  if field in right and left[field] != right[field]]
        if not fields:
            return

        item = {"ip": ip, "username": getattr(new, "username", ""),
                "fields": sorted(fields)}
        diff.changed.append(item)

        # Zmiana adresu/loginu tylko gdy obie strony mają wartość użyteczną.
        for field in ("pppoe_ip", "pppoe_ip6", "pppoe_ip6_dp", "username"):
            if field not in fields:
                continue
            if field != "pppoe_ip" and field not in self.reconnect_on:
                continue
            if field != "pppoe_ip" and not (left[field] and right[field]):
                self.logger.display(
                    "2v", "pomijam %s dla %s (brak po jednej stronie)"
                    % (field, ip), "COMPARE")
                continue

            try:
                uptime = int(getattr(old, "uptime", 0) or 0)
            except (TypeError, ValueError):
                uptime = 0
            if uptime and uptime < self.min_uptime:
                diff.ignored.append({
                    **item,
                    "reason": "young session (%ss < %ss)" % (uptime, self.min_uptime),
                })
                return

            self._add(diff, Action(
                "disconnect", getattr(new, "username", ""), ip,
                getattr(old, "router", None), "zmiana %s" % field,
                old=left, new=right,
                session_id=getattr(old, "session_id", None)))
            return

        if "band" not in fields:
            return

        delta = self._band_delta(left["band"], right["band"])
        if delta <= self.band_epsilon:
            diff.ignored.append({
                **item,
                "reason": "band delta %.2f%% <= %.2f%%"
                          % (delta * 100, self.band_epsilon * 100),
            })
            return

        # Blokada nadal trwa - nie wysyłamy zmiany prędkości.
        if getattr(new, "started", None) is False or right["band"] == "64/64":
            diff.ignored.append({
                **item,
                "reason": "klient zablokowany; pomijam zmianę prędkości",
            })
            return

        try:
            down, up = (int(value) for value in str(new.band).split("/", 1))
        except (TypeError, ValueError):
            diff.ignored.append({**item, "reason": "brak poprawnych wartości band"})
            return

        try:
            uptime = int(getattr(old, "uptime", 0) or 0)
        except (TypeError, ValueError):
            uptime = 0
        if self.coa_min_uptime and uptime and uptime < self.coa_min_uptime:
            diff.ignored.append({**item, "reason": "young session (%ss)" % uptime})
            return

        self._add(diff, Action(
            "coa", getattr(new, "username", ""), ip,
            getattr(old, "router", None),
            "band %s -> %s" % (getattr(old, "band", None),
                               getattr(new, "band", None)),
            down=down, up=up,
            old={"band": getattr(old, "band", None)},
            new={"band": getattr(new, "band", None)},
            session_id=getattr(old, "session_id", None)))