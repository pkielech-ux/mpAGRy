"""Serce systemu: DeepDiff -> decyzja COA / Disconnect / ignoruj.

A) zmiana prędkości            -> CoA-Request
B) zmiana IPv4/IPv6/IPv6-PD    -> Disconnect-Request
C) pozostałe zmiany            -> ignorowane (logowane w verbose)
   sesja na routerze bez odpowiednika w źródłach DB -> Disconnect (z guardem)
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

from .logger import Logger

FIELD_RE = re.compile(r"root\['([^']+)'\]")

# Pola, których nie porównujemy (zmienne z natury lub pochodzące tylko z jednej strony)
VOLATILE = {
    "client_id", "iface", "mac", "state", "description",
    "rx_bytes", "tx_bytes", "rx_pkts", "tx_pkts", "uptime",
    "started", "canceled", "renounced", "firewall",
    "router", "src", "id", "pppoe_ip",
}

# pole -> rodzaj akcji
ACTION_MAP = {
    "band": "coa",
    "pppoe_ip6": "disconnect",
    "pppoe_ip6_dp": "disconnect",
    "username": "disconnect",
}


@dataclass
class Action:
    kind: str                       # coa | disconnect
    username: str
    ip: str
    router: str | None = None
    reason: str = ""
    down: int | None = None
    up: int | None = None
    old: dict = field(default_factory=dict)
    new: dict = field(default_factory=dict)
    sources: list = field(default_factory=list)

    def to_dict(self):
        return {
            "kind": self.kind, "username": self.username, "ip": self.ip,
            "router": self.router, "reason": self.reason,
            "down": self.down, "up": self.up,
        }

    def __repr__(self):
        return f"<Action {self.kind} {self.username}@{self.ip} ({self.reason})>"


class Diff:
    def __init__(self):
        self.actions: list[Action] = []
        self.changed: list[dict] = []
        self.ignored: list[dict] = []
        self.missing: list[dict] = []      # jest w DB, nie ma na routerze
        self.orphaned: list[dict] = []      # jest na routerze, nie ma w DB
        self.blocked_reason: str | None = None
        self.reported_orphans: list = []
        self.orphan_policy: str = "report"

    def add(self, action: Action):
        self.actions.append(action)

    def to_dict(self):
        return {
            "ts": time.time(),
            "orphan_policy": self.orphan_policy,
            "actions": [a.to_dict() for a in self.actions],
            "changed": self.changed[:200],
            "ignored": self.ignored[:200],
            "missing_count": len(self.missing),
            "orphaned_count": len(self.orphaned),
            "reported_orphans": len(self.reported_orphans),
            "blocked_reason": self.blocked_reason,
        }

    def summary(self) -> str:
        coa = sum(1 for a in self.actions if a.kind == "coa")
        dis = sum(1 for a in self.actions if a.kind == "disconnect")
        return (f"coa={coa} disconnect={dis} ignored={len(self.ignored)} "
                f"missing_db={len(self.missing)} orphaned={len(self.orphaned)}"
                + (f" BLOCKED:{self.blocked_reason}" if self.blocked_reason else ""))


class Comparator:
    def __init__(self, config: dict, logger=None):
        self.config = config or {}
        self.logger = logger or Logger()
        cfg = (config or {}).get("pppoe", {}) or {}
        self.reconnect_on = set(cfg.get("reconnect_on", ["pppoe_ip6", "pppoe_ip6_dp", "username"]))
        policy = str(cfg.get("orphan_policy")
                     or ("terminate" if cfg.get("disconnect_missing", False) else "report")).lower()
        self.orphan_policy = policy if policy in ("report", "terminate", "ignore") else "report"
        self.disconnect_missing = self.orphan_policy == "terminate"
        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))
        self.min_uptime = int(cfg.get("min_uptime", 300))
        guard = cfg.get("missing_guard", {}) or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

    # ------------------------------------------------------------------ narzędzia
    @staticmethod
    def _import_deepdiff():
        try:
            from deepdiff import DeepDiff
            return DeepDiff
        except ImportError as exc:                      # pragma: no cover
            raise RuntimeError("Brak biblioteki deepdiff - pip install deepdiff") from exc

    @staticmethod
    def _norm6(value):
        if not value:
            return None
        try:
            return str(ipaddress.ip_network(str(value).lower(), strict=False))
        except ValueError:
            return str(value).lower()

    def _comparable(self, client) -> dict:
        data = client.to_dict()
        return {k: v for k, v in data.items() if k not in VOLATILE}

    # ------------------------------------------------------------------ główna logika
    def compare(self, actual: dict, desired: dict, allow_missing: bool = True) -> Diff:
        DeepDiff = self._import_deepdiff()
        diff = Diff()

        actual_keys = set(actual)
        desired_keys = set(desired)

        diff.orphan_policy = self.orphan_policy

        # 1) sesje na routerze, których nie ma w źródłach DB -> wg polityki
        orphaned = sorted(actual_keys - desired_keys)
        diff.orphaned = [{"ip": ip, "username": actual[ip].username,
                          "router": actual[ip].router} for ip in orphaned]

        if orphaned:
            if not allow_missing:
                diff.blocked_reason = ("niepełne dane (padło źródło/router) - "
                                       "pomijam akcje dla sierot")
            elif self.orphan_policy == "ignore":
                pass
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
                if self.logger.verbose:
                    self.logger.display("1v", f"osierocone sesje (report): {len(orphaned)}",
                                        "COMPARE")
                    for item in diff.reported_orphans[:20]:
                        self.logger.display("2v", f"  {item['ip']} {item['username']} "
                                                  f"@ {item['router']}", "COMPARE")
            else:  # terminate
                reason = None
                if self.guard_enabled and len(orphaned) > self.guard_max and \
                        len(orphaned) > self.guard_ratio * max(1, len(actual_keys)):
                    reason = (f"guard: {len(orphaned)} sierot z {len(actual_keys)} sesji "
                              f"({len(orphaned) / max(1, len(actual_keys)):.0%})")
                if reason:
                    diff.blocked_reason = reason
                    self.logger.display("e1", f"Blokada akcji: {reason}", "COMPARE")
                else:
                    for ip in orphaned:
                        client = actual[ip]
                        diff.add(Action("disconnect", client.username, ip, client.router,
                                        "sesja nie występuje w źródłach DB",
                                        sources=[client.src or ""]))

            if diff.blocked_reason:
                self.logger.display("e1", f"Blokada akcji: {diff.blocked_reason}", "COMPARE")

        # 2) sesje w DB, których nie ma na routerze -> nic (klient offline)
        for ip in sorted(desired_keys - actual_keys):
            client = desired[ip]
            diff.missing.append({"ip": ip, "username": client.username, "src": client.src})

        # 3) sesje w obu miejscach -> DeepDiff po polach istotnych
        for ip in sorted(actual_keys & desired_keys):
            self._compare_pair(ip, actual[ip], desired[ip], diff)

        # disconnect ma priorytet - nie wysyłamy CoA do sesji, którą i tak zrywamy
        disconnected = {a.ip for a in diff.actions if a.kind == "disconnect"}
        diff.actions = [a for a in diff.actions
                        if a.kind == "coa" and a.ip in disconnected] and \
                       [a for a in diff.actions if a.ip not in disconnected or a.kind == "disconnect"] \
                       or [a for a in diff.actions if a.ip not in disconnected]

        return diff

    def _compare_pair(self, ip, old, new, diff: Diff):
        DeepDiff = self._import_deepdiff()

        left = self._comparable(old)
        right = self._comparable(new)
        left["pppoe_ip6"] = self._norm6(left.get("pppoe_ip6"))
        right["pppoe_ip6"] = self._norm6(right.get("pppoe_ip6"))
        left["pppoe_ip6_dp"] = self._norm6(left.get("pppoe_ip6_dp"))
        right["pppoe_ip6_dp"] = self._norm6(right.get("pppoe_ip6_dp"))

        if left.get("band") is None or right.get("band") is None:
            # brak danych o prędkości po jednej stronie - nie porównujemy band
            left.pop("band", None)
            right.pop("band", None)

        dd = DeepDiff(left, right, verbose_level=0, ignore_order=True)
        changes = {}
        changes.update(dd.get("values_changed", {}) or {})
        changes.update(dd.get("type_changes", {}) or {})
        for added_key, value in (dd.get("dictionary_item_added", {}) or {}).items():
            changes[added_key] = {"old_value": None, "new_value": value}
        for removed_key, value in (dd.get("dictionary_item_removed", {}) or {}).items():
            changes[removed_key] = {"old_value": value, "new_value": None}

        if not changes:
            return

        fields = {}
        for path, change in changes.items():
            match = FIELD_RE.search(str(path))
            field = match.group(1) if match else str(path)
            fields[field] = change

        item = {"ip": ip, "username": new.username, "fields": sorted(fields)}
        diff.changed.append(item)

        # --- disconnect (IPv6 / login)
        for field in ("pppoe_ip6", "pppoe_ip6_dp", "username"):
            if field in fields and field in self.reconnect_on:
                uptime = old.uptime
                if uptime is not None and uptime < self.min_uptime:
                    diff.ignored.append({**item, "reason": f"young session ({uptime}s < {self.min_uptime}s)"})
                    self.logger.display("e3", f"{ip} młoda sesja ({uptime}s) - czekam", "COMPARE")
                    return
                diff.add(Action("disconnect", new.username, ip, old.router,
                                f"zmiana {field}", old=left, new=right,
                                sources=[new.src or "", old.src or ""]))
                return

        # --- CoA (prędkość)
        if "band" in fields:
            down, up = new.band_pair()
            if down is None or up is None:
                diff.ignored.append({**item, "reason": "brak poprawnych wartości band"})
                return
            uptime = old.uptime
            if uptime is not None and self.coa_min_uptime and uptime < self.coa_min_uptime:
                diff.ignored.append({**item, "reason": f"young session ({uptime}s)"})
                return
            diff.add(Action("coa", new.username, ip, old.router,
                            f"band {old.band} -> {new.band}", down=down, up=up,
                            old={"band": old.band}, new={"band": new.band},
                            sources=[new.src or ""]))
            return

        diff.ignored.append({**item, "reason": "brak reguły dla zmiany"})