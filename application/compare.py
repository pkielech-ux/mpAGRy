"""Serce systemu: DeepDiff -> decyzja COA / Disconnect / ignoruj.

v30:
  * adresy zastepcze (0.0.0.0, 255.255.255.255, 127.0.0.1, multicast/reserved)
    sa pomijane w porownaniu - wczesniej wiele sesji "sklejalo sie" pod jednym
    kluczem 255.255.255.255 i generowalo Disconnect, ktory zawsze konczyl sie
    NAK 503/201,
  * zmiana band dla klienta zablokowanego (started=False) lub gdy router trzyma
    rate z listy block_rates (domyslnie 32/32, 64/64) NIE generuje CoA -
    to profil blokady, nie rozjazd taryfy,
  * disconnect dla zmiany pppoe_ip tylko gdy oba adresy sa uzyteczne.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

from .logger import Logger

FIELD_RE = re.compile(r"root\['([^']+)'\]")

VOLATILE = {
    "client_id", "iface", "mac", "state", "description",
    "rx_bytes", "tx_bytes", "rx_pkts", "tx_pkts", "uptime",
    "started", "canceled", "renounced", "firewall",
    "router", "src", "id", "pppoe_ip",
}

PLACEHOLDER_IPS = frozenset({
    "", "-", "none", "n/a", "null",
    "0.0.0.0", "255.255.255.255", "127.0.0.1",
    "::", "::1",
})

DEFAULT_BLOCK_RATES = ("32/32", "64/64")


@dataclass
class Action:
    kind: str                       # coa | disconnect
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
            "down": self.down, "up": self.up,
        }

    def __repr__(self):
        return f"<Action {self.kind} {self.username}@{self.ip} ({self.reason})>"


class Diff:
    def __init__(self):
        self.actions: list[Action] = []
        self.changed: list[dict] = []
        self.ignored: list[dict] = []
        self.missing: list[dict] = []
        self.orphaned: list[dict] = []
        self.blocked_reason: str | None = None
        self.reported_orphans: list = []
        self.orphan_policy: str = "report"

    def add(self, action: Action):
        key = (
            action.kind,
            str(action.router or "").lower(),
            str(action.ip or "").lower(),
            str(action.username or "").lower(),
            action.down,
            action.up,
        )
        for existing in self.actions:
            if (
                existing.kind,
                str(existing.router or "").lower(),
                str(existing.ip or "").lower(),
                str(existing.username or "").lower(),
                existing.down,
                existing.up,
            ) == key:
                return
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
        self.reconnect_on = set(cfg.get("reconnect_on",
                                       ["pppoe_ip6", "pppoe_ip6_dp", "username"]))
        policy = str(cfg.get("orphan_policy")
                     or ("terminate" if cfg.get("disconnect_missing", False)
                         else "report")).lower()
        self.orphan_policy = policy if policy in ("report", "terminate", "ignore") else "report"
        self.disconnect_missing = self.orphan_policy == "terminate"
        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))
        self.min_uptime = int(cfg.get("min_uptime", 300))
        guard = cfg.get("missing_guard", {}) or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))
        self.block_rates = {str(x).strip() for x in
                            (cfg.get("block_rates") or DEFAULT_BLOCK_RATES)}

    # ------------------------------------------------------------------ narzedzia
    @staticmethod
    def _import_deepdiff():
        try:
            from deepdiff import DeepDiff
            return DeepDiff
        except ImportError as exc:
            raise RuntimeError("Brak biblioteki deepdiff - pip install deepdiff") from exc

    @staticmethod
    def _norm6(value):
        if value in (None, ""):
            return None
        text = str(value).strip().lower()
        if text in PLACEHOLDER_IPS:
            return None
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return text

    @staticmethod
    def _norm4(value):
        """Uzyteczny IPv4 albo None (adresy zastepcze sa odrzucane)."""
        if value in (None, ""):
            return None
        text = str(value).strip()
        if text.lower() in PLACEHOLDER_IPS:
            return None
        text = text.split("/", 1)[0]
        try:
            addr = ipaddress.IPv4Address(text)
        except ValueError:
            return None
        if addr.is_unspecified or addr.is_multicast or addr.is_reserved \
                or addr.is_loopback or addr.is_link_local:
            return None
        return str(addr)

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
            "pppoe_ip": self._norm4(getattr(client, "pppoe_ip", None)),
            "pppoe_ip6": self._norm6(getattr(client, "pppoe_ip6", None)),
            "pppoe_ip6_dp": self._norm6(getattr(client, "pppoe_ip6_dp", None)),
            "band": self._norm_band(getattr(client, "band", None)),
        }

    def _canonical_clients(self, clients):
        """Ujednolica klucze IP; sesje bez uzytecznego IPv4 sa pomijane."""
        result, dropped = {}, 0
        for key, client in (clients or {}).items():
            ip = self._norm4(getattr(client, "pppoe_ip", None))
            if ip is None:
                ip = self._norm4(key)
            if ip is None:
                dropped += 1
                continue
            result[ip] = client
        if dropped and self.logger.verbose:
            self.logger.display("2v", "pomijam %d sesji bez uzytecznego IPv4"
                                % dropped, "COMPARE")
        return result

    # ------------------------------------------------------------------ glowna logika
    def compare(self, actual, desired, allow_missing=True):
        self._import_deepdiff()
        diff = Diff()
        diff.orphan_policy = self.orphan_policy

        actual = self._canonical_clients(actual)
        desired = self._canonical_clients(desired)

        actual_keys = set(actual)
        desired_keys = set(desired)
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

        actual_logins = login_index(actual)
        desired_logins = login_index(desired)
        paired = []

        for login in sorted(set(actual_logins) & set(desired_logins)):
            old_ips = actual_logins[login]
            new_ips = desired_logins[login]
            if len(old_ips) != 1 or len(new_ips) != 1:
                continue
            old_ip, new_ip = old_ips[0], new_ips[0]
            if old_ip == new_ip:
                continue
            if old_ip in actual_left and new_ip in desired_left:
                paired.append((old_ip, actual[old_ip], desired[new_ip]))
                actual_left.remove(old_ip)
                desired_left.remove(new_ip)

        for ip in sorted(common):
            self._compare_pair(ip, actual[ip], desired[ip], diff)

        for old_ip, old_client, new_client in paired:
            self._compare_pair(old_ip, old_client, new_client, diff)

        orphaned = sorted(actual_left)
        diff.orphaned = [
            {"ip": ip, "username": getattr(actual[ip], "username", ""),
             "router": getattr(actual[ip], "router", None)}
            for ip in orphaned
        ]

        if orphaned:
            if not allow_missing:
                diff.blocked_reason = ("niepelne dane (padlo zrodlo/router) - "
                                       "pomijam akcje dla sierot")
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
            elif self.orphan_policy == "terminate":
                too_many = len(orphaned) > self.guard_max
                too_large_ratio = len(orphaned) > self.guard_ratio * max(1, len(actual))
                if self.guard_enabled and (too_many or too_large_ratio):
                    diff.blocked_reason = ("guard: %s sierot z %s sesji"
                                           % (len(orphaned), len(actual)))
                    self.logger.display("e1", diff.blocked_reason, "COMPARE")
                else:
                    for ip in orphaned:
                        client = actual[ip]
                        diff.add(Action("disconnect",
                                        getattr(client, "username", ""), ip,
                                        getattr(client, "router", None),
                                        "sesja nie wystepuje w zrodlach DB"))

        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({"ip": ip,
                                 "username": getattr(client, "username", ""),
                                 "src": getattr(client, "src", None)})

        disconnected = {a.ip for a in diff.actions if a.kind == "disconnect"}
        diff.actions = [a for a in diff.actions
                        if not (a.kind == "coa" and a.ip in disconnected)]
        return diff

    def _compare_pair(self, ip, old, new, diff):
        left = self._comparable(old)
        right = self._comparable(new)

        # brak IPv4 po ktorejkolwiek stronie - nie porownujemy tego pola
        if left.get("pppoe_ip") is None or right.get("pppoe_ip") is None:
            left.pop("pppoe_ip", None)
            right.pop("pppoe_ip", None)

        if left["band"] is None or right["band"] is None:
            left.pop("band", None)
            right.pop("band", None)

        fields = [f for f in left if f in right and left[f] != right[f]]
        if not fields:
            return

        item = {"ip": ip, "username": getattr(new, "username", ""),
                "fields": sorted(fields)}
        diff.changed.append(item)

        reconnect_fields = {"pppoe_ip", "pppoe_ip6", "pppoe_ip6_dp", "username"}

        for field in ("pppoe_ip", "pppoe_ip6", "pppoe_ip6_dp", "username"):
            if field not in fields:
                continue
            if field != "pppoe_ip" and field not in self.reconnect_on:
                continue
            if field not in reconnect_fields:
                continue

            try:
                uptime = int(getattr(old, "uptime", 0) or 0)
            except (TypeError, ValueError):
                uptime = 0

            if uptime and uptime < self.min_uptime:
                diff.ignored.append({**item,
                                     "reason": "young session (%ss < %ss)"
                                               % (uptime, self.min_uptime)})
                return

            diff.add(Action("disconnect", getattr(new, "username", ""), ip,
                            getattr(old, "router", None), "zmiana %s" % field,
                            old=left, new=right,
                            session_id=getattr(old, "session_id", None)))
            return

        if "band" in fields:
            old_band = left.get("band")
            new_band = right.get("band")

            # ZABLOKOWANY klient (started=False): router trzyma profil blokady
            # (32/32, 64/64). NIE wysylamy CoA — przywrocilibysmy pelna
            # predkosc zablokowanemu klientowi.
            if getattr(new, "started", None) is False:
                diff.ignored.append({
                    **item,
                    "reason": "klient zablokowany (started=False) - bez CoA",
                })
                return

            # UWAGA: profil blokady w routerze (old.band in block_rates) przy
            # started=True to zdarzenie ODBLOKOWANIA — chcemy CoA, zeby
            # przywrocic taryfe. Wczesniejszy warunek "blocked_actual"
            # blokowal ten przypadek — usuniety.
            try:
                down, up = (int(float(v)) for v in str(new_band).split("/", 1))
            except (TypeError, ValueError):
                diff.ignored.append({**item,
                                     "reason": "brak poprawnych wartosci band"})
                return

            try:
                uptime = int(getattr(old, "uptime", 0) or 0)
            except (TypeError, ValueError):
                uptime = 0

            if self.coa_min_uptime and uptime and uptime < self.coa_min_uptime:
                diff.ignored.append({**item, "reason": "young session (%ss)" % uptime})
                return

            diff.add(Action("coa", getattr(new, "username", ""), ip,
                            getattr(old, "router", None),
                            "band %s -> %s" % (old_band, new_band),
                            down=down, up=up,
                            old={"band": old_band}, new={"band": new_band},
                            session_id=getattr(old, "session_id", None)))
            return

        diff.ignored.append({**item, "reason": "brak reguły dla zmiany"})