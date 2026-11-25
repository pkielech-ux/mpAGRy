"""application/compare.py

Serce systemu: DeepDiff/whitelist -> decyzja CoA / Disconnect / ignoruj.

Reguly (v32):
  A) zmiana band (predkosc)             -> CoA-Request
  B) zmiana IPv4                        -> Disconnect-Request
  C) zmiana IPv6 / IPv6-PD / username   -> Disconnect-Request (reconnect_on)
  D) IPv6 puste po JEDNEJ stronie       -> NIC (klient tylko v4 albo brak
                                           NDRA w gNMI/accel) - liczone jako
                                           "ignored: brak IPv6 po jednej stronie"
  E) reszta zmian                       -> ignorowane (log verbose)
  F) sesja na routerze bez odpowiednika w DB -> wg orphan_policy (+ guard)

Porownujemy WYLACZNIE pola biznesowe (whitelist), wiec nowe pola modelu
(inbound_if, started_at, rates, session_id) nie generuja falszywych zmian.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

from .client import normalize_band, normalize_ip4, normalize_ip6_prefix
from .logger import Logger

FIELD_RE = re.compile(r"root\['([^']+)'\]")

# pola biznesowe porownywane miedzy routerem (actual) a baza (desired)
COMPARE_FIELDS = ("pppoe_ip", "pppoe_ip6", "pppoe_ip6_dp", "band", "username")
IPV6_FIELDS = ("pppoe_ip6", "pppoe_ip6_dp")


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
            "down": self.down, "up": self.up, "session_id": self.session_id,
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
        self.skipped_ipv6: int = 0

    # ------------------------------------------------------------------ dedupe
    @staticmethod
    def _key(action):
        return (str(action.kind or "").lower(),
                str(action.router or "").lower(),
                str(action.ip or "").lower(),
                str(action.username or "").lower(),
                action.down, action.up)

    def add(self, action: Action):
        key = self._key(action)
        if any(self._key(existing) == key for existing in self.actions):
            return self
        self.actions.append(action)
        return self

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
            "skipped_ipv6": self.skipped_ipv6,
            "blocked_reason": self.blocked_reason,
        }

    def summary(self) -> str:
        coa = sum(1 for a in self.actions if a.kind == "coa")
        dis = sum(1 for a in self.actions if a.kind == "disconnect")
        text = (f"coa={coa} disconnect={dis} ignored={len(self.ignored)} "
                f"missing_db={len(self.missing)} orphaned={len(self.orphaned)}")
        if self.blocked_reason:
            text += f" BLOCKED:{self.blocked_reason}"
        return text


class Comparator:
    def __init__(self, config: dict, logger=None):
        self.config = config or {}
        self.logger = logger or Logger()
        cfg = (config or {}).get("pppoe", {}) or {}
        self.reconnect_on = set(cfg.get("reconnect_on")
                                or ["pppoe_ip6", "pppoe_ip6_dp", "username"])
        policy = str(cfg.get("orphan_policy")
                     or ("terminate" if cfg.get("disconnect_missing") else "report")
                     ).lower()
        self.orphan_policy = policy if policy in ("report", "terminate", "ignore") \
            else "report"
        self.disconnect_missing = self.orphan_policy == "terminate"
        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))
        self.min_uptime = int(cfg.get("min_uptime", 300))
        guard = cfg.get("missing_guard", {}) or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

    # ------------------------------------------------------------------ narzedzia
    @staticmethod
    def _norm4(value):
        return normalize_ip4(value)

    @staticmethod
    def _norm6(value):
        return normalize_ip6_prefix(value)

    @staticmethod
    def _norm_band(value):
        return normalize_band(value)

    def _comparable(self, client) -> dict:
        """WYLACZNIE pola biznesowe - brak wplywu nowych pol modelu."""
        if isinstance(client, dict):
            get = client.get
        else:
            get = lambda name, default=None: getattr(client, name, default)
        return {
            "username": str(get("username") or "").strip().lower(),
            "pppoe_ip": self._norm4(get("pppoe_ip")),
            "pppoe_ip6": self._norm6(get("pppoe_ip6")),
            "pppoe_ip6_dp": self._norm6(get("pppoe_ip6_dp")),
            "band": self._norm_band(get("band")),
        }

    def _canonical_clients(self, clients):
        result = {}
        for key, client in (clients or {}).items():
            ip = self._norm4(getattr(client, "pppoe_ip", None)
                             if not isinstance(client, dict)
                             else client.get("pppoe_ip"))
            result[ip or str(key).strip().lower()] = client
        return result

    @staticmethod
    def _uptime(client):
        try:
            value = (client.get("uptime") if isinstance(client, dict)
                     else getattr(client, "uptime", None))
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _router_of(client):
        return (client.get("router") if isinstance(client, dict)
                else getattr(client, "router", None))

    @staticmethod
    def _username_of(client):
        return (client.get("username") if isinstance(client, dict)
                else getattr(client, "username", "")) or ""

    @staticmethod
    def _src_of(client):
        return (client.get("src") if isinstance(client, dict)
                else getattr(client, "src", "")) or ""

    # ------------------------------------------------------------------ glowna logika
    def compare(self, actual, desired, allow_missing=True) -> Diff:
        diff = Diff()
        diff.orphan_policy = self.orphan_policy

        actual = self._canonical_clients(actual)
        desired = self._canonical_clients(desired)

        actual_keys = set(actual)
        desired_keys = set(desired)
        common = actual_keys & desired_keys
        actual_left = actual_keys - desired_keys
        desired_left = desired_keys - actual_keys

        # przy zmianie IPv4 dopasuj sesje po loginie (tylko gdy login unikalny)
        def login_index(clients):
            index = {}
            for ip, client in clients.items():
                login = str(self._username_of(client) or "").strip().lower()
                if login:
                    index.setdefault(login, []).append(ip)
            return index

        actual_logins = login_index(actual)
        desired_logins = login_index(desired)
        paired = []
        for login in sorted(set(actual_logins) & set(desired_logins)):
            old_ips, new_ips = actual_logins[login], desired_logins[login]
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

        # sesje na routerze bez odpowiednika w zrodlach DB
        orphaned = sorted(actual_left)
        diff.orphaned = [{"ip": ip,
                          "username": self._username_of(actual[ip]),
                          "router": self._router_of(actual[ip])}
                         for ip in orphaned]

        if orphaned:
            if not allow_missing:
                diff.blocked_reason = ("niepelne dane (padlo zrodlo/router) - "
                                       "pomijam akcje dla sierot")
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
            elif self.orphan_policy == "terminate":
                too_many = len(orphaned) > self.guard_max
                too_big = len(orphaned) > self.guard_ratio * max(1, len(actual))
                if self.guard_enabled and (too_many or too_big):
                    diff.blocked_reason = ("guard: %s sierot z %s sesji"
                                           % (len(orphaned), len(actual)))
                    self.logger.display("e1", diff.blocked_reason, "COMPARE")
                else:
                    for ip in orphaned:
                        client = actual[ip]
                        diff.add(Action("disconnect", self._username_of(client),
                                        ip, self._router_of(client),
                                        "sesja nie wystepuje w zrodlach DB",
                                        sources=[self._src_of(client)]))

        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({"ip": ip,
                                 "username": self._username_of(client),
                                 "src": self._src_of(client)})

        # disconnect ma priorytet nad CoA dla tej samej sesji
        disconnected = {a.ip for a in diff.actions if a.kind == "disconnect"}
        diff.actions = [a for a in diff.actions
                        if not (a.kind == "coa" and a.ip in disconnected)]

        if diff.skipped_ipv6 and self.logger.verbose:
            self.logger.display(
                "2v", "IPv6: pomijam porownanie dla %d sesji "
                      "(brak wartosci po jednej stronie)" % diff.skipped_ipv6,
                "COMPARE")
        return diff

    # ------------------------------------------------------------------ para sesji
    def _compare_pair(self, ip, old, new, diff: Diff):
        left = self._comparable(old)
        right = self._comparable(new)

        # brak danych o predkosci po jednej stronie - nie porownujemy band
        if left.get("band") is None or right.get("band") is None:
            left.pop("band", None)
            right.pop("band", None)

        fields = [name for name in COMPARE_FIELDS
                  if name in left and name in right
                  and left[name] != right[name]]
        if not fields:
            return

        item = {"ip": ip, "username": self._username_of(new),
                "fields": sorted(fields)}
        diff.changed.append(item)

        uptime = self._uptime(old)
        router = self._router_of(old)

        def young(limit):
            return bool(limit) and bool(uptime) and uptime < limit

        def ignore(reason):
            diff.ignored.append({**item, "reason": reason})

        # --- A) IPv4: disconnect (priorytet)
        if "pppoe_ip" in fields:
            if young(self.min_uptime):
                ignore("young session (%ss < %ss)" % (uptime, self.min_uptime))
                return
            diff.add(Action("disconnect", self._username_of(new), ip, router,
                            "zmiana pppoe_ip", old=left, new=right,
                            sources=[self._src_of(new)]))
            return

        # --- B) username: disconnect (reconnect_on)
        if "username" in fields and "username" in self.reconnect_on:
            if young(self.min_uptime):
                ignore("young session (%ss < %ss)" % (uptime, self.min_uptime))
                return
            diff.add(Action("disconnect", self._username_of(new), ip, router,
                            "zmiana username", old=left, new=right,
                            sources=[self._src_of(new)]))
            return

        # --- C) IPv6 / PD: TYLKO gdy obie strony maja wartosc
        for name in IPV6_FIELDS:
            if name not in fields:
                continue
            old_value, new_value = left.get(name), right.get(name)
            if not old_value or not new_value:
                # klient ma tylko IPv4 (accel) albo gNMI nie podal NDRA -
                # to NIE jest zmiana adresacji, nie rozlaczamy
                diff.skipped_ipv6 += 1
                ignore("brak IPv6 po jednej stronie (%s)" % name)
                continue
            if name not in self.reconnect_on:
                ignore("zmiana %s poza reconnect_on" % name)
                continue
            if young(self.min_uptime):
                ignore("young session (%ss < %ss)" % (uptime, self.min_uptime))
                return
            diff.add(Action("disconnect", self._username_of(new), ip, router,
                            "zmiana %s" % name, old=left, new=right,
                            sources=[self._src_of(new)]))
            return

        # --- D) band: CoA
        if "band" in fields:
            router_kind = str(
                (old.get("router_kind") if isinstance(old, dict)
                 else getattr(old, "router_kind", "")) or "").lower()
            started = (new.get("started") if isinstance(new, dict)
                       else getattr(new, "started", None))
            if router_kind == "accel" and started is False:
                ignore("klient zablokowany (profil 64/64) - bez CoA")
                return

            down, up = self._band_pair(right.get("band"))
            if down is None or up is None:
                ignore("brak poprawnych wartosci band")
                return
            if young(self.coa_min_uptime):
                ignore("young session (%ss)" % uptime)
                return
            diff.add(Action("coa", self._username_of(new), ip, router,
                            "band %s -> %s" % (left.get("band"),
                                               right.get("band")),
                            down=down, up=up,
                            old={"band": left.get("band")},
                            new={"band": right.get("band")},
                            sources=[self._src_of(new)]))
            return

        ignore("brak reguly dla zmiany")

    @staticmethod
    def _band_pair(value):
        if not value:
            return None, None
        try:
            down, up = str(value).split("/")[:2]
            return int(float(down)), int(float(up))
        except (TypeError, ValueError):
            return None, None