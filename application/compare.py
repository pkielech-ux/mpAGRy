"""Porownanie stanu PPPoE: router/telemetria (actual) <-> baza (desired).

Reguly:
 * band -> CoA (rowniez zablokowanie i odblokowanie klienta)
 * IPv4/IPv6/IPv6-PD/user -> Disconnect
 * pusty IPv6 lub /0 -> nie jest traktowany jak inna adresacja i NIE wywoluje
   rozlaczenia; pozostale pola nadal sa porownywane
 * brak IPv6 po jednej ze stron -> pomijamy tylko to pole, nigdy cala sesje

Dane techniczne (timestamps, liczniki, RAW, grupy routerow, nazwy zrodel)
nie biora udzialu w porownaniu.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

from .logger import Logger

FIELD_RE = re.compile(r"root\['([^']+)'\]")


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
            "kind": self.kind,
            "username": self.username,
            "ip": self.ip,
            "router": self.router,
            "reason": self.reason,
            "down": self.down,
            "up": self.up,
            "session_id": self.session_id,
        }

    def __repr__(self):
        return "<Action %s %s@%s (%s)>" % (
            self.kind,
            self.username,
            self.ip,
            self.reason,
        )


class Diff:
    def __init__(self):
        self.actions: list[Action] = []
        self.changed: list[dict] = []
        self.ignored: list[dict] = []
        self.missing: list[dict] = []
        self.orphaned: list[dict] = []
        self.reported_orphans: list = []
        self.blocked_reason: str | None = None
        self.orphan_policy = "report"
        self._action_keys = set()

    def add(self, action: Action):
        key = (
            action.kind,
            str(action.router or "").lower(),
            str(action.ip or "").lower(),
            str(action.username or "").lower(),
            action.down,
            action.up,
        )
        if key not in self._action_keys:
            self._action_keys.add(key)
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

    def summary(self):
        coa = sum(1 for a in self.actions if a.kind == "coa")
        disconnect = sum(1 for a in self.actions if a.kind == "disconnect")
        suffix = (
            " BLOCKED:%s" % self.blocked_reason
            if self.blocked_reason else ""
        )
        return (
            "coa=%s disconnect=%s ignored=%s missing_db=%s orphaned=%s%s"
            % (
                coa,
                disconnect,
                len(self.ignored),
                len(self.missing),
                len(self.orphaned),
                suffix,
            )
        )


class Comparator:
    def __init__(self, config: dict, logger=None):
        self.config = config or {}
        self.logger = logger or Logger()
        cfg = (config or {}).get("pppoe") or {}

        self.reconnect_on = set(
            cfg.get("reconnect_on")
            or ["pppoe_ip6", "pppoe_ip6_dp", "username"]
        )
        self.orphan_policy = str(
            cfg.get("orphan_policy")
            or ("terminate" if cfg.get("disconnect_missing") else "report")
        ).lower()
        if self.orphan_policy not in ("report", "terminate", "ignore"):
            self.orphan_policy = "report"

        self.min_uptime = int(cfg.get("min_uptime", 300))
        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))

        guard = cfg.get("missing_guard") or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

        self.block_profiles = {
            self._norm_band(value)
            for value in (
                cfg.get("block_profiles") or ["64/64", "32/32"]
            )
        }

    @staticmethod
    def _deepdiff():
        try:
            from deepdiff import DeepDiff
            return DeepDiff
        except ImportError as exc:
            raise RuntimeError(
                "brak deepdiff: pip install deepdiff"
            ) from exc

    @staticmethod
    def _text(value):
        if value is None:
            return ""
        return str(value).split("(", 1)[0].strip()

    @classmethod
    def _norm4(cls, value):
        text = cls._text(value).split("/", 1)[0]
        if not text:
            return None
        try:
            return str(ipaddress.IPv4Address(text))
        except ValueError:
            return None

    @classmethod
    def _norm6(cls, value):
        """Zwraca siec IPv6 albo None dla pustki, :: i kazdego /0."""
        text = cls._text(value).lower()
        if text in ("", "-", "none", "n/a", "null"):
            return None
        if text in ("::", "::/0"):
            return None

        try:
            network = ipaddress.IPv6Network(text, strict=False)
        except ValueError:
            return None
        if network.prefixlen == 0:
            return None
        return str(network)

    @classmethod
    def _norm_band(cls, value):
        text = cls._text(value)
        if not text:
            return None
        try:
            down, up = text.split("/", 1)
            return "%s/%s" % (
                int(float(down)),
                int(float(up)),
            )
        except (TypeError, ValueError):
            return text

    @staticmethod
    def _band_pair(value):
        try:
            down, up = str(value).split("/", 1)
            return int(float(down)), int(float(up))
        except (TypeError, ValueError, AttributeError):
            return None, None

    @staticmethod
    def _session_id(client):
        for name in ("session_id", "acct_session_id"):
            value = getattr(client, name, None)
            if value:
                return str(value)

        raw = getattr(client, "raw", {}) or {}
        if isinstance(raw, dict):
            for name in (
                "_session_id",
                "Accounting session ID",
                "acct-session-id",
                "acct_session_id",
            ):
                if raw.get(name):
                    return str(raw[name])
        return None

    def _business(self, client):
        """Tylko dane wplywajace na decyzje; zadnych metadanych."""
        return {
            "username": str(
                getattr(client, "username", "") or ""
            ).strip().lower(),
            "pppoe_ip": self._norm4(
                getattr(client, "pppoe_ip", None)
            ),
            "pppoe_ip6": self._norm6(
                getattr(client, "pppoe_ip6", None)
            ),
            "pppoe_ip6_dp": self._norm6(
                getattr(client, "pppoe_ip6_dp", None)
            ),
            "band": self._norm_band(
                getattr(client, "band", None)
            ),
        }

    def _canonical(self, clients):
        result = {}
        for key, client in (clients or {}).items():
            ip = self._norm4(
                getattr(client, "pppoe_ip", None) or key
            )
            if ip:
                result[ip] = client
        return result

    @staticmethod
    def _login_index(clients):
        result = {}
        for ip, client in clients.items():
            login = str(
                getattr(client, "username", "") or ""
            ).strip().lower()
            if login:
                result.setdefault(login, []).append(ip)
        return result

    def compare(self, actual, desired, allow_missing=True):
        diff = Diff()
        diff.orphan_policy = self.orphan_policy

        actual = self._canonical(actual)
        desired = self._canonical(desired)

        common = set(actual) & set(desired)
        actual_left = set(actual) - set(desired)
        desired_left = set(desired) - set(actual)

        # Zmiana IPv4: laczymy po unikalnym loginie, zanim policzymy sieroty.
        actual_logins = self._login_index(actual)
        desired_logins = self._login_index(desired)
        moved = []

        for login in sorted(set(actual_logins) & set(desired_logins)):
            old_ips = actual_logins[login]
            new_ips = desired_logins[login]
            if len(old_ips) != 1 or len(new_ips) != 1:
                continue

            old_ip, new_ip = old_ips[0], new_ips[0]
            if old_ip == new_ip:
                continue
            if old_ip in actual_left and new_ip in desired_left:
                moved.append((
                    old_ip,
                    actual[old_ip],
                    desired[new_ip],
                ))
                actual_left.remove(old_ip)
                desired_left.remove(new_ip)

        for ip in sorted(common):
            self._compare_pair(ip, actual[ip], desired[ip], diff)

        for old_ip, old_client, new_client in moved:
            self._compare_pair(old_ip, old_client, new_client, diff)

        # Sesje na routerze bez odpowiednika w bazie.
        diff.orphaned = [
            {
                "ip": ip,
                "username": getattr(actual[ip], "username", ""),
                "router": getattr(actual[ip], "router", None),
            }
            for ip in sorted(actual_left)
        ]

        if actual_left:
            if not allow_missing:
                diff.blocked_reason = (
                    "niepelne dane (router/zrodlo) - bez akcji dla sierot"
                )
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
            elif self.orphan_policy == "terminate":
                too_many = len(actual_left) > self.guard_max
                too_large = (
                    len(actual_left)
                    > self.guard_ratio * max(1, len(actual))
                )
                if self.guard_enabled and (too_many or too_large):
                    diff.blocked_reason = (
                        "guard: %s sierot z %s sesji"
                        % (len(actual_left), len(actual))
                    )
                else:
                    for ip in sorted(actual_left):
                        client = actual[ip]
                        diff.add(Action(
                            "disconnect",
                            getattr(client, "username", ""),
                            ip,
                            getattr(client, "router", None),
                            "sesja nie wystepuje w zrodlach DB",
                            session_id=self._session_id(client),
                        ))

        # W bazie, ale offline na routerze: tylko informacja.
        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({
                "ip": ip,
                "username": getattr(client, "username", ""),
                "src": getattr(client, "src", None),
            })

        # Disconnect wygrywa z CoA dla tego samego IP.
        disconnected = {
            action.ip
            for action in diff.actions
            if action.kind == "disconnect"
        }
        diff.actions = [
            action
            for action in diff.actions
            if not (
                action.kind == "coa"
                and action.ip in disconnected
            )
        ]
        return diff

    def _compare_pair(self, ip, old, new, diff):
        left = self._business(old)
        right = self._business(new)

        if left["band"] is None or right["band"] is None:
            left.pop("band", None)
            right.pop("band", None)

        deepdiff = self._deepdiff()
        changes = deepdiff(left, right, ignore_order=True)

        raw_changes = {}
        raw_changes.update(changes.get("values_changed") or {})
        raw_changes.update(changes.get("type_changes") or {})

        for path, value in (
            changes.get("dictionary_item_added") or {}
        ).items():
            raw_changes[path] = {
                "old_value": None,
                "new_value": value,
            }

        for path, value in (
            changes.get("dictionary_item_removed") or {}
        ).items():
            raw_changes[path] = {
                "old_value": value,
                "new_value": None,
            }

        fields = set()
        for path in raw_changes:
            match = FIELD_RE.search(str(path))
            if match:
                fields.add(match.group(1))

        if not fields:
            return

        item = {
            "ip": ip,
            "username": right["username"],
            "fields": sorted(fields),
        }
        diff.changed.append(item)

        # IPv4: zawsze Disconnect; nawet gdy jednoczesnie zmienia sie band.
        if "pppoe_ip" in fields:
            self._disconnect(old, new, ip, "zmiana pppoe_ip", diff)
            return

        # IPv6 tylko gdy OBIE strony maja realna wartosc.
        # Pustka / /0 po dowolnej stronie jest neutralna i nie blokuje band.
        for name in ("pppoe_ip6", "pppoe_ip6_dp"):
            if name not in fields or name not in self.reconnect_on:
                continue

            old_value = left[name]
            new_value = right[name]
            if old_value and new_value and old_value != new_value:
                self._disconnect(
                    old,
                    new,
                    ip,
                    "zmiana %s" % name,
                    diff,
                )
                return

        if (
            "username" in fields
            and "username" in self.reconnect_on
            and left["username"]
            and right["username"]
            and left["username"] != right["username"]
        ):
            self._disconnect(old, new, ip, "zmiana username", diff)
            return

        # Zmiana band: obejmuje rowniez blokade i odblokowanie.
        if "band" in fields and right["band"]:
            down, up = self._band_pair(right["band"])
            if down is None or up is None:
                diff.ignored.append({
                    **item,
                    "reason": "nieprawidlowa wartosc band",
                })
                return

            uptime = getattr(old, "uptime", None)
            if (
                self.coa_min_uptime
                and uptime is not None
                and uptime < self.coa_min_uptime
            ):
                diff.ignored.append({
                    **item,
                    "reason": "young session (%ss)" % uptime,
                })
                return

            old_band = left["band"]
            new_band = right["band"]
            diff.add(Action(
                "coa",
                right["username"],
                ip,
                getattr(old, "router", None),
                "band %s -> %s" % (old_band, new_band),
                down=down,
                up=up,
                session_id=self._session_id(old),
                old={"band": old_band},
                new={"band": new_band},
            ))
            return

        diff.ignored.append({
            **item,
            "reason": "zmiana nieobjeta akcja",
        })

    def _disconnect(self, old, new, ip, reason, diff):
        uptime = getattr(old, "uptime", None)
        if uptime is not None and uptime < self.min_uptime:
            diff.ignored.append({
                "ip": ip,
                "username": getattr(new, "username", ""),
                "reason": "young session (%ss < %ss)" % (
                    uptime,
                    self.min_uptime,
                ),
            })
            return

        diff.add(Action(
            "disconnect",
            getattr(new, "username", ""),
            ip,
            getattr(old, "router", None),
            reason,
            session_id=self._session_id(old),
            old=self._business(old),
            new=self._business(new),
        ))