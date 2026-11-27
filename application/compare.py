"""Porównywanie sesji PPPoE: DeepDiff -> COA / Disconnect / ignorowanie.

Zasady:
  * zmiana prędkości (band)        -> CoA
  * zmiana IPv4                    -> Disconnect
  * zmiana IPv6 / IPv6-PD          -> Disconnect tylko, gdy prefiks jest
                                      obecny po obu stronach
  * zmiana loginu                  -> Disconnect, jeśli jest w reconnect_on
  * brak IPv6                      -> NIE jest powodem rozłączenia
  * klient zablokowany w bazie     -> brak CoA
  * klient odblokowany w bazie     -> normalna akcja dla band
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
            self.kind, self.username, self.ip, self.reason,
        )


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
            other = (
                existing.kind,
                str(existing.router or "").lower(),
                str(existing.ip or "").lower(),
                str(existing.username or "").lower(),
                existing.down,
                existing.up,
            )
            if other == key:
                return
        self.actions.append(action)

    def to_dict(self):
        return {
            "ts": time.time(),
            "orphan_policy": self.orphan_policy,
            "actions": [action.to_dict() for action in self.actions],
            "changed": self.changed[:200],
            "ignored": self.ignored[:200],
            "missing_count": len(self.missing),
            "orphaned_count": len(self.orphaned),
            "reported_orphans": len(self.reported_orphans),
            "blocked_reason": self.blocked_reason,
        }

    def summary(self) -> str:
        coa_count = sum(1 for action in self.actions if action.kind == "coa")
        disconnect_count = sum(
            1 for action in self.actions if action.kind == "disconnect"
        )
        suffix = (
            " BLOCKED:" + self.blocked_reason if self.blocked_reason else ""
        )
        return (
            "coa=%s disconnect=%s ignored=%s missing_db=%s orphaned=%s%s"
            % (
                coa_count,
                disconnect_count,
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
            cfg.get(
                "reconnect_on",
                ["pppoe_ip6", "pppoe_ip6_dp", "username"],
            )
        )

        policy = str(
            cfg.get("orphan_policy")
            or (
                "terminate"
                if cfg.get("disconnect_missing", False)
                else "report"
            )
        ).lower()
        self.orphan_policy = (
            policy if policy in ("report", "terminate", "ignore") else "report"
        )

        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))
        self.min_uptime = int(cfg.get("min_uptime", 300))

        guard = cfg.get("missing_guard") or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

    # ------------------------------------------------------------------ utils
    @staticmethod
    def _import_deepdiff():
        try:
            from deepdiff import DeepDiff
        except ImportError as exc:
            raise RuntimeError(
                "Brak biblioteki deepdiff - pip install deepdiff"
            ) from exc
        return DeepDiff

    @staticmethod
    def _norm4(value):
        if value in (None, ""):
            return None
        try:
            return str(ipaddress.ip_interface(str(value).strip()).ip)
        except ValueError:
            return str(value).strip().lower()

    @staticmethod
    def _norm6(value):
        if value in (None, ""):
            return None
        text = str(value).strip().lower()
        if text in ("-", "::", "::/0", "invalid", "none", "null"):
            return None
        if "released" in text:
            return None
        try:
            return str(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return None

    @staticmethod
    def _norm_band(value):
        if value in (None, ""):
            return None
        text = str(value).strip()
        try:
            down, up = text.split("/", 1)
            return "%s/%s" % (int(float(down)), int(float(up)))
        except (TypeError, ValueError):
            return text or None

    def _comparable(self, client):
        """Tylko pola biznesowe, bez timestampów i pól generowanych."""
        return {
            "username": str(
                getattr(client, "username", "") or ""
            ).strip().lower(),
            "pppoe_ip": self._norm4(getattr(client, "pppoe_ip", None)),
            "pppoe_ip6": self._norm6(getattr(client, "pppoe_ip6", None)),
            "pppoe_ip6_dp": self._norm6(getattr(client, "pppoe_ip6_dp", None)),
            "band": self._norm_band(getattr(client, "band", None)),
        }

    def _canonical_clients(self, clients):
        result = {}
        for key, client in (clients or {}).items():
            ip = self._norm4(getattr(client, "pppoe_ip", None) or key)
            result[ip or str(key)] = client
        return result

    @staticmethod
    def _login_index(clients):
        index = {}
        for ip, client in clients.items():
            login = str(
                getattr(client, "username", "") or ""
            ).strip().lower()
            if login:
                index.setdefault(login, []).append(ip)
        return index

    @staticmethod
    def _uptime(client):
        try:
            return int(getattr(client, "uptime", 0) or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _band_pair(client):
        band = getattr(client, "band", None)
        if not band:
            return None, None
        try:
            down, up = str(band).split("/", 1)
            return int(float(down)), int(float(up))
        except (TypeError, ValueError, AttributeError):
            return None, None

    # ------------------------------------------------------------------ main
    def compare(self, actual, desired, allow_missing=True):
        DeepDiff = self._import_deepdiff()
        del DeepDiff  # import jest wymagany przez starsze wersje projektu

        diff = Diff()
        diff.orphan_policy = self.orphan_policy

        actual = self._canonical_clients(actual)
        desired = self._canonical_clients(desired)

        actual_keys = set(actual)
        desired_keys = set(desired)
        common = actual_keys & desired_keys
        actual_left = actual_keys - desired_keys
        desired_left = desired_keys - actual_keys

        # Dopasowanie zmienionego IPv4 po loginie, ale tylko gdy login
        # występuje dokładnie raz po każdej stronie.
        old_logins = self._login_index(actual)
        new_logins = self._login_index(desired)
        paired = []

        for login in sorted(set(old_logins) & set(new_logins)):
            old_ips = old_logins[login]
            new_ips = new_logins[login]

            if len(old_ips) != 1 or len(new_ips) != 1:
                continue

            old_ip = old_ips[0]
            new_ip = new_ips[0]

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

        # Sesje obecne na routerze, ale nieobecne w źródłach.
        orphaned = sorted(actual_left)
        diff.orphaned = [
            {
                "ip": ip,
                "username": getattr(actual[ip], "username", ""),
                "router": getattr(actual[ip], "router", None),
            }
            for ip in orphaned
        ]

        if orphaned:
            if not allow_missing:
                diff.blocked_reason = (
                    "niepełne dane (padło źródło/router) - "
                    "pomijam akcje dla sierot"
                )
            elif self.orphan_policy == "ignore":
                pass
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
                if self.logger.verbose:
                    self.logger.display(
                        "1v",
                        "osierocone sesje (report): %s" % len(orphaned),
                        "COMPARE",
                    )
                    for item in diff.reported_orphans[:20]:
                        self.logger.display(
                            "2v",
                            "  %s %s @ %s"
                            % (item["ip"], item["username"], item["router"]),
                            "COMPARE",
                        )
            elif self.orphan_policy == "terminate":
                too_many = len(orphaned) > self.guard_max
                too_large_ratio = (
                    len(orphaned) > self.guard_ratio * max(1, len(actual))
                )

                if self.guard_enabled and (too_many or too_large_ratio):
                    diff.blocked_reason = (
                        "guard: %s sierot z %s sesji"
                        % (len(orphaned), len(actual))
                    )
                    self.logger.display(
                        "e1", diff.blocked_reason, "COMPARE"
                    )
                else:
                    for ip in orphaned:
                        client = actual[ip]
                        diff.add(Action(
                            "disconnect",
                            getattr(client, "username", ""),
                            ip,
                            getattr(client, "router", None),
                            "sesja nie występuje w źródłach DB",
                            sources=[getattr(client, "src", "") or ""],
                        ))

        # Sesje w bazie, których nie ma na routerze: tylko raport offline.
        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({
                "ip": ip,
                "username": getattr(client, "username", ""),
                "src": getattr(client, "src", None),
            })

        # Disconnect ma priorytet przed CoA dla tego samego IP.
        disconnected = {
            action.ip for action in diff.actions
            if action.kind == "disconnect"
        }
        diff.actions = [
            action for action in diff.actions
            if not (action.kind == "coa" and action.ip in disconnected)
        ]
        return diff

    def _compare_pair(self, ip, old, new, diff):
        DeepDiff = self._import_deepdiff()

        left = self._comparable(old)
        right = self._comparable(new)

        if left["band"] is None or right["band"] is None:
            left.pop("band", None)
            right.pop("band", None)

        dd = DeepDiff(left, right, verbose_level=0, ignore_order=True)
        changes = {}
        changes.update(dd.get("values_changed", {}) or {})
        changes.update(dd.get("type_changes", {}) or {})

        for path, value in (dd.get("dictionary_item_added", {}) or {}).items():
            changes[path] = {"old_value": None, "new_value": value}

        for path, value in (dd.get("dictionary_item_removed", {}) or {}).items():
            changes[path] = {"old_value": value, "new_value": None}

        if not changes:
            return

        fields = {}
        for path, change in changes.items():
            match = FIELD_RE.search(str(path))
            field_name = match.group(1) if match else str(path)
            fields[field_name] = change

        item = {
            "ip": ip,
            "username": getattr(new, "username", ""),
            "fields": sorted(fields),
        }
        diff.changed.append(item)

        # IPv4 / IPv6 / login: disconnect tylko dla realnych zmian.
        for field_name in (
            "pppoe_ip",
            "pppoe_ip6",
            "pppoe_ip6_dp",
            "username",
        ):
            if field_name not in fields:
                continue

            if field_name != "pppoe_ip" and field_name not in self.reconnect_on:
                continue

            # Brak prefiksu po jednej stronie NIE jest powodem rozłączenia.
            if field_name in ("pppoe_ip6", "pppoe_ip6_dp"):
                if not left.get(field_name) or not right.get(field_name):
                    continue

            uptime = self._uptime(old)
            if uptime and uptime < self.min_uptime:
                diff.ignored.append({
                    **item,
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
                "zmiana %s" % field_name,
                old=left,
                new=right,
                sources=[getattr(new, "src", "") or ""],
            ))
            return

        # Zmiana prędkości.
        if "band" in fields:
            # Baza mówi: klient MA BYĆ zablokowany.
            # Nie wymuszamy CoA dla samej zmiany profilu.
            if getattr(new, "started", None) is False:
                diff.ignored.append({
                    **item,
                    "reason": "klient ma być zablokowany; bez CoA",
                })
                return

            down, up = self._band_pair(new)
            if down is None or up is None:
                diff.ignored.append({
                    **item,
                    "reason": "brak poprawnych wartości band",
                })
                return

            uptime = self._uptime(old)
            if (
                self.coa_min_uptime
                and uptime
                and uptime < self.coa_min_uptime
            ):
                diff.ignored.append({
                    **item,
                    "reason": "young session (%ss)" % uptime,
                })
                return

            diff.add(Action(
                "coa",
                getattr(new, "username", ""),
                ip,
                getattr(old, "router", None),
                "band %s -> %s" % (
                    getattr(old, "band", None),
                    getattr(new, "band", None),
                ),
                down=down,
                up=up,
                old={"band": getattr(old, "band", None)},
                new={"band": getattr(new, "band", None)},
                sources=[getattr(new, "src", "") or ""],
            ))
            return

        diff.ignored.append({**item, "reason": "brak reguły dla zmiany"})