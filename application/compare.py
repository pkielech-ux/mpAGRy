"""Porównanie sesji router <-> baza.

Reguły:
  * band: huawei -> CoA; accel/enforce -> terminate przez executor (Telnet)
  * IPv4/IPv6/PD/login -> disconnect; accel/enforce -> terminate przez Telnet
  * router_mode=monitor -> tylko raport, nigdy akcja ani ActionLog
  * pozostałe zmiany -> ignorowane
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field

from .client import extract_session_id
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
        return f"<Action {self.kind} {self.username}@{self.ip} ({self.reason})>"


class Diff:
    def __init__(self):
        self.actions: list[Action] = []
        self.monitored: list[dict] = []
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
            current = (
                existing.kind,
                str(existing.router or "").lower(),
                str(existing.ip or "").lower(),
                str(existing.username or "").lower(),
                existing.down,
                existing.up,
            )
            if current == key:
                return
        self.actions.append(action)

    def to_dict(self):
        return {
            "ts": time.time(),
            "orphan_policy": self.orphan_policy,
            "actions": [a.to_dict() for a in self.actions],
            "monitored": self.monitored[:200],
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
        mon = f" monitor={len(self.monitored)}" if self.monitored else ""
        return (
            f"coa={coa} disconnect={dis}{mon} ignored={len(self.ignored)} "
            f"missing_db={len(self.missing)} orphaned={len(self.orphaned)}"
            + (f" BLOCKED:{self.blocked_reason}" if self.blocked_reason else "")
        )


class Comparator:
    def __init__(self, config: dict, logger=None):
        self.config = config or {}
        self.logger = logger or Logger()
        self._ipv6_unknown = 0

        cfg = (config or {}).get("pppoe", {}) or {}

        self.reconnect_on = set(
            cfg.get("reconnect_on", ["pppoe_ip6", "pppoe_ip6_dp", "username"])
        )

        policy = str(
            cfg.get("orphan_policy")
            or ("terminate" if cfg.get("disconnect_missing", False) else "report")
        ).lower()
        self.orphan_policy = (
            policy if policy in ("report", "terminate", "ignore") else "report"
        )
        self.disconnect_missing = self.orphan_policy == "terminate"

        self.coa_min_uptime = int(cfg.get("coa_min_uptime", 0))
        self.min_uptime = int(cfg.get("min_uptime", 300))

        guard = cfg.get("missing_guard", {}) or {}
        self.guard_enabled = bool(guard.get("enabled", True))
        self.guard_max = int(guard.get("max_actions", 25))
        self.guard_ratio = float(guard.get("max_ratio", 0.30))

        # Diagnostyka porównania. Nie wpływa na decyzje.
        self.compare_debug = bool(cfg.get("compare_debug", False))
        self.debug_ident = str(cfg.get("debug_ident") or "").strip().lower()

    # ------------------------------------------------------------------ narzędzia
    @staticmethod
    def _import_deepdiff():
        try:
            from deepdiff import DeepDiff
            return DeepDiff
        except ImportError as exc:
            raise RuntimeError(
                "Brak biblioteki deepdiff - pip install deepdiff"
            ) from exc

    @staticmethod
    def _norm6(value):
        if not value:
            return None
        try:
            net = ipaddress.ip_network(str(value).lower(), strict=False)
        except ValueError:
            return str(value).lower()
        # '/0' = dane smieciowe (NE8000 'Released'); '::/0' zeruje adres
        if net.prefixlen == 0:
            return None
        return str(net)

    @staticmethod
    def _norm4(value):
        if value in (None, ""):
            return None
        try:
            return str(ipaddress.ip_interface(str(value).strip()).ip)
        except ValueError:
            try:
                return str(ipaddress.ip_address(str(value).strip()))
            except ValueError:
                return str(value).strip().lower()

    @staticmethod
    def _norm_band(value):
        if value in (None, ""):
            return None
        try:
            down, up = str(value).strip().split("/", 1)
            return "%s/%s" % (int(float(down)), int(float(up)))
        except (ValueError, TypeError):
            return str(value).strip()

    @staticmethod
    def _session_id_of(client):
        sid = (
            getattr(client, "session_id", None)
            or getattr(client, "acct_session_id", None)
        )
        if sid:
            return str(sid).strip()
        return extract_session_id(getattr(client, "raw", None) or {})

    def _comparable(self, client):
        """Tylko pola biznesowe; żadnych timestampów ani danych diagnostycznych."""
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

    def _debug_compare(self, ip, old, new, fields):
        """Log tylko przy compare_debug=true albo dla debug_ident."""
        old_login = str(getattr(old, "username", "") or "").lower()
        new_login = str(getattr(new, "username", "") or "").lower()
        wanted = self.debug_ident

        if not self.compare_debug and wanted not in (
            str(ip).lower(), old_login, new_login
        ):
            return

        self.logger.display(
            "e1",
            "COMPARE DEBUG %s | band %r -> %r | kind=%s mode=%s | fields=%s"
            % (
                ip,
                getattr(old, "band", None),
                getattr(new, "band", None),
                getattr(old, "router_kind", None),
                getattr(old, "router_mode", None),
                sorted(fields),
            ),
            "COMPARE",
        )

    def _deepdiff_fields(self, left, right):
        """DeepDiff -> {nazwa_pola: zmiana}."""
        DeepDiff = self._import_deepdiff()
        dd = DeepDiff(left, right, verbose_level=0, ignore_order=True)

        changes = {}
        changes.update(dd.get("values_changed", {}) or {})
        changes.update(dd.get("type_changes", {}) or {})

        for path, value in (dd.get("dictionary_item_added", {}) or {}).items():
            changes[path] = {"old_value": None, "new_value": value}
        for path, value in (dd.get("dictionary_item_removed", {}) or {}).items():
            changes[path] = {"old_value": value, "new_value": None}

        fields = {}
        for path, change in changes.items():
            match = FIELD_RE.search(str(path))
            name = match.group(1) if match else str(path)
            fields[name] = change
        return fields

    # ------------------------------------------------------------------ porównanie zbiorów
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
                login = str(
                    getattr(client, "username", "") or ""
                ).strip().lower()
                if login:
                    index.setdefault(login, []).append(ip)
            return index

        actual_logins = login_index(actual)
        desired_logins = login_index(desired)
        paired = []

        # Zmiana IPv4: dopasowanie po unikalnym loginie.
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

        if self._ipv6_unknown:
            self.logger.display(
                "2v", "IPv6: pomijam porownanie dla %d sesji "
                      "(brak wartosci po jednej stronie)"
                      % self._ipv6_unknown, "COMPARE")
            self._ipv6_unknown = 0


        for old_ip, old_client, new_client in paired:
            self._compare_pair(old_ip, old_client, new_client, diff)

        # Router ma sesję, której nie ma w źródłach.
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
                    "niepełne dane (padło źródło/router) - pomijam akcje dla sierot"
                )
            elif self.orphan_policy == "report":
                diff.reported_orphans = diff.orphaned[:200]
            elif self.orphan_policy == "terminate":
                enforceable = [
                    ip for ip in orphaned
                    if str(
                        getattr(actual[ip], "router_mode", "enforce") or ""
                    ).lower() != "monitor"
                ]

                too_many = len(enforceable) > self.guard_max
                too_large_ratio = (
                    len(enforceable) > self.guard_ratio * max(1, len(actual))
                )

                if self.guard_enabled and (too_many or too_large_ratio):
                    diff.blocked_reason = (
                        "guard: %s sierot z %s sesji"
                        % (len(enforceable), len(actual))
                    )
                    self.logger.display("e1", diff.blocked_reason, "COMPARE")
                else:
                    for ip in enforceable:
                        client = actual[ip]
                        diff.add(Action(
                            "disconnect",
                            getattr(client, "username", ""),
                            ip,
                            getattr(client, "router", None),
                            "sesja nie występuje w źródłach DB",
                            session_id=self._session_id_of(client),
                        ))

        for ip in sorted(desired_left):
            client = desired[ip]
            diff.missing.append({
                "ip": ip,
                "username": getattr(client, "username", ""),
                "src": getattr(client, "src", None),
            })

        # Disconnect ma priorytet nad CoA dla tego samego IP.
        disconnected = {
            action.ip for action in diff.actions
            if action.kind == "disconnect"
        }
        diff.actions = [
            action for action in diff.actions
            if not (action.kind == "coa" and action.ip in disconnected)
        ]
        return diff

    # ------------------------------------------------------------------ porównanie pary
    def _compare_pair(self, ip, old, new, diff: Diff):
        left = self._comparable(old)
        right = self._comparable(new)
        # Brak/nieznana wartosc po ktorejkolwiek stronie = "nie wiem",
        # a nie "zmiana". Inaczej jeden smieciowy odczyt rozlacza sesje.
        for field in ("pppoe_ip6", "pppoe_ip6_dp"):
            if left.get(field) is None or right.get(field) is None:
                left.pop(field, None)
                right.pop(field, None)
                self._ipv6_unknown += 1

        # Nie wolno generować CoA z powodu braku prędkości po jednej stronie.
        if left["band"] is None or right["band"] is None:
            left.pop("band", None)
            right.pop("band", None)

        fields = self._deepdiff_fields(left, right)

        # Zabezpieczenie: decyzja biznesowa nie może zależeć wyłącznie
        # od ścieżki/parsowania wyniku DeepDiff.
        if not fields:
            fields = {
                name: {
                    "old_value": left[name],
                    "new_value": right[name],
                }
                for name in left
                if name in right and left[name] != right[name]
            }

        if not fields:
            return

        item = {
            "ip": ip,
            "username": getattr(new, "username", ""),
            "router": getattr(old, "router", None),
            "fields": sorted(fields),
        }
        diff.changed.append(item)

        self._debug_compare(ip, old, new, fields)

        router_mode = str(
            getattr(old, "router_mode", "enforce") or ""
        ).lower()
        router_kind = str(
            getattr(old, "router_kind", "") or ""
        ).lower()
        sid = self._session_id_of(old)

        # Monitor: tylko raport, bez akcji i bez zadań wykonawczych.
        if router_mode == "monitor":
            if (
                "band" in fields
                and router_kind == "accel"
                and getattr(new, "started", None) is False
            ):
                return

            reason = (
                "band %s -> %s"
                % (getattr(old, "band", None), getattr(new, "band", None))
                if "band" in fields
                else "zmiana %s" % ", ".join(sorted(fields))
            )
            diff.monitored.append({
                "ip": ip,
                "username": getattr(new, "username", ""),
                "router": getattr(old, "router", None),
                "reason": reason,
            })
            return

        # IPv4 / IPv6 / PD / login -> disconnect.
        for field_name in ("pppoe_ip", "pppoe_ip6", "pppoe_ip6_dp", "username"):
            if field_name not in fields:
                continue
            if field_name != "pppoe_ip" and field_name not in self.reconnect_on:
                continue

            try:
                uptime = int(getattr(old, "uptime", 0) or 0)
            except (TypeError, ValueError):
                uptime = 0

            if uptime and uptime < self.min_uptime:
                diff.ignored.append({
                    **item,
                    "reason": "young session (%ss < %ss)"
                              % (uptime, self.min_uptime),
                })
                self.logger.display(
                    "e3", "%s młoda sesja (%ss) - czekam" % (ip, uptime),
                    "COMPARE",
                )
                return

            diff.add(Action(
                "disconnect",
                getattr(new, "username", ""),
                ip,
                getattr(old, "router", None),
                "zmiana %s" % field_name,
                session_id=sid,
                old=left,
                new=right,
                sources=[
                    getattr(new, "src", "") or "",
                    getattr(old, "src", "") or "",
                ],
            ))
            return

        # Zmiana prędkości -> CoA dla Huawei; executor accel zrobi Telnet.
        if "band" in fields:
            if (
                router_kind == "accel"
                and getattr(new, "started", None) is False
            ):
                diff.ignored.append({
                    **item,
                    "reason": "klient zablokowany; pomijam zmianę prędkości accel",
                })
                return

            down, up = new.band_pair()
            if down is None or up is None:
                diff.ignored.append({
                    **item,
                    "reason": "brak poprawnych wartości band",
                })
                return

            try:
                uptime = int(getattr(old, "uptime", 0) or 0)
            except (TypeError, ValueError):
                uptime = 0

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
                "band %s -> %s"
                % (getattr(old, "band", None), getattr(new, "band", None)),
                down=down,
                up=up,
                session_id=sid,
                old={"band": getattr(old, "band", None)},
                new={"band": getattr(new, "band", None)},
                sources=[getattr(new, "src", "") or ""],
            ))
            return

        diff.ignored.append({**item, "reason": "brak reguły dla zmiany"})