"""Wykonywanie akcji: CoA / Disconnect, per router, z batchingiem.

Zasady:
  * accel-ppp (kind=accel): jedno logowanie telnet na router, potem terminate
    dla kazdej sesji (iface lub username). CoA na accel = terminate (reauth).
    Nigdy nie wysyla pakietow RADIUS do accel-ppp.
  * huawei (kind=huawei): CoA/DM przez RADIUS (lub SSH cut access-user przy
    jawnie wybranej metodzie ssh). Acct-Session-Id brane najpierw z cache
    routera, a awaryjnie z radacct.
  * router w trybie "monitor": ZADNA akcja nie jest wysylana i nic nie trafia
    do ActionLog (jedynie informacja w logu procesu).
"""
from __future__ import annotations

import time

from .client import extract_session_id
from .compare import Action
from .logger import Logger

MONITOR = "monitor"


class ActionExecutor:
    def __init__(self, config, logger=None, radius=None, state=None,
                 action_log=None, routers=None, cache=None):
        self.config = config or {}
        self.logger = logger or Logger()
        self.radius = radius
        self.state = state
        self.action_log = action_log
        self.routers = routers
        self.cache = cache
        cfg = (config or {}).get("pppoe", {}) or {}
        self.cooldown = int(cfg.get("action_cooldown", 600))
        self.dry_run = bool((config or {}).get("dry_run", False))
        self.max_per_loop = int((cfg.get("queues", {}) or {}).get("max_per_loop", 100))
        self.default_method = str((cfg.get("disconnect") or {}).get("method")
                                  or "auto").lower()

    # ------------------------------------------------------------------ router i sesja
    def _router(self, name):
        if self.routers is None or not name:
            return None
        getter = getattr(self.routers, "get", None)
        return getter(name) if callable(getter) else None

    def _session(self, action):
        if self.cache is None:
            return {}
        try:
            if getattr(action, "ip", None):
                found = self.cache.get(action.ip)
                if found:
                    return found
            if getattr(action, "username", None):
                by_login = self.cache.by_login(action.username)
                if by_login:
                    return by_login[0]
        except Exception:
            pass
        return {}

    @staticmethod
    def _session_id(session, action=None):
        """Acct-Session-Id: action.session_id -> cache -> raw → None."""
        if action is not None:
            sid = getattr(action, "session_id", None)
            if sid:
                return str(sid).strip()
        if not isinstance(session, dict):
            return None
        for key in ("session_id", "acct_session_id", "acctsessionid"):
            value = session.get(key)
            if value:
                return str(value).strip()
        raw = session.get("raw") or {}
        if isinstance(raw, dict):
            for key in ("_session_id", "Accounting session ID", "acct-session-id"):
                value = raw.get(key)
                if value:
                    return str(value).strip()
        return None
    # ------------------------------------------------------------------ cooldown
    def _cooldown_key(self, action):
        return "cooldown:%s:%s" % (action.kind, action.ip)

    def _cooled(self, action):
        if self.state is None or not self.cooldown:
            return False
        try:
            return bool(self.state.get(self._cooldown_key(action)))
        except Exception as exc:
            self.logger.display("e3", "cooldown check pominiety: %s" % exc, "ACTION")
            return False
    # ------------------------------------------------------------------ dead session
    def _dead_key(self, action):
        return "dead:%s:%s:%s" % (
            action.router or "-",
            str(action.username or "").lower(),
            str(getattr(action, "session_id", "") or "-"),
        )

    def _is_dead(self, action):
        if self.state is None:
            return False
        try:
            return bool(self.state.get(self._dead_key(action)))
        except Exception:
            return False

    def _mark_dead(self, action, seconds=None):
        """CoA-NAK 503 / 201 = router nie ma sesji - nie ponawiaj przez N sekund."""
        if self.state is None:
            return
        ttl = int(seconds or 1800)
        try:
            self.state.set(self._dead_key(action), int(time.time()), ttl=ttl)
        except Exception as exc:
            self.logger.display("e3", "dead mark: %s" % exc, "ACTION")

    def _mark_cooldown(self, action):
        if self.state is None or not self.cooldown:
            return
        try:
            self.state.set(
                self._cooldown_key(action),
                int(time.time()),
                ttl=self.cooldown,
            )
        except Exception as exc:
            self.logger.display("e3", "cooldown zapis pominiety: %s" % exc, "ACTION")

    # ------------------------------------------------------------------ metody
    def _resolve_method(self, action, router, method):
        if router is not None and getattr(router, "kind", "") == "accel":
            return "telnet"

        requested = str(method or self.default_method or "auto").lower()

        if action.kind == "coa":
            return "radius"

        if requested in ("auto", ""):
            return "radius"
        if requested in ("ssh", "router", "cut"):
            return "ssh"
        if requested in ("radius", "disconnect", "coa"):
            return "radius"
        return "radius"

    # ------------------------------------------------------------------ pojedyncza
    def execute(self, action, force=False, method=None):
        started = time.time()
        result = self.execute_all([action], force=force, method=method)
        record = result[0] if result else action.to_dict()
        record.setdefault("duration_ms", int((time.time() - started) * 1000))
        return record

    # ------------------------------------------------------------------ wsad
    def execute_all(self, actions, force=False, method=None):
        actions = list(actions or [])
        if not actions:
            return []

        results = [None] * len(actions)
        seen = {}
        unique_by_router = {}
        router_order = []

        for index, action in enumerate(actions):
            session = self._session(action)
            action_router = getattr(action, "router", None)
            cached_router = (
                session.get("router")
                or session.get("router_name")
                or session.get("nas_router")
            )
            router_name = action_router
            configured_router = self._router(router_name) if router_name else None
            if configured_router is None and cached_router:
                router_name = cached_router
                configured_router = self._router(router_name)

            if configured_router is not None:
                action.router = configured_router.name
                router_name = configured_router.name

            router_key = str(router_name or "-").strip().lower()
            dedupe_key = (
                str(getattr(action, "kind", "") or "").lower(),
                router_key,
                str(getattr(action, "ip", "") or "").strip().lower(),
                str(getattr(action, "username", "") or "").strip().lower(),
                getattr(action, "down", None),
                getattr(action, "up", None),
            )

            if dedupe_key in seen:
                results[index] = {
                    **action.to_dict(),
                    "status": "skipped",
                    "reason": "duplikat w tym samym cyklu",
                    "method": self._resolve_method(action, configured_router, method),
                    "router": router_name,
                    "duration_ms": 0,
                }
                continue

            seen[dedupe_key] = index

            if router_key not in unique_by_router:
                unique_by_router[router_key] = {
                    "router": configured_router,
                    "router_name": router_name,
                    "items": [],
                }
                router_order.append(router_key)

            unique_by_router[router_key]["items"].append((index, action))

        remaining = []
        for router_key in router_order:
            group = unique_by_router[router_key]
            router = group["router"]
            items = group["items"]

            if len(remaining) + len(items) > self.max_per_loop:
                allowed = max(0, self.max_per_loop - len(remaining))
                rejected = items[allowed:]
                items = items[:allowed]

                for index, action in rejected:
                    results[index] = {
                        **action.to_dict(),
                        "status": "skipped",
                        "reason": "max_per_loop limit",
                        "method": self._resolve_method(action, router, method),
                        "router": group["router_name"],
                        "duration_ms": 0,
                    }

                if rejected:
                    self.logger.display(
                        "e1",
                        "obcinam akcje do limitu max_per_loop=%s" % self.max_per_loop,
                        "ACTION",
                    )

            remaining.extend(
                (index, action, router, group["router_name"])
                for index, action in items
            )

        executable_groups = {}
        executable_order = []

        for index, action, router, router_name in remaining:
            key = str(router_name or "-").strip().lower()
            if key not in executable_groups:
                executable_groups[key] = {
                    "router": router,
                    "router_name": router_name,
                    "items": [],
                }
                executable_order.append(key)
            executable_groups[key]["items"].append((index, action))

        for key in executable_order:
            group = executable_groups[key]
            group_items = group["items"]
            group_actions = [action for _, action in group_items]

            try:
                group_results = self._run_group(
                    group["router"],
                    group_actions,
                    force=force,
                    method=method,
                )
                group_results = list(group_results or [])
            except Exception as exc:
                self.logger.log(
                    "exception",
                    "execute_all router=%s: %s" % (group["router_name"] or "-", exc),
                    "ACTION",
                )
                group_results = [
                    {
                        **action.to_dict(),
                        "status": "error",
                        "method": self._resolve_method(action, group["router"], method),
                        "router": group["router_name"],
                        "error": "%s: %s" % (type(exc).__name__, exc),
                    }
                    for action in group_actions
                ]

            for position, (index, action) in enumerate(group_items):
                if position < len(group_results) and isinstance(group_results[position], dict):
                    record = dict(group_results[position])
                else:
                    record = {
                        **action.to_dict(),
                        "status": "error",
                        "method": self._resolve_method(action, group["router"], method),
                        "router": group["router_name"],
                        "error": "executor nie zwrócił wyniku dla tej akcji",
                    }

                record.setdefault("kind", action.kind)
                record.setdefault("username", action.username)
                record.setdefault("login", action.username)
                record.setdefault("ip", action.ip)
                record.setdefault("router", group["router_name"])
                record.setdefault(
                    "method",
                    self._resolve_method(action, group["router"], method),
                )
                results[index] = record

        for index, record in enumerate(results):
            if record is None:
                action = actions[index]
                results[index] = {
                    **action.to_dict(),
                    "status": "error",
                    "error": "brak wyniku wykonania akcji",
                    "duration_ms": 0,
                }

        return results

    def _run_group(self, router, actions, force=False, method=None):
        if not actions:
            return []

        records = []
        resolved = self._resolve_method(actions[0], router, method)
        router_name = name_of(router) or actions[0].router
        router_kind = str(getattr(router, "kind", "") or "").lower()
        monitor = (
            router is not None
            and str(getattr(router, "mode", "") or "").lower() == MONITOR
        )

        # Monitor lub dry-run: nic nie wysyłamy
        if monitor or self.dry_run:
            for action in actions:
                record = action.to_dict()
                record.update({
                    "router": router_name,
                    "method": resolved,
                    "status": "reported" if monitor else "skipped",
                    "reason": (
                        "monitor: raport bez wykonania"
                        if monitor
                        else "dry_run: pakiet/komenda nie został wysłany"
                    ),
                    "duration_ms": 0,
                })

                if router_kind == "accel":
                    record["would"] = "terminate przez Telnet"
                elif action.kind == "coa":
                    record["would"] = "CoA przez RADIUS"
                elif resolved == "ssh":
                    record["would"] = "cut access-user przez SSH"
                else:
                    record["would"] = "Disconnect-Request przez RADIUS"

                if monitor:
                    self.logger.display(
                        "2v",
                        "MONITOR %s %s@%s -> %s (%s)"
                        % (
                            router_name or "-",
                            action.username,
                            action.ip,
                            record["would"],
                            action.reason or "-",
                        ),
                        "ACTION",
                    )
                else:
                    self.logger.display(
                        "e1",
                        "DRY-RUN %s %s@%s router=%s -> %s"
                        % (
                            action.kind,
                            action.username,
                            action.ip,
                            router_name or "-",
                            record["would"],
                        ),
                        "ACTION",
                    )
                    self._store(record)

                records.append(record)

            return records

        # Accel w trybie enforce: wyłącznie Telnet terminate (jedno logowanie na router)
        if router_kind == "accel":
            eligible_actions = []
            sessions = []

            for action in actions:
                if not force and self._cooled(action):
                    record = action.to_dict()
                    record.update({
                        "router": router_name,
                        "method": "telnet",
                        "status": "skipped",
                        "reason": "cooldown: pominięto powtórną akcję",
                        "duration_ms": 0,
                    })
                    self._store(record)
                    records.append(record)
                    continue

                session = self._session(action)
                eligible_actions.append(action)
                sessions.append({
                    "username": action.username or session.get("username") or "",
                    "iface": session.get("iface") or "",
                    "pppoe_ip": action.ip,
                })

            if not sessions:
                return records

            try:
                bulk_results = router.terminate_batch(
                    sessions,
                    reason=actions[0].reason,
                ) or []
            except Exception as exc:
                error = "%s: %s" % (type(exc).__name__, exc)
                bulk_results = [
                    {
                        "login": session.get("username", ""),
                        "username": session.get("username", ""),
                        "ip": session.get("pppoe_ip", ""),
                        "router": router_name,
                        "method": "telnet",
                        "status": "error",
                        "error": error,
                    }
                    for session in sessions
                ]

            for index, action in enumerate(eligible_actions):
                result = (
                    bulk_results[index]
                    if index < len(bulk_results) and isinstance(bulk_results[index], dict)
                    else {
                        "status": "error",
                        "error": "brak wyniku z router.terminate_batch()",
                    }
                )

                record = action.to_dict()
                record.update(result)
                record.setdefault("username", action.username)
                record.setdefault("login", action.username)
                record.setdefault("ip", action.ip)
                record.setdefault("router", router_name)
                record["kind"] = "terminate"
                record["method"] = "telnet"
                record.setdefault("duration_ms", 0)

                if record.get("status") == "ok":
                    self._mark_cooldown(action)

                if record.get("status") != "reported":
                    self._store(record)

                records.append(record)

            return records

        # Huawei: CoA/DM przez RADIUS lub cut przez SSH
        for action in actions:
            started = time.time()
            record = action.to_dict()
            record.update({
                "router": router_name,
                "method": resolved,
            })

            if not force and self._is_dead(action):
                record.update({
                    "status": "skipped",
                    "reason": "dead session: wczesniejszy NAK (503/201)",
                    "duration_ms": 0,
                })
                self._store(record)
                records.append(record)
                self.logger.display(
                    "2v", "%s %s@%s: pomijam (sesja oznaczona jako nieistniejaca)"
                          % (action.kind, action.username, action.ip), "ACTION")
                continue

            if not force and self._cooled(action):
                record.update({
                    "status": "skipped",
                    "reason": "cooldown: pominięto powtórną akcję",
                    "duration_ms": int((time.time() - started) * 1000),
                })
                self._store(record)
                records.append(record)
                continue

            try:
                if resolved == "ssh":
                    if router is None:
                        raise RuntimeError("brak routera Huawei do wykonania cut przez SSH")

                    out = router.cut_access_user(action.username) or {}
                    record.update({
                        "status": out.get("status", "error"),
                        "cut": out.get("cut"),
                        "output": out.get("output"),
                        "error": out.get("error"),
                    })

                elif resolved == "radius":
                    if self.radius is None:
                        raise RuntimeError("brak klienta RADIUS")

                    session = self._session(action)
                    session_id = self._session_id(session, action)

                    if action.kind == "coa":
                        out = self.radius.coa(
                            action.username,
                            action.down,
                            action.up,
                            router=router_name or action.router,
                            ip=action.ip,
                            session_id=session_id,
                        )
                    else:
                        out = self.radius.disconnect(
                            action.username,
                            router=router_name or action.router,
                            ip=action.ip,
                            session_id=session_id,
                        )

                    if isinstance(out, dict):
                        record.update(out)
                    else:
                        raise RuntimeError("RadiusControl zwrócił nieprawidłowy wynik")
                else:
                    raise RuntimeError("nieobsługiwana metoda akcji: %s" % resolved)

            except Exception as exc:
                record.update({
                    "status": "error",
                    "error": "%s: %s" % (type(exc).__name__, exc),
                })

            record.setdefault("username", action.username)
            record.setdefault("login", action.username)
            record.setdefault("ip", action.ip)
            record.setdefault("router", router_name)
            record.setdefault("kind", action.kind)
            record["method"] = resolved
            record["duration_ms"] = int((time.time() - started) * 1000)

            status = str(record.get("status") or "").lower()
            reply_code = record.get("code")
            err = str(record.get("error") or "").lower()

            if status == "ok":
                self._mark_cooldown(action)
            elif status == "error" and (
                    reply_code in (42, 45)  # Disconnect-NAK / CoA-NAK
                    or "session context not found" in err  # 503
                    or "(503)" in err
                    or "(201)" in err):  # Residual Session Removed
                self._mark_dead(action)
                self.logger.display(
                    "e3", "%s %s@%s: NAK (%s) - martwa sesja na %ss"
                          % (action.kind, action.username, action.ip,
                             reply_code or err[:40],
                             (self.config.get("pppoe", {}) or {}).get("dead_session_ttl", 1800)),
                    "ACTION")
            else:
                self._mark_cooldown(action)

            level = "p2" if record.get("status") == "ok" else "e2"
            self.logger.display(
                level,
                "%s %s@%s router=%s via %s: %s"
                % (
                    action.kind,
                    action.username,
                    action.ip,
                    router_name or "-",
                    resolved,
                    record.get("status"),
                ),
                "ACTION",
            )

            if record.get("error"):
                self.logger.display("e2", "  błąd: %s" % record["error"], "ACTION")

            self._store(record)
            records.append(record)

        return records

    # ------------------------------------------------------------------ log
    def _store(self, record):
        record["method"] = record.get("method") or self.default_method
        record["login"] = record.get("login") or record.get("username") or ""
        if self.action_log is not None:
            try:
                self.action_log.add(record)
            except Exception:
                pass


def name_of(router):
    return getattr(router, "name", None) if router is not None else None