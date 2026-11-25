"""Wykonywanie akcji: CoA / Disconnect, per router, z batchingiem.

v30:
  * "dead session": po pierwszym NAK (201/503) sesja jest zapamietywana w Redis
    (klucz dead:<kind>:<router>:<login>, TTL dead_session_ttl). Kolejne cykle
    NIE wysylaja pakietu, NIE zapisuja wpisu do ActionLog - tylko licznik
    self.dead_skips + wpis DEBUG. Nowa sesja (inny Acct-Session-Id / inne IP)
    automatycznie zdejmuje blokade,
  * Accel: wylacznie Telnet; monitor/dry-run nic nie wysyla i nic nie zapisuje.
"""
from __future__ import annotations

import time

from .client import extract_session_id
from .compare import Action
from .logger import Logger

MONITOR = "monitor"
DEAD_CAUSES = (201, 503, "201", "503")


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
        self.dead_ttl = int(cfg.get("dead_session_ttl", 3600))
        self.dry_run = bool((config or {}).get("dry_run", False))
        self.max_per_loop = int((cfg.get("queues", {}) or {}).get("max_per_loop", 100))
        self.default_method = str((cfg.get("disconnect") or {}).get("method")
                                  or "auto").lower()
        self.dead_skips = 0

    # ------------------------------------------------------------------ pomoc
    def reset_counters(self):
        self.dead_skips = 0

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
        """Acct-Session-Id: cache routera -> action.session_id -> raw."""
        if isinstance(session, dict):
            for key in ("session_id", "acct_session_id", "acctsessionid"):
                value = session.get(key)
                if value:
                    return str(value).strip()
            raw = session.get("raw") or {}
            if isinstance(raw, dict):
                for key in ("_session_id", "Accounting session ID"):
                    value = raw.get(key)
                    if value:
                        return str(value).strip()
        value = getattr(action, "session_id", None) if action is not None else None
        return str(value).strip() if value else None

    # ------------------------------------------------------------------ cooldown
    def _cooldown_key(self, action):
        return "cooldown:%s:%s" % (action.kind, action.ip)

    def _cooled(self, action):
        if self.state is None or not self.cooldown:
            return False
        try:
            return bool(self.state.get(self._cooldown_key(action)))
        except Exception as exc:
            self.logger.display("e3", "cooldown check: %s" % exc, "ACTION")
            return False

    def _mark_cooldown(self, action):
        if self.state is None or not self.cooldown:
            return
        try:
            self.state.set(self._cooldown_key(action), int(time.time()),
                           ttl=self.cooldown)
        except Exception as exc:
            self.logger.display("e3", "cooldown zapis: %s" % exc, "ACTION")

    # ------------------------------------------------------------------ dead session
    def _dead_key(self, action):
        return "dead:%s:%s:%s" % (str(action.kind or "?").lower(),
                                  str(action.router or "-").lower(),
                                  str(action.username or "").lower())

    def _dead_info(self, action):
        if self.state is None:
            return None
        try:
            return self.state.get_json(self._dead_key(action))
        except Exception:
            return None

    def _is_dead(self, action, session_id):
        info = self._dead_info(action)
        if not info:
            return False
        stored = info.get("session_id")
        if session_id and stored and str(stored) != str(session_id):
            return False          # nowa sesja po re-loginie -> probujemy
        if not session_id and str(info.get("ip") or "") != str(action.ip or ""):
            return False          # brak ID, ale inne IP -> nowa sesja
        return True

    def _mark_dead(self, action, session_id, cause):
        if self.state is None:
            return
        try:
            self.state.set_json(self._dead_key(action),
                                {"session_id": session_id, "ip": action.ip,
                                 "cause": cause, "ts": time.time()},
                                ttl=self.dead_ttl)
        except Exception as exc:
            self.logger.display("e3", "dead marker: %s" % exc, "ACTION")

    @staticmethod
    def _is_dead_cause(record):
        if record.get("error_cause") in DEAD_CAUSES:
            return True
        text = str(record.get("error") or "")
        return ("Session Context Not Found" in text
                or "Residual Session Context Removed" in text)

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
        groups, order = {}, []

        for index, action in enumerate(actions):
            session = self._session(action)
            cached_router = (session.get("router") or session.get("router_name")
                             or session.get("nas_router"))
            router_name = getattr(action, "router", None)
            router = self._router(router_name) if router_name else None
            if router is None and cached_router:
                router_name = cached_router
                router = self._router(router_name)
            if router is not None:
                action.router = router.name
                router_name = router.name

            key = str(router_name or "-").strip().lower()
            dedupe = (str(getattr(action, "kind", "")).lower(), key,
                      str(getattr(action, "ip", "")).lower(),
                      str(getattr(action, "username", "")).lower(),
                      getattr(action, "down", None), getattr(action, "up", None))
            if dedupe in seen:
                results[index] = {**action.to_dict(), "status": "skipped",
                                  "reason": "duplikat w tym samym cyklu",
                                  "method": self._resolve_method(action, router, method),
                                  "router": router_name, "duration_ms": 0}
                continue
            seen[dedupe] = index

            if key not in groups:
                groups[key] = {"router": router, "router_name": router_name,
                               "items": []}
                order.append(key)
            groups[key]["items"].append((index, action))

        remaining, used = [], 0
        for key in order:
            group = groups[key]
            items = group["items"]
            if used + len(items) > self.max_per_loop:
                allowed = max(0, self.max_per_loop - used)
                for index, action in items[allowed:]:
                    results[index] = {
                        **action.to_dict(), "status": "skipped",
                        "reason": "max_per_loop limit",
                        "method": self._resolve_method(action, group["router"], method),
                        "router": group["router_name"], "duration_ms": 0}
                items = items[:allowed]
                if len(items) < len(group["items"]):
                    self.logger.display("e1", "obcinam akcje do limitu %s"
                                        % self.max_per_loop, "ACTION")
            used += len(items)
            for index, action in items:
                remaining.append((index, action, group["router"],
                                  group["router_name"]))

        exec_groups, exec_order = {}, []
        for index, action, router, router_name in remaining:
            key = str(router_name or "-").strip().lower()
            if key not in exec_groups:
                exec_groups[key] = {"router": router, "router_name": router_name,
                                    "items": []}
                exec_order.append(key)
            exec_groups[key]["items"].append((index, action))

        for key in exec_order:
            group = exec_groups[key]
            items = group["items"]
            try:
                group_results = list(self._run_group(
                    group["router"], [a for _, a in items],
                    force=force, method=method) or [])
            except Exception as exc:
                self.logger.log("exception", "execute_all router=%s: %s"
                                % (group["router_name"] or "-", exc), "ACTION")
                group_results = [{**action.to_dict(), "status": "error",
                                  "error": "%s: %s" % (type(exc).__name__, exc),
                                  "router": group["router_name"]}
                                 for _, action in items]

            for position, (index, action) in enumerate(items):
                record = (dict(group_results[position])
                          if position < len(group_results)
                          and isinstance(group_results[position], dict)
                          else {**action.to_dict(), "status": "error",
                                "error": "brak wyniku dla akcji"})
                record.setdefault("kind", action.kind)
                record.setdefault("username", action.username)
                record.setdefault("login", action.username)
                record.setdefault("ip", action.ip)
                record.setdefault("router", group["router_name"])
                record.setdefault("method",
                                  self._resolve_method(action, group["router"], method))
                results[index] = record

        for index, record in enumerate(results):
            if record is None:
                results[index] = {**actions[index].to_dict(), "status": "error",
                                  "error": "brak wyniku wykonania akcji"}
        return results

    # ------------------------------------------------------------------ grupa
    def _run_group(self, router, actions, force=False, method=None):
        if not actions:
            return []

        records = []
        resolved = self._resolve_method(actions[0], router, method)
        router_name = name_of(router) or actions[0].router
        router_kind = str(getattr(router, "kind", "") or "").lower()
        monitor = (router is not None
                   and str(getattr(router, "mode", "") or "").lower() == MONITOR)

        # --- monitor / dry-run
        if monitor or self.dry_run:
            for action in actions:
                record = action.to_dict()
                record.update({
                    "router": router_name, "method": resolved,
                    "status": "reported" if monitor else "skipped",
                    "reason": ("monitor: raport bez wykonania" if monitor
                               else "dry_run: pakiet nie zostal wyslany"),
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
                    self.logger.display("2v", "MONITOR %s %s@%s -> %s (%s)"
                                        % (router_name or "-", action.username,
                                           action.ip, record["would"],
                                           action.reason or "-"), "ACTION")
                else:
                    self.logger.display("e1", "DRY-RUN %s %s@%s -> %s"
                                        % (action.kind, action.username,
                                           action.ip, record["would"]), "ACTION")
                    self._store(record)
                records.append(record)
            return records

        # --- accel: Telnet, jedno logowanie na router
        if router_kind == "accel":
            eligible, sessions = [], []
            for action in actions:
                if not force and self._cooled(action):
                    records.append({**action.to_dict(), "router": router_name,
                                    "method": "telnet", "status": "skipped",
                                    "reason": "cooldown", "duration_ms": 0})
                    continue
                session = self._session(action)
                eligible.append(action)
                sessions.append({
                    "username": action.username or session.get("username") or "",
                    "iface": session.get("iface") or "",
                    "pppoe_ip": action.ip,
                })
            if not sessions:
                return records

            try:
                bulk = router.terminate_batch(sessions,
                                              reason=actions[0].reason) or []
            except Exception as exc:
                bulk = [{"status": "error",
                         "error": "%s: %s" % (type(exc).__name__, exc)}
                        for _ in sessions]

            for index, action in enumerate(eligible):
                result = (bulk[index] if index < len(bulk)
                          and isinstance(bulk[index], dict)
                          else {"status": "error", "error": "brak wyniku terminate"})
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

        # --- huawei: RADIUS albo SSH cut
        for action in actions:
            started = time.time()
            record = action.to_dict()
            record.update({"router": router_name, "method": resolved})

            if not force and self._cooled(action):
                record.update({"status": "skipped", "reason": "cooldown",
                               "duration_ms": 0})
                self._store(record)
                records.append(record)
                continue

            session = self._session(action)
            session_id = self._session_id(session, action)

            if resolved == "radius" and self._is_dead(action, session_id):
                record.update({
                    "status": "skipped",
                    "reason": "dead session: wczesniejszy NAK (503/201)",
                    "duration_ms": 0,
                })
                self.dead_skips += 1
                self.logger.display("2v", "%s %s@%s: dead session - pomijam"
                                    % (action.kind, action.username, action.ip),
                                    "ACTION")
                records.append(record)
                continue

            try:
                if resolved == "ssh":
                    if router is None:
                        raise RuntimeError("brak routera do cut przez SSH")
                    out = router.cut_access_user(action.username) or {}
                    record.update({"status": out.get("status", "error"),
                                   "cut": out.get("cut"),
                                   "output": out.get("output"),
                                   "error": out.get("error")})
                elif resolved == "radius":
                    if self.radius is None:
                        raise RuntimeError("brak klienta RADIUS")
                    if action.kind == "coa":
                        out = self.radius.coa(action.username, action.down,
                                              action.up, router=router_name
                                              or action.router, ip=action.ip,
                                              session_id=session_id)
                    else:
                        out = self.radius.disconnect(action.username,
                                                     router=router_name
                                                     or action.router,
                                                     ip=action.ip,
                                                     session_id=session_id)
                    if not isinstance(out, dict):
                        raise RuntimeError("RadiusControl zwrocil nieprawidlowy wynik")
                    record.update(out)
                else:
                    raise RuntimeError("nieobslugiwana metoda: %s" % resolved)
            except Exception as exc:
                record.update({"status": "error",
                               "error": "%s: %s" % (type(exc).__name__, exc)})

            record.setdefault("username", action.username)
            record.setdefault("login", action.username)
            record.setdefault("ip", action.ip)
            record.setdefault("router", router_name)
            record.setdefault("kind", action.kind)
            record["method"] = resolved
            record["duration_ms"] = int((time.time() - started) * 1000)

            if record.get("status") == "ok":
                self._mark_cooldown(action)
                self._store(record)
            elif self._is_dead_cause(record):
                # pierwszy NAK zostaje w historii + blokada na dead_ttl
                self._mark_dead(action, session_id, record.get("error_cause"))
                self._store(record)
            else:
                self._store(record)

            level = "p2" if record.get("status") == "ok" else "e2"
            self.logger.display(level, "%s %s@%s router=%s via %s: %s"
                                % (action.kind, action.username, action.ip,
                                   router_name or "-", resolved,
                                   record.get("status")), "ACTION")
            if record.get("error"):
                self.logger.display("e2", "  blad: %s" % record["error"], "ACTION")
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