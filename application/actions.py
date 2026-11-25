"""application/actions.py

Wykonywanie akcji: CoA / Disconnect / terminate - per router, z batchingiem.

Zasady:
  * accel-ppp (kind=accel): JEDNO logowanie telnet na router, potem terminate
    dla każdej sesji (iface lub username). Nigdy RADIUS.
  * huawei (kind=huawei): CoA/DM przez RADIUS (albo SSH cut, gdy jawnie
    wybrano). Acct-Session-Id brane najpierw z cache routera, awaryjnie
    z radacct (robi to RadiusControl.resolve()).
  * router w trybie "monitor": nic nie wysylamy - tylko log procesu.
  * "skipped" i "reported" NIE trafiaja do ActionLog (czysty /actions).

Liczniki (v31):
  * ActionExecutor.reset_counters()  - wolane na poczatku kazdego cyklu
    w PPP.poll_once(); zeruje liczniki biezacego cyklu.
  * ActionExecutor.counters          - dict-podobny (_Counters) z dostepem
    przez atrybut: counters["coa"] == counters.coa
  * aliasy: executor.coa / .disconnect / .terminate / .skipped / .ok /
    .error / .errors / .reported / .total - zawsze int (0 gdy brak)
  * ActionExecutor.counters_snapshot() / stats() / summary() - gotowe do
    logu i do /status.

Poprawki (v30) zachowane:
  * dead session: NAK 503/201 blokuje powtorki na dead_session_ttl (30 min)
  * error backoff: inne bledy wstrzymuja retry na error_retry_ttl (5 min)
  * dedupe + dokladnie 1:1 mapowanie wynikow (kolejnosc jak diff.actions)
"""
from __future__ import annotations

import threading
import time

from .client import extract_session_id
from .compare import Action
from .logger import Logger

MONITOR = "monitor"

DEAD_MARKERS = ("503", "201", "session context not found",
                "residual session context", "dead session")

KINDS = ("coa", "disconnect", "terminate")
STATUSES = ("ok", "error", "skipped", "reported")


# ------------------------------------------------------------------ liczniki
class _Counters(dict):
    """dict z dostepem przez atrybut; brak klucza => 0 (bez KeyError)."""

    def __init__(self):
        super().__init__({name: 0 for name in KINDS + STATUSES + ("total",)})
        self._lock = threading.RLock()

    # --- atrybuty
    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return int(self.get(name, 0))

    def __setattr__(self, name, value):
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            self[name] = int(value or 0)

    # --- operacje
    def incr(self, name, amount=1):
        with self._lock:
            self[name] = int(self.get(name, 0)) + int(amount)
            return self[name]

    def reset(self):
        with self._lock:
            for key in list(self.keys()):
                self[key] = 0
        return self

    def snapshot(self):
        with self._lock:
            return {key: int(value) for key, value in self.items()}


class ActionExecutor:
    # nazwy, ktore ActionExecutor udostepnia jako atrybuty (aliasy licznikow)
    PROPERTIES = KINDS + STATUSES + ("total",)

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
        self.dead_ttl = int(cfg.get("dead_session_ttl", 1800))
        self.error_ttl = int(cfg.get("error_retry_ttl", 300))
        self.dry_run = bool((config or {}).get("dry_run", False))
        self.max_per_loop = int((cfg.get("queues", {}) or {}).get(
            "max_per_loop", 100))
        self.default_method = str((cfg.get("disconnect") or {}).get("method")
                                  or "auto").lower()

        # liczniki biezacego cyklu (reset_counters() na starcie poll_once)
        self.counters = _Counters()
        self.last_error = None
        self.last_action_at = None

    # ------------------------------------------------------------------ liczniki API
    def reset_counters(self):
        """Zeruje liczniki cyklu. Zwraca self (wygodne: ex.reset_counters())."""
        self.counters.reset()
        self.last_error = None
        return self

    # stara/alternatywna nazwa - niektore moduly wolaja reset_stats()
    reset_stats = reset_counters

    def counters_snapshot(self):
        return self.counters.snapshot()

    def stats(self):
        data = self.counters.snapshot()
        data["last_action_at"] = self.last_action_at
        data["last_error"] = self.last_error
        data["dry_run"] = self.dry_run
        data["cooldown"] = self.cooldown
        data["dead_session_ttl"] = self.dead_ttl
        return data

    def summary(self):
        """'coa=1 disconnect=4 terminate=0 skipped=7 error=1' - do logu."""
        data = self.counters.snapshot()
        parts = ["%s=%d" % (name, data.get(name, 0)) for name in KINDS]
        parts.append("skipped=%d" % data.get("skipped", 0))
        parts.append("error=%d" % data.get("error", 0))
        if data.get("reported"):
            parts.append("reported=%d" % data["reported"])
        return " ".join(parts)

    def __getattr__(self, name):
        """executor.coa / .skipped / .errors / .total -> int (0 gdy brak).

        Tylko nazwy licznikow; reszta zachowuje sie normalnie (AttributeError),
        zeby nie maskowac literowek w kodzie.
        """
        counters = self.__dict__.get("counters")
        if counters is not None:
            if name in ActionExecutor.PROPERTIES:
                return int(counters.get(name, 0))
            if name == "errors":            # czesty alias
                return int(counters.get("error", 0))
        raise AttributeError(name)

    def _count(self, record):
        kind = str(record.get("kind") or "").lower()
        status = str(record.get("status") or "").lower()
        self.counters.incr("total")
        if kind in KINDS:
            self.counters.incr(kind)
        if status in STATUSES:
            self.counters.incr(status)
        if status == "error" and record.get("error"):
            self.last_error = str(record["error"])[:300]
        if status in ("ok", "error"):
            self.last_action_at = time.time()
        return record

    # ------------------------------------------------------------------ router
    def _router(self, name):
        if self.routers is None or not name:
            return None
        getter = getattr(self.routers, "get", None)
        return getter(name) if callable(getter) else None

    # ------------------------------------------------------------------ sesja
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

    def _session_id(self, session=None, action=None):
        """Acct-Session-Id z cache routera (priorytet 1)."""
        if isinstance(session, dict):
            found = extract_session_id(session)
            if found:
                return found
        if action is not None and getattr(action, "session_id", None):
            return str(action.session_id).strip() or None
        if isinstance(action, dict):
            return extract_session_id(action)
        return None

    # ------------------------------------------------------------------ klucze stanu
    @staticmethod
    def _cooldown_key(action):
        return "cooldown:%s:%s:%s" % (action.kind,
                                     str(action.router or "-").lower(),
                                     str(action.ip or "").lower())

    @staticmethod
    def _retry_key(action):
        return "retry:%s:%s:%s" % (action.kind,
                                   str(action.router or "-").lower(),
                                   str(action.ip or "").lower())

    @staticmethod
    def _dead_key(session_id):
        return "dead:%s" % str(session_id).strip() if session_id else None

    def _state_get(self, key):
        if self.state is None or not key:
            return None
        try:
            return self.state.get(key)
        except Exception:
            return None

    def _state_set(self, key, ttl):
        if self.state is None or not key or not ttl:
            return
        try:
            self.state.set(key, int(time.time()), ttl=ttl)
        except Exception as exc:
            self.logger.display("e3", "stan %s: %s" % (key, exc), "ACTION")

    # ------------------------------------------------------------------ skip
    def _skip_reason(self, action, session_id):
        """Powod pominiecia akcji (None = wykonaj)."""
        dead_key = self._dead_key(session_id)
        if dead_key and self._state_get(dead_key):
            return "dead session (wczesniejszy NAK 503/201)"
        if self.cooldown and self._state_get(self._cooldown_key(action)):
            return "cooldown"
        if self.error_ttl and self._state_get(self._retry_key(action)):
            return "retry backoff"
        return None

    def _mark_cooldown(self, action):
        if self.cooldown:
            self._state_set(self._cooldown_key(action), self.cooldown)

    def _mark_dead(self, session_id, error=None):
        text = str(error or "").lower()
        if not any(marker in text for marker in DEAD_MARKERS):
            return False
        key = self._dead_key(session_id)
        if key:
            self._state_set(key, self.dead_ttl)
        return True

    def _mark_retry(self, action):
        if self.error_ttl:
            self._state_set(self._retry_key(action), self.error_ttl)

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
        if requested in ("telnet", "accel"):
            return "telnet"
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
        """Zwraca DOKLADNIE jeden wynik na kazda wejsciowa akcje."""
        actions = list(actions or [])
        if not actions:
            return []

        results = [None] * len(actions)
        seen = {}
        groups, order = {}, []

        for index, action in enumerate(actions):
            session = self._session(action)
            router_name = getattr(action, "router", None)
            cached_router = (session.get("router") or session.get("router_name"))
            router = self._router(router_name) if router_name else None
            if router is None and cached_router:
                router_name = cached_router
                router = self._router(router_name)
            if router is not None:
                action.router = router.name
                router_name = router.name

            key = (str(action.kind or "").lower(),
                   str(router_name or "-").lower(),
                   str(action.ip or "").lower(),
                   str(action.username or "").lower(),
                   action.down, action.up)

            if key in seen:
                record = {
                    **action.to_dict(),
                    "status": "skipped",
                    "reason": "duplikat w tym samym cyklu",
                    "method": self._resolve_method(action, router, method),
                    "router": router_name,
                    "duration_ms": 0,
                }
                self._count(record)
                results[index] = record
                continue
            seen[key] = index

            group_key = str(router_name or "-").lower()
            if group_key not in groups:
                groups[group_key] = {"router": router, "name": router_name,
                                     "items": []}
                order.append(group_key)
            groups[group_key]["items"].append((index, action))

        remaining = []
        for group_key in order:
            group = groups[group_key]
            items = group["items"]
            budget = self.max_per_loop - len(remaining)
            if budget < len(items):
                rejected = items[max(0, budget):]
                items = items[: max(0, budget)]
                for index, action in rejected:
                    record = {
                        **action.to_dict(),
                        "status": "skipped",
                        "reason": "max_per_loop limit",
                        "method": self._resolve_method(action, group["router"],
                                                      method),
                        "router": group["name"],
                        "duration_ms": 0,
                    }
                    self._count(record)
                    results[index] = record
                if rejected:
                    self.logger.display(
                        "e1", "obcinam akcje do limitu max_per_loop=%s"
                        % self.max_per_loop, "ACTION")
            remaining.extend((index, action, group["router"], group["name"])
                             for index, action in items)

        executable, exec_order = {}, []
        for index, action, router, router_name in remaining:
            key = str(router_name or "-").lower()
            if key not in executable:
                executable[key] = {"router": router, "name": router_name,
                                   "items": []}
                exec_order.append(key)
            executable[key]["items"].append((index, action))

        for key in exec_order:
            group = executable[key]
            group_items = group["items"]
            group_actions = [action for _, action in group_items]
            try:
                group_results = list(self._run_group(
                    group["router"], group_actions, force=force, method=method
                ) or [])
            except Exception as exc:
                self.logger.log("exception", "execute_all router=%s: %s"
                                % (group["name"] or "-", exc), "ACTION")
                group_results = [
                    {**action.to_dict(), "status": "error",
                     "method": self._resolve_method(action, group["router"],
                                                    method),
                     "router": group["name"],
                     "error": "%s: %s" % (type(exc).__name__, exc)}
                    for action in group_actions]

            for position, (index, action) in enumerate(group_items):
                if position < len(group_results) and \
                        isinstance(group_results[position], dict):
                    record = dict(group_results[position])
                else:
                    record = {**action.to_dict(), "status": "error",
                              "method": self._resolve_method(action,
                                                             group["router"],
                                                             method),
                              "router": group["name"],
                              "error": "executor nie zwrocil wyniku"}
                record.setdefault("kind", action.kind)
                record.setdefault("username", action.username)
                record.setdefault("login", action.username)
                record.setdefault("ip", action.ip)
                record.setdefault("router", group["name"])
                record.setdefault("method",
                                  self._resolve_method(action, group["router"],
                                                       method))
                results[index] = record

        for index, record in enumerate(results):
            if record is None:
                action = actions[index]
                results[index] = {**action.to_dict(), "status": "error",
                                  "error": "brak wyniku wykonania akcji",
                                  "duration_ms": 0}
        return results

    # ------------------------------------------------------------------ grupa
    def _run_group(self, router, actions, force=False, method=None):
        """Wykonuje akcje i LICZY je (kazdy record przechodzi przez _count)."""
        if not actions:
            return []

        records = []
        resolved = self._resolve_method(actions[0], router, method)
        router_name = name_of(router) or actions[0].router
        router_kind = str(getattr(router, "kind", "") or "").lower()
        monitor = (router is not None
                   and str(getattr(router, "mode", "") or "").lower() == MONITOR)

        # ---------- monitor / dry-run: nic nie wysylamy, nic nie zapisujemy
        if monitor or self.dry_run:
            for action in actions:
                record = action.to_dict()
                record.update({
                    "router": router_name,
                    "method": resolved,
                    "status": "reported" if monitor else "skipped",
                    "reason": ("monitor: raport bez wykonania" if monitor
                               else "dry_run: pakiet/komenda nie wyslana"),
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
                        "2v", "MONITOR %s %s@%s -> %s (%s)"
                        % (router_name or "-", action.username, action.ip,
                           record["would"], action.reason or "-"), "ACTION")
                else:
                    self.logger.display(
                        "e1", "DRY-RUN %s %s@%s router=%s -> %s"
                        % (action.kind, action.username, action.ip,
                           router_name or "-", record["would"]), "ACTION")
                self._count(record)
                records.append(record)
            return records

        # ---------- accel: jedno logowanie telnet
        if router_kind == "accel":
            if router is None:
                for action in actions:
                    record = {**action.to_dict(), "status": "error",
                              "method": "telnet", "router": router_name,
                              "error": "brak routera accel w puli",
                              "duration_ms": 0}
                    self._count(record)
                    records.append(record)
                return records

            eligible, sessions = [], []
            for action in actions:
                session = self._session(action)
                session_id = self._session_id(session, action)
                reason = None if force else self._skip_reason(action, session_id)
                if reason:
                    record = action.to_dict()
                    record.update({"router": router_name, "method": "telnet",
                                   "status": "skipped", "reason": reason,
                                   "duration_ms": 0})
                    self.logger.display(
                        "2v", "terminate %s@%s: pomijam (%s)"
                        % (action.username, action.ip, reason), "ACTION")
                    self._count(record)
                    records.append(record)
                    continue
                eligible.append(action)
                sessions.append({
                    "username": action.username or session.get("username") or "",
                    "iface": session.get("iface") or "",
                    "pppoe_ip": action.ip,
                    "session_id": session_id,
                })

            if not sessions:
                return records

            try:
                bulk = list(router.terminate_batch(
                    sessions, reason=actions[0].reason) or [])
            except Exception as exc:
                error = "%s: %s" % (type(exc).__name__, exc)
                bulk = [{"login": s.get("username", ""),
                         "username": s.get("username", ""),
                         "ip": s.get("pppoe_ip", ""), "router": router_name,
                         "method": "telnet", "status": "error", "error": error}
                        for s in sessions]

            for position, action in enumerate(eligible):
                result = (bulk[position] if position < len(bulk)
                          and isinstance(bulk[position], dict)
                          else {"status": "error",
                                "error": "brak wyniku terminate_batch()"})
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
                elif record.get("status") == "error":
                    self._mark_retry(action)

                self._count(record)
                self._store(record)
                records.append(record)
            return records

        # ---------- huawei: RADIUS CoA/DM albo SSH cut
        for action in actions:
            started = time.time()
            session = self._session(action)
            session_id = self._session_id(session, action)

            record = action.to_dict()
            record.update({"router": router_name, "method": resolved,
                           "session_id": session_id})

            reason = None if force else self._skip_reason(action, session_id)
            if reason:
                record.update({"status": "skipped", "reason": reason,
                               "duration_ms": 0})
                self.logger.display(
                    "2v", "%s %s@%s: pomijam (%s)"
                    % (action.kind, action.username, action.ip, reason),
                    "ACTION")
                self._count(record)
                records.append(record)
                continue

            try:
                if resolved == "ssh":
                    if router is None:
                        raise RuntimeError("brak routera Huawei do cut po SSH")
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
                    if action.kind == "coa":
                        out = self.radius.coa(
                            action.username, action.down, action.up,
                            router=router_name or action.router,
                            ip=action.ip, session_id=session_id)
                    else:
                        out = self.radius.disconnect(
                            action.username,
                            router=router_name or action.router,
                            ip=action.ip, session_id=session_id)
                    if not isinstance(out, dict):
                        raise RuntimeError("RadiusControl zwrocil zly wynik")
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
            record.setdefault("session_id", session_id)

            status = record.get("status")
            if status == "ok":
                self._mark_cooldown(action)
            elif status == "error":
                if not self._mark_dead(session_id, record.get("error")):
                    self._mark_retry(action)

            level = "p2" if status == "ok" else "e2"
            self.logger.display(
                level, "%s %s@%s router=%s via %s: %s"
                % (action.kind, action.username, action.ip, router_name or "-",
                   resolved, status), "ACTION")
            if record.get("error"):
                self.logger.display("e2", "  blad: %s" % record["error"],
                                    "ACTION")

            self._count(record)
            self._store(record)
            records.append(record)

        return records

    # ------------------------------------------------------------------ log
    def _store(self, record):
        """Tylko realne wykonania trafiaja do ActionLog (/actions, web)."""
        if str(record.get("status") or "") in ("skipped", "reported"):
            return
        record["method"] = record.get("method") or self.default_method
        record["login"] = record.get("login") or record.get("username") or ""
        if self.action_log is not None:
            try:
                self.action_log.add(record)
            except Exception:
                pass


def name_of(router):
    return getattr(router, "name", None) if router is not None else None