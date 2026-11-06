"""Wykonywanie akcji: CoA / Disconnect, per router, z batchingiem.

Zasady:
  * accel-ppp (kind=accel): jedno logowanie telnet na router, potem terminate
    dla kazdej sesji (iface lub username). CoA na accel = terminate (reauth).
  * huawei (kind=huawei): opcjonalnie SSH cut access-user albo RADIUS.
  * router w trybie "monitor": ZADNA akcja nie jest wysylana, wynik ma
    status "reported" (raport w /actions, shellu i web).
  * RADIUS uzywany tylko gdy metoda = radius (domyslnie nie proponowany).
"""
from __future__ import annotations

import time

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

    # ------------------------------------------------------------------ router
    def _router(self, name):
        if self.routers is None or not name:
            return None
        getter = getattr(self.routers, "get", None)
        return getter(name) if callable(getter) else None

    def _session(self, action):
        if self.cache is None:
            return {}
        try:
            return self.cache.get(action.ip) or {}
        except Exception:
            return {}

    # ------------------------------------------------------------------ cooldown
    def _cooldown_key(self, action):
        return "cooldown:%s:%s" % (action.kind, action.ip)

    def _cooled(self, action):
        """Tylko sprawdza cooldown — nie zapisuje go przed wykonaniem akcji."""
        if self.state is None or not self.cooldown:
            return False
        try:
            return bool(self.state.get(self._cooldown_key(action)))
        except Exception as exc:
            self.logger.display("e3", "cooldown check pominiety: %s" % exc, "ACTION")
            return False

    def _mark_cooldown(self, action):
        """Cooldown ustawiamy dopiero po potwierdzonym sukcesie."""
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
        method = str(method or self.default_method or "auto").lower()

        # Accel: CoA i Disconnect realizujemy przez Telnet terminate.
        if router is not None and getattr(router, "kind", "") == "accel":
            return "telnet"

        # Zmiana prędkości z watchera musi iść przez RADIUS CoA.
        if action.kind == "coa":
            return "radius"

        # Auto dla NE8000: Disconnect przez RADIUS.
        if method in ("auto", ""):
            return "radius"

        if method in ("ssh", "router", "cut"):
            return "ssh"
        if method in ("radius", "coa", "disconnect"):
            return "radius"
        if method == "telnet":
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
        actions = list(actions or [])
        if not actions:
            return []
        # Ta sama akcja może trafić do executora więcej niż raz.
        # Nie wysyłamy wtedy ponownie CoA/Disconnect/terminate.
        unique = []
        seen = set()
        for action in actions:
            key = (
                action.kind,
                action.router,
                str(action.ip or ""),
                str(action.username or "").lower(),
                action.down,
                action.up,
            )
            if key in seen:
                self.logger.display(
                    "2v",
                    "pomijam duplikat %s %s@%s router=%s"
                    % (action.kind, action.username, action.ip, action.router),
                    "ACTION",
                )
                continue
            seen.add(key)
            unique.append(action)
        actions = unique
        if len(actions) > self.max_per_loop:
            self.logger.display("e1", "obcinam akcje do %s" % self.max_per_loop, "ACTION")
            actions = actions[: self.max_per_loop]

        groups = {}
        order = []
        for action in actions:
            router = self._router(action.router)
            name = getattr(router, "name", None) or action.router or "-"
            if name not in groups:
                groups[name] = {"router": router, "actions": []}
                order.append(name)
            groups[name]["actions"].append(action)

        results = []
        for name in order:
            group = groups[name]
            results.extend(self._run_group(group["router"], group["actions"],
                                           force=force, method=method))
        return results

    def _run_group(self, router, actions, force=False, method=None):
        records = []
        resolved = self._resolve_method(actions[0], router, method)

        # --- tryb monitor / dry-run: tylko raport
        monitor = (getattr(router, "mode", "") == MONITOR) if router else False
        if self.dry_run or monitor:
            for action in actions:
                record = action.to_dict()
                record.update(status="reported" if monitor else "skipped",
                              reason=("monitor: router tylko raportuje" if monitor
                                      else "dry_run"),
                              method=resolved, router=name_of(router) or action.router,
                              duration_ms=0)
                if monitor:
                    record["would"] = "terminate %s @ %s" % (
                        self._session(action).get("iface") or action.username,
                        name_of(router) or action.router)
                    self.logger.display("e3", "MONITOR %s %s@%s -> %s"
                                        % (name_of(router) or action.router,
                                           action.username, action.ip, record["would"]),
                                        "ACTION")
                else:
                    self.logger.display("e1", "DRY-RUN %s %s@%s (%s)"
                                        % (action.kind, action.username, action.ip,
                                           resolved), "ACTION")
                # reported to informacyjny wpis w logu, nie historia wykonanych akcji.
                if not monitor:
                    self._store(record)
                records.append(record)
            return records

        # --- accel: jedno logowanie telnet, terminate kazdej sesji
        if router is not None and getattr(router, "kind", "") == "accel":
            sessions = []
            for action in actions:
                session = self._session(action)
                if not force and self._cooled(action):
                    record = action.to_dict()
                    record.update(status="skipped", reason="cooldown",
                                  method="telnet", router=name_of(router))
                    self._store(record)
                    records.append(record)
                    continue
                sessions.append({"username": action.username or session.get("username"),
                                 "iface": session.get("iface") or "",
                                 "pppoe_ip": action.ip})
            bulk = router.terminate_batch(sessions, reason=actions[0].reason) if sessions else []
            for record in bulk:
                record["kind"] = "terminate"
                record["duration_ms"] = 0

                if record.get("status") == "ok":
                    # Dopasuj wynik do akcji, żeby zapisać cooldown tylko sukcesu.
                    matched = next(
                        (
                            action for action in actions
                            if action.ip == record.get("ip")
                               and str(action.username or "").lower()
                               == str(record.get("username") or record.get("login") or "").lower()
                        ),
                        None,
                    )
                    if matched is not None:
                        self._mark_cooldown(matched)

                if record.get("status") != "reported":
                    self._store(record)
                records.append(record)
            return records

        # --- huawei: ssh cut / radius
        for action in actions:
            started = time.time()
            record = action.to_dict()
            record["method"] = resolved
            record["router"] = name_of(router) or action.router
            if not force and self._cooled(action):
                record.update(status="skipped", reason="cooldown",
                              duration_ms=int((time.time() - started) * 1000))
                self._store(record)
                records.append(record)
                continue
            try:
                if resolved == "ssh" and router is not None:
                    out = router.cut_access_user(action.username) or {}
                    record.update(status=out.get("status", "ok"),
                                  cut=out.get("cut"), output=out.get("output"),
                                  error=out.get("error"))
                else:
                    if self.radius is None:
                        raise RuntimeError("brak klienta RADIUS")
                    if action.kind == "coa":
                        out = self.radius.coa(action.username, action.down, action.up,
                                              router=action.router)
                    else:
                        out = self.radius.disconnect(action.username,
                                                     router=action.router)
                    record.update(out)
            except Exception as exc:
                record.update(status="error", error="%s: %s"
                              % (type(exc).__name__, exc))
            if record.get("status") == "ok":
                self._mark_cooldown(action)
            record["duration_ms"] = int((time.time() - started) * 1000)
            level = "p2" if record.get("status") == "ok" else "e2"
            self.logger.display(level, "%s %s@%s via %s: %s"
                                % (action.kind, action.username, action.ip, resolved,
                                   record.get("status")), "ACTION")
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