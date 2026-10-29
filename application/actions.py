"""Wykonywanie akcji (CoA / Disconnect) z cooldownem, dry-runem i logiem."""
from __future__ import annotations

import time

from .compare import Action
from .logger import Logger


class ActionExecutor:
    def __init__(self, config: dict, logger=None, radius=None, state=None, action_log=None):
        self.config = config or {}
        self.logger = logger or Logger()
        self.radius = radius
        self.state = state
        self.action_log = action_log
        cfg = (config or {}).get("pppoe", {}) or {}
        self.cooldown = int(cfg.get("action_cooldown", 600))
        self.dry_run = bool((config or {}).get("dry_run", False))
        self.max_per_loop = int((cfg.get("queues", {}) or {}).get("max_per_loop", 100))

    # ------------------------------------------------------------------
    def _cooled(self, action: Action) -> bool:
        if self.state is None or not self.cooldown:
            return False
        key = f"cooldown:{action.kind}:{action.ip}"
        if self.state.get(key):
            return True
        self.state.set(key, int(time.time()), ttl=self.cooldown)
        return False

    def execute(self, action: Action, force: bool = False) -> dict:
        started = time.time()
        record = action.to_dict()
        record["login"] = action.username  # <- dla shell / web / API

        if self.dry_run and not force:
            record.update(status="skipped", reason="dry_run")
            self.logger.display("e1", f"DRY-RUN {action.kind} {action.username}@{action.ip}", "ACTION")
            self._store(record)
            return record

        if not force and self._cooled(action):
            record.update(status="skipped", reason="cooldown")
            self.logger.display("e3", f"cooldown {action.kind} {action.ip}", "ACTION")
            self._store(record)
            return record

        try:
            if action.kind == "coa":
                result = self.radius.coa(action.username, action.down, action.up,
                                         router=action.router)
            elif action.kind == "disconnect":
                result = self.radius.disconnect(action.username, router=action.router)
            else:
                result = {"status": "error", "error": f"nieznana akcja {action.kind}"}
        except Exception as exc:
            result = {"status": "error", "error": str(exc)}

        record.update(result)
        record.update(result)
        record["reason"] = action.reason
        record["method"] = "radius"
        record["router"] = action.router
        record["duration_ms"] = int((time.time() - started) * 1000)
        self._store(record)
        return record

    def execute_all(self, actions):
        results = []
        actions = list(actions)[: self.max_per_loop]
        if len(actions) > self.max_per_loop:
            self.logger.display("e1", f"obcinam akcje do {self.max_per_loop}", "ACTION")
        for action in actions:
            results.append(self.execute(action))
        return results

    def _store(self, record):
        if self.action_log is not None:
            try:
                self.action_log.add(record)
            except Exception:
                pass
