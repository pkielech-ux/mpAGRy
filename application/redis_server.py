"""Klient Redis + check_redis_server() z automatycznym restartem."""
from __future__ import annotations

import subprocess
import time

import redis


def make_client(cfg: dict, logger=None):
    cfg = cfg or {}
    try:
        client = redis.Redis(
            host=cfg.get("host", "127.0.0.1"),
            port=int(cfg.get("port", 6379)),
            db=int(cfg.get("db", 0)),
            password=cfg.get("password") or None,
            socket_timeout=float(cfg.get("socket_timeout", 5)),
            health_check_interval=30,
            decode_responses=True,
        )
        client.ping()
    except Exception as exc:
        if logger:
            logger.display("err", f"Redis: {exc}", "REDIS")
        raise
    return client


class RedisGuard:
    """Pilnuje życia Redisa - odpowiednik starego agr.check_redis_server()."""

    def __init__(self, config: dict, logger=None):
        self.cfg = (config or {}).get("redis", {}) or {}
        self.logger = logger
        self._client = None
        self.failures = 0

    # ------------------------------------------------------------------
    def client(self):
        if self._client is None:
            self._client = make_client(self.cfg, self.logger)
        return self._client

    def is_available(self) -> bool:
        try:
            self.client().ping()
            return True
        except (redis.exceptions.ConnectionError, redis.exceptions.BusyLoadingError):
            return False
        except Exception:
            return False

    def reconnect(self):
        try:
            if self._client is not None:
                self._client.close()
        except Exception:
            pass
        self._client = make_client(self.cfg, self.logger)
        return self._client

    def check(self, sleep_time: float = 2.0) -> bool:
        """Blokuje do skutku (jak w starym AGRy) - restartuje redis, gdy trzeba."""
        while not self.is_available():
            self.failures += 1
            if self.logger:
                self.logger.display("err", f"Redis connection problem (#{self.failures})", "REDIS MAIN")
            if self.failures > 2 and self.cfg.get("restart_cmd"):
                if self.logger:
                    self.logger.display("1", str(self.cfg["restart_cmd"]), "REDIS MAIN")
                subprocess.call(self.cfg["restart_cmd"], shell=True)
                self.failures = 0
                time.sleep(5)
            try:
                self.reconnect()
                return True
            except Exception:
                time.sleep(sleep_time)
        self.failures = 0
        return True