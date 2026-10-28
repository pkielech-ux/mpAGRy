"""Pamięć współdzielona procesu (odpowiednik starego Mem)."""
from __future__ import annotations

import time


class Mem:
    config: dict = {}
    multi: dict = {}
    appPath = None
    libPath = None
    compare_block: float = 0.0
    compare_block_pppoe: float = 0.0
    vrrp_watchdog: dict = {"enable": False, "backup": False, "backup2": False}
    start_time: float = time.time()
    _state = None

    @classmethod
    def bind(cls, config: dict, state=None):
        cls.config = config or {}
        cls._state = state
        if state is not None:
            try:
                cls.multi.update(state.hall("mem"))
            except Exception:
                pass
        return cls

    @classmethod
    def refresh(cls):
        if cls._state is not None:
            try:
                cls.multi.update(cls._state.hall("mem"))
            except Exception:
                pass
        return cls.multi

    @classmethod
    def get(cls, key, default=None):
        if cls._state is not None:
            value = cls._state.hget("mem", key)
            if value is not None:
                return value
        return cls.multi.get(key, default)

    @classmethod
    def set(cls, key, value, ttl=None):
        cls.multi[key] = value
        if cls._state is not None:
            cls._state.hset("mem", key, value, ttl=ttl)
        return value

    @classmethod
    def uptime(cls) -> int:
        return int(time.time() - cls.start_time)

    @classmethod
    def blocked(cls) -> bool:
        """Odpowiednik starego  try: block=Mem.multi['blocked'] except: block=False"""
        value = cls.get("blocked", False)
        if isinstance(value, str):
            return value.lower() in ("1", "true", "yes", "on")
        return bool(value)