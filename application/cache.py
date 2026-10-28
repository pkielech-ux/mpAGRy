"""Cache w Redisie: sesje PPPoE, stan procesu, log akcji."""
from __future__ import annotations

import json
import time


class _Base:
    def __init__(self, client, prefix="mpagr"):
        self.r = client
        self.prefix = prefix

    def key(self, *parts) -> str:
        return ":".join((self.prefix,) + tuple(str(p) for p in parts))


class StateStore(_Base):
    def get(self, key, default=None):
        value = self.r.get(self.key(key))
        return default if value is None else value

    def set(self, key, value, ttl=None):
        name = self.key(key)
        self.r.set(name, value, ex=ttl) if ttl else self.r.set(name, value)
        return value

    def delete(self, key):
        return self.r.delete(self.key(key))

    def incr(self, key, amount=1, ttl=None):
        name = self.key(key)
        value = self.r.incrby(name, amount)
        if ttl and value == amount:
            self.r.expire(name, ttl)
        return value

    def get_json(self, key, default=None):
        raw = self.get(key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return default

    def set_json(self, key, value, ttl=None):
        return self.set(key, json.dumps(value, default=str), ttl)

    # hashe (np. "mem")
    def hset(self, name, key, value, ttl=None):
        full = self.key(name)
        self.r.hset(full, key, json.dumps(value, default=str))
        if ttl:
            self.r.expire(full, ttl)
        return value

    def hget(self, name, key, default=None):
        raw = self.r.hget(self.key(name), key)
        if raw is None:
            return default
        try:
            return json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return raw

    def hall(self, name):
        raw = self.r.hgetall(self.key(name)) or {}
        result = {}
        for key, value in raw.items():
            try:
                result[key] = json.loads(value)
            except (TypeError, json.JSONDecodeError):
                result[key] = value
        return result


class SessionCache(_Base):
    """Aktualne sesje PPPoE z routerów: hash ip -> json."""

    def put_many(self, clients: dict, meta: dict | None = None, include_raw: bool = True):
        key = self.key("cache", "sessions")
        pipe = self.r.pipeline()
        pipe.delete(key)
        if clients:
            mapping = {ip: json.dumps(c.to_dict(include_raw=include_raw), default=str)
                       for ip, c in clients.items()}
            pipe.hset(key, mapping=mapping)
        pipe.set(self.key("cache", "sessions_ts"), time.time())
        if meta:
            pipe.set(self.key("cache", "sessions_meta"), json.dumps(meta, default=str))
        pipe.execute()
        return len(clients)

    def all(self) -> dict:
        raw = self.r.hgetall(self.key("cache", "sessions")) or {}
        result = {}
        for ip, value in raw.items():
            try:
                result[ip] = json.loads(value)
            except (TypeError, json.JSONDecodeError):
                continue
        return result

    def get(self, ip):
        raw = self.r.hget(self.key("cache", "sessions"), str(ip))
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return None

    def by_login(self, login):
        login = str(login).lower()
        return [s for s in self.all().values() if str(s.get("username", "")).lower() == login]

    def count(self) -> int:
        return int(self.r.hlen(self.key("cache", "sessions")))

    def updated_at(self):
        value = self.r.get(self.key("cache", "sessions_ts"))
        return float(value) if value else None

    def age(self):
        ts = self.updated_at()
        return None if ts is None else round(time.time() - ts, 1)

    def meta(self) -> dict:
        raw = self.r.get(self.key("cache", "sessions_meta"))
        try:
            return json.loads(raw) if raw else {}
        except (TypeError, json.JSONDecodeError):
            return {}

    def clear(self):
        self.r.delete(self.key("cache", "sessions"))


class ActionLog(_Base):
    """Ostatnie akcje (COA/Disconnect) - do API i podglądu."""

    def add(self, record: dict, limit: int = 500):
        record = dict(record)
        record.setdefault("ts", time.time())
        name = self.key("actions")
        self.r.lpush(name, json.dumps(record, default=str))
        self.r.ltrim(name, 0, limit - 1)
        return record

    def last(self, limit: int = 50):
        items = self.r.lrange(self.key("actions"), 0, int(limit) - 1) or []
        result = []
        for item in items:
            try:
                result.append(json.loads(item))
            except (TypeError, json.JSONDecodeError):
                continue
        return result