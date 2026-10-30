"""Cache w Redisie: sesje PPPoE, stan procesu, log akcji."""
from __future__ import annotations

import json
import time
from uuid import uuid4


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
    """Ostatnie akcje (COA/Disconnect) — lista + szczegóły po id."""

    def add(self, record: dict, limit: int = 500):
        record = dict(record)
        record.setdefault("ts", time.time())
        record.setdefault("id", f"act{int(record['ts'])}-{uuid4().hex[:6]}")
        self.r.lpush(self.key("actions"), json.dumps(record, default=str))
        self.r.ltrim(self.key("actions"), 0, limit - 1)
        return record

    def last(self, limit: int = 50):
        items = self.r.lrange(self.key("actions"), 0, int(limit) - 1) or []
        out = []
        for item in items:
            try:
                out.append(json.loads(item))
            except (TypeError, json.JSONDecodeError):
                continue
        return out

    def get(self, action_id):
        for item in self.last(500):
            if str(item.get("id")) == str(action_id):
                return item
        return None


class HistoryStore(_Base):
    """Próbki sesji w Redisie: adresacja, prędkość, aktywność (dla timeline)."""

    def __init__(self, client, prefix="mpagr", ttl_days=7, max_samples=5000,
                 heartbeat=300, enabled=True):
        super().__init__(client, prefix)
        self.ttl_days = int(ttl_days)
        self.max_samples = int(max_samples)
        self.heartbeat = int(heartbeat)
        self.enabled = bool(enabled)

    def _key(self, login):
        return self.key("hist", str(login).lower())

    @staticmethod
    def _fingerprint(client):
        return json.dumps([
            client.pppoe_ip, client.pppoe_ip6, client.pppoe_ip6_dp,
            client.band, client.state, client.router, client.started,
        ], default=str, sort_keys=True)


    def sample(self, clients, force=False) -> int:
        if not self.enabled or not clients:
            return 0
        now = time.time()
        try:
            last = self.r.hgetall(self.key("histlast")) or {}
        except Exception:
            last = {}
        pipe = self.r.pipeline()
        written = 0
        updates = {}
        for ip, client in clients.items():
            login = (client.username or ip).lower()
            fingerprint = self._fingerprint(client)
            try:
                previous = json.loads(last.get(login) or "{}")
            except (TypeError, json.JSONDecodeError):
                previous = {}
            changed = previous.get("fp") != fingerprint
            stale = (now - float(previous.get("ts") or 0)) >= self.heartbeat
            if not (force or changed or stale):
                continue
            payload = json.dumps({
                "ts": round(now, 1),
                "ip": client.pppoe_ip,
                "ip6": client.pppoe_ip6,
                "ip6dp": client.pppoe_ip6_dp,
                "band": client.band,
                "state": client.state,
                "router": client.router,
                "uptime": client.uptime,
                "started": client.started,
                "rx_bytes": int(client.rx_bytes or 0),
                "tx_bytes": int(client.tx_bytes or 0),
            }, default=str)

            key = self._key(login)
            pipe.zadd(key, {payload: now})
            pipe.zremrangebyscore(key, 0, now - self.ttl_days * 86400)
            pipe.zremrangebyrank(key, 0, -(self.max_samples + 1))
            updates[login] = json.dumps({"ts": now, "fp": fingerprint})
            written += 1
        if written:
            pipe.hset(self.key("histlast"), mapping=updates)
            pipe.execute()
        return written

    def series(self, login, since=None, limit=None) -> list:
        limit = int(limit or self.max_samples)
        raw = self.r.zrangebyscore(self._key(login), since or 0, "+inf",
                                   start=0, num=limit) or []
        out = []
        for item in raw:
            try:
                out.append(json.loads(item))
            except (TypeError, json.JSONDecodeError):
                continue
        return out