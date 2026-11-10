"""Cache w Redisie: sesje PPPoE, stan procesu, log akcji."""
from __future__ import annotations

import json
import time
from uuid import uuid4
from datetime import datetime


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

    def put_many(self, clients: dict, meta: dict | None = None,
                 include_raw: bool = True):
        """Aktualny snapshot: jeden rekord JSON na aktywną sesję."""
        key = self.key("cache", "sessions")
        current_ips = set(clients or {})

        # Usuwamy tylko sesje, których nie ma w aktualnym odczycie.
        try:
            previous_ips = set(self.r.hkeys(key) or [])
            stale_ips = sorted(previous_ips - current_ips)
        except Exception:
            stale_ips = []

        serialized = [
            (
                ip,
                json.dumps(
                    client.to_dict(include_raw=include_raw),
                    default=str,
                ),
            )
            for ip, client in (clients or {}).items()
        ]

        # Mniejsze pakiety nie blokują Redisa jednym wielkim pipeline.
        chunk_size = 1000
        for offset in range(0, len(serialized), chunk_size):
            chunk = serialized[offset:offset + chunk_size]
            if chunk:
                self.r.hset(key, mapping=dict(chunk))

        if stale_ips:
            for offset in range(0, len(stale_ips), chunk_size):
                self.r.hdel(
                    key,
                    *stale_ips[offset:offset + chunk_size],
                )

        self.r.set(self.key("cache", "sessions_ts"), time.time())

        if meta:
            self.r.set(
                self.key("cache", "sessions_meta"),
                json.dumps(meta, default=str),
            )

        return len(current_ips)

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
    """Odczyt historii z SQL.

        Od tej wersji historia NIE jest zapisywana do `mpagr:hist:*`.
        Aktualne sesje pozostają w SessionCache, a dane historyczne w tabeli
        session_history, zapisywanej przez application/history.py.
    """

    def __init__(self, client, prefix="mpagr", config=None, db=None, **legacy):
        super().__init__(client, prefix)
        self.config = dict(config or {})
        self.backend = str(
            self.config.get("backend", "sql")
        ).strip().lower()
        self.enabled = bool(self.config.get("enabled", True))
        self.max_samples = int(
            self.config.get("max_samples")
            or legacy.get("max_samples", 5000)
        )
        self.db = db

    def sample(self, clients, force=False) -> int:
        """Zgodność z dotychczasowym interfejsem.

        Nie zapisujemy już próbek do Redisa. Zapis wykonuje osobno
        application/history.py w PPP.poll_once().
        """
        return 0

    def series(self, login, since=None, limit=None) -> list:
        """Seria czasowa loginu z agry.session_history.

        Mapowanie tabeli:
          pppoe_ip -> ip (wymagane przez timeline)
          ip6_dp   -> ip6dp (wymagane przez timeline)
          ts DATETIME -> timestamp float
        """
        if not self.enabled or not login or self.db is None:
            return []

        limit = max(1, min(int(limit or self.max_samples), 50000))
        since_ts = float(since or 0)
        since_dt = datetime.fromtimestamp(since_ts).strftime(
            "%Y-%m-%d %H:%M:%S"
        ) if since_ts else "1970-01-01 00:00:00"

        sql = (
            "SELECT ts, pppoe_ip, ip6, ip6_dp, band, state, router, uptime, "
            "rx_bytes, tx_bytes "
            "FROM agry.session_history "
            "WHERE login = %s AND ts >= %s "
            "ORDER BY ts ASC LIMIT %s"
        )

        try:
            rows = self.db.conn("agry").query_dict(
                sql,
                (str(login).strip().lower(), since_dt, limit),
            ) or []
        except Exception as exc:
            logger = getattr(self.db, "logger", None)
            if logger is not None:
                logger.display(
                    "e3",
                    "history.series %s: %s" % (login, exc),
                    "HISTORY",
                )
            return []

        output = []
        for row in rows:
            ts = row.get("ts")
            if isinstance(ts, datetime):
                timestamp = ts.timestamp()
            else:
                try:
                    timestamp = datetime.fromisoformat(str(ts)).timestamp()
                except (TypeError, ValueError):
                    continue

            state = row.get("state")
            band = row.get("band")
            started = (
                None
                if state in (None, "") and band in (None, "")
                else (
                    str(state).lower() in ("active", "up", "established", "online")
                    and str(band or "") != "64/64"
                )
            )

            output.append({
                "ts": timestamp,
                "ip": row.get("pppoe_ip"),
                "ip6": row.get("ip6"),
                "ip6dp": row.get("ip6_dp"),
                "band": band,
                "state": state,
                "router": row.get("router"),
                "uptime": row.get("uptime"),
                "started": started,
                "rx_bytes": int(row.get("rx_bytes") or 0),
                "tx_bytes": int(row.get("tx_bytes") or 0),
            })

        return output