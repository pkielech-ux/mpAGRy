"""Trwala historia sesji PPPoE w MySQL - przezywa restart Redisa/maszyny.

Zapis jest throttlingowany:
  * probka leci gdy zmienil sie "odcisk" (adresacja/band/stan/router),
  * albo minelo `flush_seconds` od ostatniej probki danego loginu.

Konfiguracja (data/config.json):
  "history_db": {
    "enabled": true,
    "database": "agry",
    "table": "session_history",
    "flush_seconds": 60,
    "retention_days": 30,
    "prune_every": 3600
  }
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime, timedelta

DDL = """
CREATE TABLE IF NOT EXISTS {table} (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts DATETIME NOT NULL,
  login VARCHAR(190) NOT NULL,
  pppoe_ip VARCHAR(45) NULL,
  ip6 VARCHAR(64) NULL,
  ip6_dp VARCHAR(64) NULL,
  router VARCHAR(64) NULL,
  band VARCHAR(32) NULL,
  state VARCHAR(32) NULL,
  uptime INT NULL,
  rx_bytes BIGINT NULL,
  tx_bytes BIGINT NULL,
  PRIMARY KEY (id),
  KEY idx_login_ts (login, ts),
  KEY idx_ts (ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
"""


class HistoryDB:
    def __init__(self, config, logger=None):
        self.config = config or {}
        cfg = (config or {}).get("history_db") or {}
        self.logger = logger
        self.enabled = bool(cfg.get("enabled", True))
        self.database = str(cfg.get("database") or "agry")
        table = str(cfg.get("table") or "session_history")
        self.table = table if table.replace("_", "").isalnum() else "session_history"
        self.flush_seconds = int(cfg.get("flush_seconds", 60))
        self.retention_days = int(cfg.get("retention_days", 30))
        self.prune_every = int(cfg.get("prune_every", 3600))

        self._conn = None
        self._lock = threading.RLock()
        self._last = {}
        self._table_ok = False
        self._last_prune = 0.0
        self.last_error = None

    # ---------------------------------------------------------------- connect
    def _mysql_cfg(self):
        return ((self.config or {}).get("mysql") or {}).get(self.database) or {}

    def _log(self, level, text):
        if self.logger is not None:
            self.logger.display(level, text, "HISTORY")

    def _connect(self):
        if self._conn is not None:
            try:
                if self._conn.is_connected():
                    return self._conn
            except Exception:
                pass
            self._close()
        cfg = self._mysql_cfg()
        if not cfg:
            self.last_error = "brak sekcji mysql.%s w config" % self.database
            return None
        try:
            import mysql.connector
            self._conn = mysql.connector.connect(
                user=cfg.get("user"), password=cfg.get("password"),
                host=cfg.get("host"), port=int(cfg.get("port", 3306)),
                database=cfg.get("database"),
                collation=cfg.get("collation", "utf8mb4_unicode_ci"),
                charset=cfg.get("charset", "utf8mb4"),
                connection_timeout=int(cfg.get("connect_timeout", 10)),
                autocommit=True)
            self.last_error = None
            return self._conn
        except Exception as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            self._log("e3", "brak polaczenia: %s" % self.last_error)
            self._conn = None
            return None

    def _close(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    # ---------------------------------------------------------------- DDL
    def ensure_table(self):
        if self._table_ok:
            return True
        conn = self._connect()
        if conn is None:
            return False
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute(DDL.format(table=self.table))
            cursor.execute(
                "SELECT count(*) FROM information_schema.columns "
                "WHERE table_schema = DATABASE() AND table_name = %s",
                (self.table,))
            row = cursor.fetchone()
            self._table_ok = bool(row and row[0])
            if self._table_ok:
                self._log("2v", "tabela %s gotowa" % self.table)
            return self._table_ok
        except Exception as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            self._log("e3", "DDL %s: %s" % (self.table, self.last_error))
            return False
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    pass

    # ---------------------------------------------------------------- zapis
    @staticmethod
    def _fingerprint(client):
        return hashlib.sha1(json.dumps([
            client.pppoe_ip, client.pppoe_ip6, client.pppoe_ip6_dp,
            client.band, client.state, client.router,
            bool(client.started),
        ], default=str, sort_keys=True).encode()).hexdigest()

    def record(self, clients, force=False):
        if not self.enabled or not clients or not self.ensure_table():
            return 0
        now = time.time()
        stamp = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
        rows, updates = [], {}
        for ip, client in clients.items():
            login = (client.username or ip).lower()
            fingerprint = self._fingerprint(client)
            previous = self._last.get(login) or {}
            stale = (now - float(previous.get("ts") or 0)) >= self.flush_seconds
            if not (force or stale or previous.get("fp") != fingerprint):
                continue
            rows.append((stamp, login, client.pppoe_ip, client.pppoe_ip6,
                         client.pppoe_ip6_dp, client.router, client.band,
                         client.state, client.uptime, client.rx_bytes,
                         client.tx_bytes))
            updates[login] = {"fp": fingerprint, "ts": now}
        if not rows:
            return 0
        conn = self._connect()
        if conn is None:
            return 0
        sql = ("INSERT INTO %s (ts, login, pppoe_ip, ip6, ip6_dp, router, band, "
               "state, uptime, rx_bytes, tx_bytes) VALUES "
               "(%%s,%%s,%%s,%%s,%%s,%%s,%%s,%%s,%%s,%%s,%%s)" % self.table)
        cursor = None
        with self._lock:
            try:
                cursor = conn.cursor()
                cursor.executemany(sql, rows)
                self._last.update(updates)
                self._log("2v", "zapisano %d probek" % len(rows))
            except Exception as exc:
                self.last_error = "%s: %s" % (type(exc).__name__, exc)
                self._log("e3", "INSERT: %s" % self.last_error)
                self._close()
                return 0
            finally:
                if cursor is not None:
                    try:
                        cursor.close()
                    except Exception:
                        pass
        self._maybe_prune(now)
        return len(rows)

    def _maybe_prune(self, now):
        if not self.retention_days:
            return
        if (now - (self._last_prune or 0)) < self.prune_every:
            return
        self._last_prune = now
        self.prune(self.retention_days)

    def prune(self, days=None):
        days = int(days or self.retention_days or 0)
        if not days or not self.ensure_table():
            return 0
        conn = self._connect()
        if conn is None:
            return 0
        since = datetime.now() - timedelta(days=days)
        cursor = None
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM %s WHERE ts < %%s" % self.table, (since,))
            removed = cursor.rowcount or 0
            if removed:
                self._log("i", "prune: usunieto %d wierszy (> %d dni)"
                          % (removed, days))
            return removed
        except Exception as exc:
            self._log("e3", "prune: %s" % exc)
            return 0
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    pass

    # ---------------------------------------------------------------- odczyt
    def series(self, login, since_ts=None, limit=5000):
        if not self.enabled or not self.ensure_table():
            return []
        conn = self._connect()
        if conn is None:
            return []
        since = (datetime.fromtimestamp(since_ts) if since_ts
                 else datetime.now() - timedelta(days=self.retention_days or 30))
        sql = ("SELECT ts, pppoe_ip, ip6, ip6_dp, router, band, state, uptime, "
               "rx_bytes, tx_bytes FROM %s WHERE login = %%s AND ts >= %%s "
               "ORDER BY ts ASC LIMIT %%s" % self.table)
        cursor = None
        out = []
        try:
            cursor = conn.cursor()
            cursor.execute(sql, (str(login).lower(), since, int(limit)))
            for row in cursor.fetchall():
                out.append({
                    "ts": row[0].timestamp() if hasattr(row[0], "timestamp") else None,
                    "ip": row[1], "ip6": row[2], "ip6dp": row[3], "router": row[4],
                    "band": row[5], "state": row[6], "uptime": row[7],
                    "rx_bytes": row[8], "tx_bytes": row[9], "source": "mysql",
                })
        except Exception as exc:
            self._log("e3", "SELECT: %s" % exc)
            return []
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    pass
        return out

    def health(self):
        return {"enabled": self.enabled, "database": self.database,
                "table": self.table, "table_ok": self._table_ok,
                "flush_seconds": self.flush_seconds,
                "retention_days": self.retention_days,
                "error": self.last_error}


# ---------------------------------------------------------------- singleton
_INSTANCE = None
_LOCK = threading.RLock()


def attach(config=None, logger=None):
    global _INSTANCE
    with _LOCK:
        if _INSTANCE is None and config:
            _INSTANCE = HistoryDB(config, logger)
        elif _INSTANCE is not None and logger is not None and _INSTANCE.logger is None:
            _INSTANCE.logger = logger
        return _INSTANCE


def record(clients, config=None, logger=None, force=False):
    store = attach(config, logger)
    if store is None:
        return 0
    try:
        return store.record(clients, force=force)
    except Exception as exc:
        if logger is not None:
            logger.log("exception", "history.record: %s" % exc, "HISTORY")
        return 0


def series(login, since_ts=None, limit=5000, config=None, logger=None):
    store = attach(config, logger)
    if store is None:
        return []
    try:
        return store.series(login, since_ts, limit)
    except Exception as exc:
        if logger is not None:
            logger.log("exception", "history.series: %s" % exc, "HISTORY")
        return []