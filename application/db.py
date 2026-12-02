"""Dostęp do baz (mysql: agry/ipam/radius/mms, pgsql: isas) + budowa modelu PPPoE.

Zmiany względem starego db.py:
 * połączenia z data/config.json (z ${ENV}),
 * zapytania parametryzowane (%s) tam, gdzie jest wejście z zewnątrz,
 * jedno przygotowanie cache (blokady + firewall) na cały cykl, a nie per źródło,
 * sqlq_* zwraca None przy błędzie bazy (sygnał "źródło padło" -> nie ruszamy sesji),
 * kanoniczny band = "down/up", down = mir2_in, up = mir2_out.
"""
from __future__ import annotations

import threading

from .client import ClientPPPoE

# --- fix_v6: formatowanie dla DB.pppoe_history ---
try:
    from .client import human_duration, human_bytes
except Exception:  # pragma: no cover
    def human_duration(seconds):
        try:
            seconds = int(seconds)
        except (TypeError, ValueError):
            return None
        days, rest = divmod(abs(seconds), 86400)
        hours, rest = divmod(rest, 3600)
        minutes, secs = divmod(rest, 60)
        if days:
            return "%dd %02d:%02d:%02d" % (days, hours, minutes, secs)
        return "%02d:%02d:%02d" % (hours, minutes, secs)

    def human_bytes(value):
        try:
            value = float(value or 0)
        except (TypeError, ValueError):
            return "0 B"
        for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
            if abs(value) < 1024.0:
                return "%.1f %s" % (value, unit)
            value /= 1024.0
        return "%.1f PiB" % value
# --- end fix_v6 ---

from .logger import Logger
from datetime import datetime, timedelta

import threading
import time

import re

# Kanoniczny format band = "down/up" [kbps].
# W bazach ISAS/MMS: mir2_in = download (do klienta), mir2_out = upload.
DB_BAND_DOWN = 5   # indeks kolumny mir2_in
DB_BAND_UP = 6     # indeks kolumny mir2_out

NAT444_LOOKUP_SQL = (
    "SELECT AcctSessionId, FramedIPAddress, NATPublicAddress, NATStartPort, "
    "NATEndPort, NATStartTime, NATStopTime, NATUpdateTime, "
    "CASE WHEN NATStopTime IS NULL THEN 'ACTIVE' ELSE 'CLOSED' END AS stan, "
    "TIMESTAMPDIFF(SECOND, NATStartTime, "
    "COALESCE(NATStopTime, NOW())) AS trwalo_s "
    "FROM nat444log "
    "WHERE NATPublicAddress = %s AND NATStartTime <= %s "
    "AND (NATStopTime IS NULL OR NATStopTime >= %s) "
    "AND CAST(NATStartPort AS UNSIGNED) <= %s "
    "AND CAST(NATEndPort   AS UNSIGNED) >= %s "
    "ORDER BY NATStartTime DESC LIMIT %s"
)


NAT444_FIND_SQL = (
    "SELECT AcctSessionId FROM nat444log "
    "WHERE NATPublicAddress = %s AND NATStartTime <= %s "
    "AND (NATStopTime IS NULL OR NATStopTime >= %s) "
    "AND CAST(NATStartPort AS UNSIGNED) <= %s "
    "AND CAST(NATEndPort   AS UNSIGNED) >= %s "
    "ORDER BY NATStartTime DESC LIMIT 1")


def parse_moment(value=None):
    """'2026-10-27 11:13:00' | '2026-10-27T11:13' | datetime | None (=teraz)."""
    if value in (None, ""):
        return datetime.now().replace(microsecond=0)
    if isinstance(value, datetime):
        return value.replace(microsecond=0)
    text = str(value).strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError("zly format czasu %r (oczekiwano YYYY-MM-DD HH:MM:SS)"
                     % (value,))


def parse_port(value):
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValueError("port musi byc liczba (1..65535)")
    if not 1 <= port <= 65535:
        raise ValueError("port poza zakresem 1..65535: %s" % port)
    return port

class DBConn:
    """Połączenie z auto-reconnectem (mysql-connector: 'MySQL Connection not available')."""

    RETRY_MARKERS = ("not available", "gone away", "lost connection", "closed",
                     "broken pipe", "server has gone", "can't connect")

    def __init__(self, name, cfg, logger):
        self.name = name
        self.cfg = cfg or {}
        self.logger = logger
        self.driver = self.cfg.get("driver", "pgsql" if "dsn" in self.cfg else "mysql")
        self._conn = None
        self._lock = threading.RLock()
        self.reconnects = 0

    # ------------------------------------------------------------------ połączenie
    def connect(self):
        with self._lock:
            if not self.cfg:
                self.logger.display("e1", f"brak konfiguracji bazy {self.name}", "DB")
                return None
            try:
                if self.driver == "mysql":
                    import mysql.connector
                    self._conn = mysql.connector.connect(
                        user=self.cfg.get("user"),
                        password=self.cfg.get("password"),
                        host=self.cfg.get("host"),
                        port=int(self.cfg.get("port", 3306)),
                        database=self.cfg.get("database"),
                        collation=self.cfg.get("collation", "utf8mb4_unicode_ci"),
                        charset=self.cfg.get("charset", "utf8mb4"),
                        connection_timeout=int(self.cfg.get("connect_timeout", 10)),
                        autocommit=True,
                    )
                else:
                    import psycopg2
                    self._conn = psycopg2.connect(
                        self.cfg.get("dsn"),
                        connect_timeout=int(self.cfg.get("connect_timeout", 10)))
                    self._conn.autocommit = True
                self.logger.display("2v", f"connect {self.name}", "DB")
            except Exception as exc:
                self._conn = None
                self.logger.display("err", f"brak połączenia {self.name}: {exc}", "DB")
            return self._conn

    def alive(self) -> bool:
        conn = self._conn
        if conn is None:
            return False
        try:
            if self.driver == "mysql":
                return bool(conn.is_connected())
            return getattr(conn, "closed", 1) == 0
        except Exception:
            return False

    def drop(self):
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def ensure(self):
        if self.alive():
            return self._conn
        self.drop()
        return self.connect()

    def ping(self, reconnect=True) -> bool:
        with self._lock:
            if self._conn is None:
                return False
            try:
                if self.driver == "mysql":
                    self._conn.ping(reconnect=reconnect, attempts=1, delay=1)
                    return True
                if getattr(self._conn, "closed", 1) == 0:
                    return True
            except Exception:
                pass
            if reconnect:
                self.drop()
                return self.connect() is not None
            return False

    # ------------------------------------------------------------------ zapytania
    def _is_conn_error(self, exc) -> bool:
        text = str(exc).lower()
        return any(marker in text for marker in self.RETRY_MARKERS)

    def _execute(self, sql, params, fetch, dict_rows):
        last_exc = None
        for attempt in (1, 2):
            conn = self.ensure()
            if conn is None:
                raise ConnectionError(f"{self.name}: brak połączenia")
            cursor = None
            try:
                cursor = conn.cursor()
                cursor.execute(sql, params or ())
                if not fetch:
                    return None
                if dict_rows:
                    columns = [c[0] for c in cursor.description or []]
                    return [dict(zip(columns, row)) for row in cursor.fetchall()]
                return cursor.fetchall()
            except Exception as exc:
                last_exc = exc
                if attempt == 1 and self._is_conn_error(exc):
                    self.reconnects += 1
                    self.logger.display("e3", f"{self.name}: reconnect po '{exc}'", "DB")
                    self.drop()
                    continue
                raise
            finally:
                if cursor is not None:
                    try:
                        cursor.close()
                    except Exception:
                        pass
        raise last_exc

    def query(self, sql, params=None, fetch=True):
        with self._lock:
            return self._execute(sql, params, fetch, False)

    def query_dict(self, sql, params=None):
        with self._lock:
            return self._execute(sql, params, True, True) or []

    def close(self):
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                    self.logger.display("2v", f"close {self.name}", "DB")
                except Exception:
                    pass
                self._conn = None

    def call_procedure(self, name, params=(), dict_rows=True):
        """CALL procedure -> lista wierszy ze wszystkich zestawów wyników."""
        with self._lock:
            conn = self.ensure()
            if conn is None:
                raise ConnectionError(f"{self.name}: brak polaczenia")

            cursor = None
            try:
                cursor = conn.cursor()

                if callable(getattr(cursor, "callproc", None)):
                    cursor.callproc(name, tuple(params))
                else:
                    placeholders = ",".join(["%s"] * len(params))
                    cursor.execute(
                        "CALL %s(%s)" % (name, placeholders),
                        tuple(params),
                    )

                rows = []
                stored = getattr(cursor, "stored_results", None)

                if callable(stored):
                    for result in stored():
                        columns = [
                            column[0]
                            for column in (result.description or [])
                        ]
                        for row in result.fetchall():
                            rows.append(
                                dict(zip(columns, row))
                                if dict_rows else list(row)
                            )
                    return rows

                # Fallback dla sterownika bez stored_results().
                if cursor.description:
                    columns = [
                        column[0] for column in cursor.description
                    ]
                    for row in cursor.fetchall():
                        rows.append(
                            dict(zip(columns, row))
                            if dict_rows else list(row)
                        )
                return rows

            except Exception as exc:
                if self._is_conn_error(exc):
                    self.drop()
                raise
            finally:
                if cursor is not None:
                    try:
                        cursor.close()
                    except Exception:
                        pass

    def call_function(self, name, params=(), alias="value"):
        """SELECT name(%s,...) -> skalarna wartosc (albo None)."""
        placeholders = ",".join(["%s"] * len(params))
        rows = self.query("SELECT %s(%s) AS %s" % (name, placeholders, alias),
                          tuple(params))
        return rows[0][0] if rows else None

class DB:
    def __init__(self, config=None, logger=None):
        self.logger = logger or Logger()
        self.config = config or {}
        self._conns = {}
        self.profile = True


    # ------------------------------------------------------------------ radacct
    IDENT_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    IDENT_UNIQUE = re.compile(r"^[0-9a-fA-F]{16,32}$")


    def radacct_session(self, session_id):
        """Klient dla Acct-Session-Id z nat444log.

        Sprawdzamy OBIE kolumny, bo w nat444log identyfikator może być
        zapisany jako acctsessionid albo acctuniqueid.
        """
        session_id = str(session_id or "").strip()
        if not session_id:
            return None

        sql = (
            "SELECT acctsessionid, acctuniqueid, username, nasipaddress, "
            "framedipaddress, callingstationid, acctstarttime, acctupdatetime, "
            "acctstoptime, acctsessiontime, acctinputoctets, acctoutputoctets, "
            "acctterminatecause, nasportid "
            "FROM radacct "
            "WHERE acctsessionid = %s OR acctuniqueid = %s "
            "ORDER BY acctstarttime DESC LIMIT 1"
        )
        try:
            rows = self.conn("radius").query_dict(
                sql, (session_id, session_id)
            ) or []
        except Exception as exc:
            self.logger.display(
                "err", "radacct_session %s: %s" % (session_id, exc), "DB"
            )
            return None

        if not rows:
            return None

        row = rows[0]
        start = row.get("acctstarttime")
        stop = row.get("acctstoptime")
        seconds = row.get("acctsessiontime")
        if seconds is None and start and stop:
            seconds = int((stop - start).total_seconds())

        return {
            "session_id": row.get("acctsessionid"),
            "unique_id": row.get("acctuniqueid"),
            "username": row.get("username"),
            "nas": row.get("nasipaddress"),
            "ip": row.get("framedipaddress"),
            "mac": row.get("callingstationid"),
            "start": str(start) if start else None,
            "update": (
                str(row.get("acctupdatetime"))
                if row.get("acctupdatetime") else None
            ),
            "stop": str(stop) if stop else None,
            "start_ts": start.timestamp() if start else None,
            "stop_ts": stop.timestamp() if stop else None,
            "duration": (
                human_duration(seconds)
                if stop is not None
                else None
            ),
            "rx": human_bytes(row.get("acctinputoctets")),
            "tx": human_bytes(row.get("acctoutputoctets")),
            "cause": row.get("acctterminatecause"),
            "port": row.get("nasportid"),
            "active": stop is None,
        }

    def pppoe_history(self, ident=None, days=None, limit=25, active_only=False,
                      username=None, ip=None, session_id=None, unique_id=None,
                      **kwargs):
        cfg = self.config.get("radius", {}) or {}
        days = int(days or kwargs.get("days") or cfg.get("radacct_days", 60))
        limit = max(1, int(limit or kwargs.get("limit") or cfg.get("radacct_limit", 10)))
        since = datetime.now() - timedelta(days=days)


        ident = str(ident).strip() if ident is not None else None
        if username or (ident and "@" in ident and not self.IDENT_IP.match(ident)):
            where, value = "username = %s", str(username or ident).lower()
        elif unique_id or (ident and self.IDENT_UNIQUE.match(ident)):
            where, value = "acctuniqueid = %s", str(unique_id or ident)
        elif session_id or (ident and ident.upper().startswith("AGR")):
            where, value = "acctsessionid = %s", str(session_id or ident)
        elif ip or (ident and self.IDENT_IP.match(ident)):
            where, value = "framedipaddress = %s", str(ip or ident)
        elif ident:
            where, value = "username = %s", ident.lower()
        else:
            return []

        sql = ("SELECT acctsessionid, acctuniqueid, username, nasipaddress, framedipaddress, "
               "callingstationid, acctstarttime, acctupdatetime, acctstoptime, acctsessiontime, "
               "acctinputoctets, acctoutputoctets, acctterminatecause, nasportid "
               "FROM radacct WHERE " + where + " AND acctstarttime >= %s")
        params = [value, since]
        if active_only:
            sql += " AND acctstoptime IS NULL"
        sql += " ORDER BY acctstarttime DESC LIMIT %s"
        params.append(limit)

        try:
            rows = self.conn("radius").query_dict(sql, tuple(params))
        except Exception as exc:
            self.logger.display("err", f"radacct: {exc}", "DB")
            return []
        out = []
        now = datetime.now()
        for row in rows or []:
            start, stop = row.get("acctstarttime"), row.get("acctstoptime")
            is_active = stop is None
            seconds = row.get("acctsessiontime")
            if seconds is None and start and stop:
                seconds = int((stop - start).total_seconds())
            elapsed = (int((now - start).total_seconds())
                       if (is_active and start) else None)

            out.append({
                "session_id": row.get("acctsessionid"),
                "unique_id": row.get("acctuniqueid"),
                "username": row.get("username"),
                "nas": row.get("nasipaddress"),
                "ip": row.get("framedipaddress"),
                "mac": row.get("callingstationid"),
                "start": str(start) if start else None,
                "update": str(row.get("acctupdatetime")) if row.get("acctupdatetime") else None,
                "stop": str(stop) if stop else None,
                "start_ts": start.timestamp() if start else None,
                "stop_ts": stop.timestamp() if stop else None,
                # aktywna sesja: BEZ czasu trwania, tylko znacznik i licznik
                "duration": None if is_active else human_duration(seconds),
                "elapsed": human_duration(elapsed) if is_active else None,
                "state": "ACTIVE" if is_active else "CLOSED",
                "active": is_active,
                "rx": human_bytes(row.get("acctinputoctets")),
                "tx": human_bytes(row.get("acctoutputoctets")),
                "cause": row.get("acctterminatecause"),
                "port": row.get("nasportid"),
            })
        return out
    # ------------------------------------------------------------------ połączenia
    def conn(self, name: str) -> DBConn:
        if name not in self._conns:
            if name == "isas":
                cfg = (self.config.get("pgsql") or {}).get("isas", {})
            else:
                cfg = (self.config.get("mysql") or {}).get(name, {})
            self._conns[name] = DBConn(name, cfg, self.logger)
        return self._conns[name]

    def close(self):
        for conn in self._conns.values():
            conn.close()
        self._conns = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def health(self):
        result = {}
        for name in ("agry", "ipam", "radius", "mms", "isas"):
            try:
                self.conn(name).query("SELECT 1")
                result[name] = True
            except Exception:
                result[name] = False
        return result

    # ------------------------------------------------------------------ firewall / blokady
    def fw_db_all(self):
        rows = self.conn("agry").query(
            "SELECT id,proto,src_ip,sport,dst_ip,dport,action FROM firewall ORDER BY id ASC")
        return rows or []

    @staticmethod
    def fw_all(ip, cache):
        if not cache:
            return None
        result = [line for line in cache if line[2] == ip or line[4] == ip]
        return result or None

    def sql_block_all(self):
        return self.conn("isas").query("""
            SELECT internal_ip, lock_type, source FROM (
                SELECT ad.internal_ip, cs.lock_type, 'c' AS source
                FROM contract_suspensions cs
                LEFT JOIN contract_net cn ON cs.contract_id = cn.id
                LEFT JOIN net.pipes pi ON (cn.client_id = pi.client_id AND cs.contract_id = pi.contract_id)
                LEFT JOIN net.access_devices ad ON (cn.client_id = ad.client_id AND pi.id = ad.pipe_id)
                LEFT JOIN net.access_networks an ON pi.access_network_id = an.id
                WHERE cs.contract_type = 1 AND cs.deleted = FALSE
                  AND ad.mac IS NOT NULL AND cs.lock_type <> 4
                GROUP BY ad.mac, ad.internal_ip, an.vid, cs.lock_type
                UNION
                SELECT ad.internal_ip, dl.lock_type, 'd' AS source
                FROM net.access_devices_locks dl
                LEFT JOIN net.access_devices ad ON dl.access_device_id = ad.id
                LEFT JOIN net.pipes pi ON ad.pipe_id = pi.id
                LEFT JOIN net.access_networks an ON pi.access_network_id = an.id
                WHERE ad.mac IS NOT NULL
                GROUP BY ad.mac, ad.internal_ip, an.vid, dl.lock_type
            ) AS one
        """) or []

    @staticmethod
    def block_check2(internal_ip, sql_blkall):
        target = str(internal_ip)
        return any(str(row[0]) == target for row in sql_blkall or [])

    # ------------------------------------------------------------------ źródła PPPoE
    def sqlq_pppoe_isas(self):
        return self.conn("isas").query("""
            SELECT id, client_id, username, mac, pppoe_ip, mir2_in, mir2_out,
                   description, started, cancelled, renounced, pppoe_ip6, pppoe_ip6_dp
            FROM clients_pppoe_to_agr_mms
            ORDER BY pppoe_ip ASC
        """)

    def sqlq_pppoe_mms(self):
        return self.conn("mms").query("""
            SELECT id, client_id, lower(username) AS username, lower(mac) AS mac, pppoe_ip,
                   mir2_in, mir2_out, description,
                   CASE WHEN cpta.status = 'blocked' THEN FALSE
                        WHEN cpta.status = 'active' THEN TRUE
                        ELSE TRUE END AS started,
                   FALSE AS cancelled, FALSE AS renounced,
                   JSON_UNQUOTE(JSON_EXTRACT(pppoe_ip6, '$[0]')) AS pppoe_ip6,
                   JSON_UNQUOTE(JSON_EXTRACT(pppoe_ip6_dp, '$[0]')) AS pppoe_ip6_dp
            FROM clients_pppoe_to_agr cpta
            WHERE cpta.status <> 'inactive'
            ORDER BY cpta.pppoe_ip ASC
        """)

    def _sqlq_pppoe_flat(self, table):
        return self.conn("radius").query(f"""
            SELECT INET_ATON(ip) AS id, INET_ATON(ip) - 100 AS client_id,
                   lower(login) AS username, '00:00:00:00:00:00' AS mac, ip AS pppoe_ip,
                   SUBSTRING_INDEX(speed, '/', 1) AS mir2_in,
                   SUBSTRING_INDEX(speed, '/', -1) AS mir2_out,
                   host AS description, TRUE AS started, FALSE AS cancelled, FALSE AS renounced
            FROM {table}
            ORDER BY ip
        """)

    def sqlq_pppoe_deny(self):
        return self._sqlq_pppoe_flat("deny_pppoe")

    def sqlq_pppoe_wwnet(self):
        return self._sqlq_pppoe_flat("wwnet_pppoe")

    def sqlq_pppoe_test(self):
        return self._sqlq_pppoe_flat("test_pppoe")

    # ------------------------------------------------------------------ model
    def prepare_cache(self):
        """Blokady + firewall: liczone RAZ na cykl (stary kod robił to per źródło)."""
        try:
            blocks = self.sql_block_all()
        except Exception as exc:
            self.logger.display("err", f"blokady: {exc}", "DB")
            blocks = []
        try:
            firewall = self.fw_db_all()
        except Exception as exc:
            self.logger.display("err", f"firewall: {exc}", "DB")
            firewall = []
        return {"block": blocks, "firewall": firewall}

    @staticmethod
    def _num(value):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return None

    def complement_pppoe(self, rows, source="db", cache=None):
        """rows -> {pppoe_ip: ClientPPPoE}. None wejścia -> None (sygnał błędu)."""
        if rows is None:
            return None
        cache = cache or self.prepare_cache()
        clients = {}

        for row in rows:
            try:
                if row[4] in (None, ""):
                    continue

                tmp = ClientPPPoE()
                tmp.src = source
                tmp.id = row[0]
                tmp.client_id = row[1]
                tmp.username = (row[2] or "").lower()
                tmp.mac = (row[3] or "").lower()
                tmp.pppoe_ip = row[4]
                tmp.description = row[7]
                tmp.pppoe_ip6 = row[11] if len(row) > 11 else None
                tmp.pppoe_ip6_dp = row[12] if len(row) > 12 else None
                tmp.canceled = row[9]
                tmp.renounced = row[10]

                blocked = self.block_check2(row[4], cache["block"])
                tmp.started = False if blocked else (False if row[8] is False else True)

                down = self._num(row[DB_BAND_DOWN])
                up = self._num(row[DB_BAND_UP])
                tmp.band = f"{down}/{up}" if down is not None and up is not None else None

                tmp.firewall = self.fw_all(tmp.pppoe_ip, cache["firewall"])
                clients[tmp.pppoe_ip] = tmp
            except Exception as exc:
                self.logger.display("e1", f"pomijam wiersz ({source}): {exc}", "DB")

        return clients
    # ------------------------------------------------------------------ NAT444
    @staticmethod
    def _nat444_row(row):
        start, stop = row.get("NATStartTime"), row.get("NATStopTime")
        minutes = None
        try:
            minutes = max(0, int(((stop or datetime.now()) - start).total_seconds() // 60))
        except (TypeError, AttributeError):
            pass
        p_start, p_end = row.get("NATStartPort"), row.get("NATEndPort")
        return {
            "session_id": row.get("AcctSessionId"),
            "framed_ip": row.get("FramedIPAddress"),
            "public_ip": row.get("NATPublicAddress"),
            "port_start": p_start,
            "port_end": p_end,
            "ports": f"{p_start}-{p_end}",
            "start": str(start) if start else None,
            "stop": str(stop) if stop else None,
            "update": str(row.get("NATUpdateTime")) if row.get("NATUpdateTime") else None,
            "active": stop is None,
            "minutes": minutes,
        }

    def nat444_by_ip(self, ip, days=None, limit=None, active_only=False):
        """Sesje NAT444 dla adresu prywatnego klienta (partycje: filtr po NATStartTime)."""
        cfg = self.config.get("nat444", {}) or {}
        days = int(days if days is not None else cfg.get("default_days", 7))
        limit = int(limit or cfg.get("max_rows", 500))
        since = datetime.now() - timedelta(days=days)
        sql = ("SELECT AcctSessionId, FramedIPAddress, NATPublicAddress, NATStartPort, "
               "NATEndPort, NATStartTime, NATStopTime, NATUpdateTime "
               "FROM nat444log WHERE FramedIPAddress = %s AND NATStartTime >= %s")
        params = [str(ip), since]
        if active_only:
            sql += " AND NATStopTime IS NULL"
        sql += " ORDER BY NATStartTime DESC LIMIT %s"
        params.append(limit)
        try:
            rows = self.conn("radius").query_dict(sql, tuple(params)) or []
        except Exception as exc:
            self.logger.display("err", f"nat444log: {exc}", "DB")
            return []
        return [self._nat444_row(row) for row in rows]

    def nat444_by_session(self, session_id, limit=200):
        sql = ("SELECT AcctSessionId, FramedIPAddress, NATPublicAddress, NATStartPort, "
               "NATEndPort, NATStartTime, NATStopTime, NATUpdateTime "
               "FROM nat444log WHERE AcctSessionId = %s ORDER BY NATStartTime DESC LIMIT %s")
        try:
            rows = self.conn("radius").query_dict(sql, (str(session_id), int(limit))) or []
        except Exception as exc:
            self.logger.display("err", f"nat444log/session: {exc}", "DB")
            return []
        return [self._nat444_row(row) for row in rows]

    # ------------------------------------------------------------------ NAT444: szukanie po porcie
    @staticmethod
    def _mysql_error_code(exc):
        code = getattr(exc, "errno", None)
        if code is None:
            args = getattr(exc, "args", ())
            if args and isinstance(args[0], int):
                code = args[0]
        return code

    def nat444_find(self, public_ip, port, when=None, limit=500):
        """Najnowszy traf + pełna lista potencjalnych klientów."""
        public_ip = str(public_ip or "").strip()
        if not public_ip:
            raise ValueError("brak publicznego IP (NATPublicAddress)")

        port = parse_port(port)
        moment = parse_moment(when)
        conn = self.conn("radius")

        source = "function"
        session_id = None

        try:
            session_id = conn.call_function(
                "nat444_find",
                (public_ip, port, moment),
                alias="session_id",
            )
        except Exception as exc:
            if self._mysql_error_code(exc) not in (1305, 1064, 1370):
                raise
            source = "sql"
            rows = conn.query(
                NAT444_FIND_SQL,
                (public_ip, moment, moment, port, port),
            )
            session_id = rows[0][0] if rows else None

        # find i lookup korzystają z tej samej agregacji i mapowania klienta.
        lookup = self.nat444_lookup(
            public_ip, port, when=moment, limit=limit
        )
        candidates = lookup.get("candidates") or []

        selected = None
        if session_id:
            selected = next(
                (
                    candidate for candidate in candidates
                    if str(candidate.get("session_id")) == str(session_id)
                ),
                None,
            )

        # Funkcja może zwrócić NULL; wtedy pokazujemy najnowszego kandydata.
        if selected is None and candidates:
            selected = candidates[0]

        client = (
            selected.get("client")
            if selected
            else self.radacct_session(session_id)
        )

        return {
            "public_ip": public_ip,
            "port": port,
            "when": moment.strftime("%Y-%m-%d %H:%M:%S"),
            "found": selected is not None or bool(session_id),
            "session_id": (
                selected.get("session_id") if selected else session_id
            ),
            "client": client,
            "candidate": selected,
            "count": len(candidates),
            "records": lookup.get("records", 0),
            "candidates": candidates,
            "rows": candidates,
            "source": "%s+%s" % (source, lookup.get("source")),
        }

    def nat444_lookup(self, public_ip, port, when=None, limit=500):
        """Wszystkie pasujące przypisania NAT, zagregowane po sesjach."""
        public_ip = str(public_ip or "").strip()
        if not public_ip:
            raise ValueError("brak publicznego IP (NATPublicAddress)")

        port = parse_port(port)
        moment = parse_moment(when)
        limit = max(1, min(int(limit or 500), 2000))
        conn = self.conn("radius")

        source = "procedure"
        rows = None

        try:
            rows = conn.call_procedure(
                "nat444_lookup",
                (public_ip, port, moment),
            )
        except Exception as exc:
            # Brak procedury lub stare uprawnienia -> ten sam SQL.
            if self._mysql_error_code(exc) not in (
                1305, 1064, 1318, 1370, 1146,
            ):
                raise
            source = "sql"

        if rows is None:
            rows = conn.query_dict(
                NAT444_LOOKUP_SQL,
                (public_ip, moment, moment, port, port, limit),
            )

        raw_count = len(rows or [])
        normalized = [
            item
            for item in (
                self._nat444_lookup_row(row, port)
                for row in (rows or [])[:limit]
            )
            if item
        ]

        candidates = self._nat444_group_rows(normalized)
        for candidate in candidates:
            candidate["client"] = self.radacct_session(
                candidate.get("session_id")
            )

        return {
            "public_ip": public_ip,
            "port": port,
            "when": moment.strftime("%Y-%m-%d %H:%M:%S"),
            "found": bool(candidates),
            # Unikalne sesje/kandydaci
            "count": len(candidates),
            # Surowe rekordy NAT przed grupowaniem
            "records": raw_count,
            "candidates": candidates,
            # Alias dla istniejącego shell/web.
            "rows": candidates,
            "source": source,
            "truncated": raw_count > limit,
        }

    def nat444_session(self, session_id, limit=200):
        """Wszystkie przypisania portow dla Acct-Session-Id (krok dalej z wyniku)."""
        session_id = str(session_id or "").strip()
        if not session_id:
            raise ValueError("brak Acct-Session-Id")
        rows = self.nat444_by_session(session_id, limit=int(limit or 200))
        return {"session_id": session_id, "count": len(rows), "rows": rows,
                "source": "table"}

    @staticmethod
    def _nat_ts(value):
        if value in (None, ""):
            return None
        if isinstance(value, (int, float)):
            return float(value)
        try:
            return value.timestamp()
        except AttributeError:
            pass
        try:
            return datetime.fromisoformat(str(value)).timestamp()
        except (TypeError, ValueError):
            return None

    @classmethod
    def _nat444_lookup_row(cls, row, port=None):
        """Jeden surowy rekord procedury/SQL -> format wspólny."""
        if not row:
            return None

        if isinstance(row, dict):
            get = row.get
        else:
            keys = (
                "AcctSessionId", "FramedIPAddress", "NATPublicAddress",
                "NATStartPort", "NATEndPort", "NATStartTime",
                "NATStopTime", "NATUpdateTime", "stan", "trwalo_s",
            )
            get = dict(zip(keys, row)).get

        start = get("NATStartTime")
        stop = get("NATStopTime")
        update = get("NATUpdateTime")
        stan = get("stan") or ("ACTIVE" if stop is None else "CLOSED")
        active = str(stan).upper() == "ACTIVE"
        seconds = get("trwalo_s")

        if seconds is None and start:
            try:
                seconds = int(
                    ((stop or datetime.now()) - start).total_seconds()
                )
            except (TypeError, AttributeError):
                seconds = None

        p_start = get("NATStartPort")
        p_end = get("NATEndPort")

        result = {
            "session_id": get("AcctSessionId"),
            "framed_ip": get("FramedIPAddress"),
            "public_ip": get("NATPublicAddress"),
            "port_start": p_start,
            "port_end": p_end,
            "ports": "%s-%s" % (p_start, p_end),
            "start": str(start) if start else None,
            "stop": str(stop) if stop else None,
            "update": str(update) if update else None,
            "start_ts": cls._nat_ts(start),
            "stop_ts": cls._nat_ts(stop),
            "update_ts": cls._nat_ts(update),
            "active": active,
            "stan": stan,
            "trwalo_s": int(seconds) if seconds is not None else None,
            "minutes": (
                max(0, int(seconds) // 60)
                if seconds is not None else None
            ),
        }

        if port is not None:
            try:
                result["in_range"] = (
                        int(str(p_start)) <= int(port) <= int(str(p_end))
                )
            except (TypeError, ValueError):
                result["in_range"] = None
        return result

    @classmethod
    def _nat444_group_rows(cls, rows):
        """Grupowanie po (AcctSessionId, FramedIPAddress).

        Nie łączymy różnych AcctSessionId w jednego klienta.
        Ostatni rekord decyduje o aktualnym stanie grupy.
        """
        grouped = {}

        for item in rows or []:
            key = (
                str(item.get("session_id") or ""),
                str(item.get("framed_ip") or ""),
            )
            grouped.setdefault(key, []).append(item)

        output = []
        for events in grouped.values():
            events.sort(
                key=lambda item: item.get("start_ts") or 0,
                reverse=True,
            )
            latest = events[0]
            first = events[-1]

            stop = latest.get("stop")
            start_dt = first.get("start")
            stop_dt = latest.get("stop")

            start_ts = first.get("start_ts")
            stop_ts = latest.get("stop_ts")

            seconds = None
            if start_ts is not None:
                seconds = int(
                    (stop_ts or datetime.now().timestamp()) - start_ts
                )
                seconds = max(0, seconds)

            group = dict(latest)
            group.update({
                # Pierwsze przydzielenie NAT dla tej sesji
                "start": first.get("start"),
                # Ostatnia aktualizacja po CoA / interim-update
                "last_event": latest.get("start"),
                "stop": stop_dt,
                "update": latest.get("update") or latest.get("start"),
                "active": latest.get("active"),
                "stan": latest.get("stan"),
                "events": len(events),
                "trwalo_s": seconds,
                "minutes": seconds // 60 if seconds is not None else None,
                "history": events,
            })
            output.append(group)

        output.sort(
            key=lambda item: item["history"][0].get("start_ts") or 0,
            reverse=True,
        )
        return output

    # ------------------------------------------------------------------ NAT 1:1 / 1:N
    def nat1n_actual(self, internal_ip, limit=10):
        sql = (
            "SELECT external_ip, internal_ip, start_date, stop_date FROM nat1n "
            "WHERE internal_ip = %s "
            "ORDER BY (stop_date IS NULL) DESC, start_date DESC LIMIT %s"
        )
        try:
            rows = self.conn("agry").query_dict(sql, (str(internal_ip), int(limit))) or []
        except Exception as exc:
            self.logger.display("e1", f"nat1n: {exc}", "DB")
            return []
        return [{
            "external_ip": row.get("external_ip"),
            "internal_ip": row.get("internal_ip"),
            "start": str(row.get("start_date")) if row.get("start_date") else None,
            "stop": str(row.get("stop_date")) if row.get("stop_date") else None,
            "active": row.get("stop_date") is None,
        } for row in rows]

    def fw_forward_list(self, ip, limit=50):
        sql = ("SELECT id, proto, src_ip, sport, dst_ip, dport, action FROM firewall "
               "WHERE dst_ip LIKE %s ORDER BY id ASC LIMIT %s")
        try:
            rows = self.conn("agry").query_dict(sql, (f"%{ip}%", int(limit))) or []
        except Exception as exc:
            self.logger.display("e1", f"firewall: {exc}", "DB")
            return []
        return rows

    # ------------------------------------------------------------------ dane abonenta
    def client_id_by_username(self, username):
        try:
            rows = self.conn("isas").query(
                "SELECT client_id FROM clients_pppoe_to_agr_mms "
                "WHERE lower(username) = %s LIMIT 1", (str(username).lower(),))
        except Exception:
            return None
        return rows[0][0] if rows else None

    def client_info(self, client_id):
        if client_id is None:
            return None
        try:
            rows = self.conn("isas").query_dict(
                "SELECT * FROM public.clients WHERE id = %s", (client_id,))
        except Exception as exc:
            self.logger.display("e1", f"clients: {exc}", "DB")
            return None
        if not rows:
            return None
        row = rows[0]
        keys = ("id", "client_code", "client_name1", "client_name2", "postal_code",
                "city_name", "street_name", "home_no", "flat_no", "email", "phone")
        info = {k: row.get(k) for k in keys if k in row}
        name = " ".join(str(info.get(k) or "") for k in ("client_name1", "client_name2")).strip()
        info["name"] = name or None
        address = " ".join(str(info.get(k) or "") for k in ("street_name", "home_no")).strip()
        if info.get("flat_no"):
            address += f"/{info['flat_no']}"
        if info.get("city_name"):
            address += f", {info['postal_code'] or ''} {info['city_name']}"
        info["address"] = address.strip(" ,") or None
        return info

    # ------------------------------------------------------------------ wzbogacanie
    @staticmethod
    def _enrich_ip_key(value):
        """10.16.64.115 i 10.16.64.115/32 -> ten sam klucz."""
        import ipaddress

        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        try:
            return str(ipaddress.ip_interface(text).ip)
        except ValueError:
            return text.split("/", 1)[0].lower()

    def enrich(self, clients, desired, customer=False):
        """Router (actual) + baza (desired) -> pełny obiekt w cache/API.

        Dopasowanie:
          1. po znormalizowanym IPv4 (z /32 i bez /32),
          2. awaryjnie po username, ale tylko gdy występuje raz w desired.
        """
        desired_by_ip = {}
        for key, other in (desired or {}).items():
            ip_key = self._enrich_ip_key(
                getattr(other, "pppoe_ip", None) or key
            )
            if ip_key:
                desired_by_ip[ip_key] = other

        desired_by_login = {}
        for other in desired_by_ip.values():
            login = str(getattr(other, "username", "") or "").strip().lower()
            if login:
                desired_by_login.setdefault(login, []).append(other)

        customers = {}
        matched = 0
        unmatched = []

        for key, client in (clients or {}).items():
            ip_key = self._enrich_ip_key(
                getattr(client, "pppoe_ip", None) or key
            )
            other = desired_by_ip.get(ip_key)

            if other is None:
                login = str(getattr(client, "username", "") or "").strip().lower()
                candidates = desired_by_login.get(login, [])
                if len(candidates) == 1:
                    other = candidates[0]

            if other is None:
                if len(unmatched) < 8:
                    unmatched.append(
                        "%s (%s)" % (ip_key or key, getattr(client, "username", ""))
                    )
                continue

            # Uzupełnia client.db w tym db["band"], client_id, description itd.
            client.merge_db(other)

            if customer:
                cid = client.client_id
                if cid is not None and cid not in customers:
                    customers[cid] = self.client_info(cid)
                if customers.get(cid):
                    client.db["customer"] = customers[cid]

            client.seen_at = time.time()
            matched += 1

        total = len(clients or {})
        self.logger.display(
            "2v",
            "enrich: dopasowano %d/%d sesji; bez pary=%d"
            % (matched, total, total - matched),
            "DB",
        )
        if unmatched:
            self.logger.display(
                "2v",
                "enrich bez pary (przykłady): %s" % ", ".join(unmatched),
                "DB",
            )
        return clients
    # ------------------------------------------------------------------ RADIUS (do coa.py)
    def sql_radius_pppoe_sessions(self, username=None, ip=None):
        if username is not None:
            return self.conn("radius").query(
                "SELECT * FROM radius.pppoe_acct WHERE username = %s", (username,))
        if ip is not None:
            return self.conn("radius").query(
                "SELECT * FROM radius.pppoe_acct WHERE ip = %s", (ip,))
        return None

    def session_id(self, username=None, days=None, ip=None):
        """Zwraca najnowszą aktywną sesję z radacct:
        [(acctsessionid, nasipaddress, framedipaddress, acctuniqueid)] lub None.
        """
        days = int(
            days
            or (self.config.get("radius") or {}).get("active_session_days", 30)
        )
        since = datetime.now() - timedelta(days=days)
        username = str(username or "").strip()
        ip_text = str(ip or "").strip().split("/", 1)[0] if ip else ""

        conn = self.conn("radius")

        # 1) Jeśli znamy zarówno login, jak i aktualne IP klienta
        if username and ip_text:
            rows = conn.query(
                "SELECT acctsessionid, nasipaddress, framedipaddress, acctuniqueid "
                "FROM radacct "
                "WHERE username = %s AND framedipaddress = %s "
                "AND acctstoptime IS NULL AND acctstarttime >= %s "
                "ORDER BY acctstarttime DESC LIMIT 1",
                (username, ip_text, since),
            )
            if rows:
                return rows

        # 2) Najnowsza aktywna sesja po samym loginie (w oknie partycji)
        if username:
            rows = conn.query(
                "SELECT acctsessionid, nasipaddress, framedipaddress, acctuniqueid "
                "FROM radacct "
                "WHERE username = %s AND acctstoptime IS NULL "
                "AND acctstarttime >= %s "
                "ORDER BY acctstarttime DESC LIMIT 1",
                (username, since),
            )
            if rows:
                return rows

            # Fallback dla długich sesji (> active_session_days), dokładnie jak w coa.py
            rows = conn.query(
                "SELECT acctsessionid, nasipaddress, framedipaddress, acctuniqueid "
                "FROM radacct "
                "WHERE username = %s AND acctstoptime IS NULL "
                "ORDER BY acctstarttime DESC LIMIT 1",
                (username,),
            )
            if rows:
                return rows

        # 3) Fallback po samym Framed-IP-Address
        if ip_text:
            rows = conn.query(
                "SELECT acctsessionid, nasipaddress, framedipaddress, acctuniqueid "
                "FROM radacct "
                "WHERE framedipaddress = %s AND acctstoptime IS NULL "
                "AND acctstarttime >= %s "
                "ORDER BY acctstarttime DESC LIMIT 1",
                (ip_text, since),
            )
            if rows:
                return rows

        return None


    def isas_speed(self, username):
        return self.conn("isas").query("""
            SELECT mir2_in AS down_speed, mir2_out AS up_speed
            FROM public.clients_dump_pppoe WHERE username = %s LIMIT 1
        """, (str(username).lower(),))


# zgodność ze starym kodem: INIT() robił to samo co DB()
INIT = DB