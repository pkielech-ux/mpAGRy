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
from .logger import Logger
from datetime import datetime, timedelta

import threading
import time

# Kanoniczny format band = "down/up" [kbps].
# W bazach ISAS/MMS: mir2_in = download (do klienta), mir2_out = upload.
DB_BAND_DOWN = 5   # indeks kolumny mir2_in
DB_BAND_UP = 6     # indeks kolumny mir2_out


class DBConn:
    def __init__(self, name, cfg, logger):
        self.name = name
        self.cfg = cfg or {}
        self.logger = logger
        self.driver = self.cfg.get("driver", "pgsql" if "dsn" in self.cfg else "mysql")
        self._conn = None
        self._lock = threading.RLock()

    def connect(self):
        with self._lock:
            if self._conn is not None:
                return self._conn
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
                    )
                else:
                    import psycopg2
                    self._conn = psycopg2.connect(self.cfg.get("dsn"),
                                                  connect_timeout=int(self.cfg.get("connect_timeout", 10)))
                self.logger.display("2v", f"connect {self.name}", "DB")
            except Exception as exc:
                self._conn = None
                self.logger.display("err", f"brak połączenia {self.name}: {exc}", "DB")
            return self._conn

    def query(self, sql, params=None, fetch=True):
        with self._lock:
            conn = self.connect()
            if conn is None:
                raise ConnectionError(f"{self.name}: brak połączenia")
            cursor = conn.cursor()
            try:
                cursor.execute(sql, params or ())
                if fetch:
                    return cursor.fetchall()
                conn.commit()
                return None
            finally:
                try:
                    cursor.close()
                except Exception:
                    pass

    def query_dict(self, sql, params=None):
        """Jak query(), ale zwraca [dict] (nazwy kolumn z cursor.description)."""
        with self._lock:
            conn = self.connect()
            if conn is None:
                raise ConnectionError(f"{self.name}: brak połączenia")
            cursor = conn.cursor()
            try:
                cursor.execute(sql, params or ())
                columns = [c[0] for c in cursor.description]
                return [dict(zip(columns, row)) for row in cursor.fetchall()]
            finally:
                try:
                    cursor.close()
                except Exception:
                    pass

    def close(self):
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                    self.logger.display("2v", f"close {self.name}", "DB")
                except Exception:
                    pass
                self._conn = None


class DB:
    def __init__(self, config=None, logger=None):
        self.logger = logger or Logger()
        self.config = config or {}
        self._conns = {}
        self.profile = True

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

    # ------------------------------------------------------------------ NAT 1:1 / 1:N
    def nat1n_actual(self, internal_ip, limit=10):
        sql = ("SELECT external_ip, internal_ip, start_date, stop_date FROM nat1n "
               "WHERE internal_ip = %s ORDER BY start_date DESC LIMIT %s")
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

    # ------------------------------------------------------------------ historia RADIUS
    def pppoe_history(self, username=None, ip=None, limit=25):
        if username:
            where, params = "username = %s", [str(username).lower()]
        elif ip:
            where, params = "framedipaddress = %s", [str(ip)]
        else:
            return []
        sql = ("SELECT acctsessionid, username, nasipaddress, framedipaddress, callingstationid, "
               "acctstarttime, acctstoptime, acctterminatecause, acctsessiontime "
               f"FROM radacct WHERE {where} ORDER BY acctstarttime DESC LIMIT %s")
        params.append(int(limit))
        try:
            rows = self.conn("radius").query_dict(sql, tuple(params)) or []
        except Exception as exc:
            self.logger.display("e1", f"radacct: {exc}", "DB")
            return []
        return [{
            "session_id": row.get("acctsessionid"),
            "username": row.get("username"),
            "nas": row.get("nasipaddress"),
            "ip": row.get("framedipaddress"),
            "mac": row.get("callingstationid"),
            "start": str(row.get("acctstarttime")) if row.get("acctstarttime") else None,
            "stop": str(row.get("acctstoptime")) if row.get("acctstoptime") else None,
            "cause": row.get("acctterminatecause"),
            "duration": human_duration(row.get("acctsessiontime")),
            "active": row.get("acctstoptime") is None,
        } for row in rows]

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
    def enrich(self, clients, desired, customer=False):
        """Router (actual) + baza (desired) -> jeden, pełny obiekt w cache/API."""
        customers = {}
        for ip, client in clients.items():
            other = desired.get(ip)
            if other is None:
                continue
            client.merge_db(other)
            if customer:
                cid = client.client_id
                if cid is not None and cid not in customers:
                    customers[cid] = self.client_info(cid)
                if customers.get(cid):
                    client.db["customer"] = customers[cid]
            client.seen_at = time.time()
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

    def session_id(self, username):
        """(acctsessionid, nasipaddress) aktywnej sesji - potrzebne do CoA/Disconnect."""
        rows = self.conn("radius").query("""
            SELECT acctsessionid, nasipaddress, framedipaddress
            FROM radacct
            WHERE username = %s AND acctstoptime IS NULL
            ORDER BY acctstarttime DESC LIMIT 1
        """, (username,))
        return rows or None

    def isas_speed(self, username):
        return self.conn("isas").query("""
            SELECT mir2_in AS down_speed, mir2_out AS up_speed
            FROM public.clients_dump_pppoe WHERE username = %s LIMIT 1
        """, (str(username).lower(),))


# zgodność ze starym kodem: INIT() robił to samo co DB()
INIT = DB