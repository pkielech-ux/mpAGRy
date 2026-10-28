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