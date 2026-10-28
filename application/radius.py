"""CoA / Disconnect-Request (klasa wewnętrzna - następca konsolowego coa.py).

Mapowanie atrybutów (konfigurowalne w data/config.json -> radius.coa_attributes):
    down -> Huawei-Output-Average-Rate   (mir2_in  w ISAS/MMS)
    up   -> Huawei-Input-Average-Rate    (mir2_out w ISAS/MMS)
"""
from __future__ import annotations

from .logger import Logger
from .paths import resolve

USER_NAME = "User-Name"
ACCT_SESSION_ID = "Acct-Session-Id"
AVPAIR = "Huawei-AVpair"


class RadiusControl:
    def __init__(self, config: dict, logger=None, db=None):
        self.config = config or {}
        self.logger = logger or Logger()
        self.db = db
        cfg = (config or {}).get("radius", {}) or {}
        self.secret = (cfg.get("secret") or "").encode()
        self.dictionary_path = resolve(cfg.get("dictionary", "data/dictionary"))
        self.timeout = int(cfg.get("timeout", 30))
        self.retries = int(cfg.get("retries", 2))
        attrs = cfg.get("coa_attributes", {}) or {}
        self.attr_down = attrs.get("down", "Huawei-Output-Average-Rate")
        self.attr_up = attrs.get("up", "Huawei-Input-Average-Rate")
        self.attr_unit = attrs.get("unit", "Huawei-AVpair")
        self._dict = None

    # ------------------------------------------------------------------ pyrad
    def dictionary(self):
        if self._dict is None:
            import pyrad.dictionary as pydict
            if not self.dictionary_path.exists():
                self.logger.display("err", f"brak pliku dictionary: {self.dictionary_path}", "RADIUS")
                self._dict = pydict.Dictionary()
            else:
                self._dict = pydict.Dictionary(str(self.dictionary_path))
        return self._dict

    def client(self, nas_ip, port=None):
        from pyrad.client import Client
        client = Client(server=nas_ip, secret=self.secret, dict=self.dictionary(),
                        coaport=int(port) if port else 3799)
        client.timeout = self.timeout
        client.retries = self.retries
        return client

    # ------------------------------------------------------------------ sesja
    def session(self, username):
        """(session_id, nas_ip) z radacct - może być też podane z zewnątrz."""
        if self.db is None:
            return None
        rows = self.db.session_id(username)
        if not rows:
            return None
        row = rows[0]
        return {"session_id": row[0], "nas": row[1], "framed_ip": row[2] if len(row) > 2 else None}

    # ------------------------------------------------------------------ wysyłka
    def send(self, code, username, attributes, nas=None, session_id=None):
        from pyrad import packet as pkt

        session = self.session(username) if (nas is None or session_id is None) else None
        nas = nas or (session or {}).get("nas")
        session_id = session_id or (session or {}).get("session_id")
        if not nas:
            return {"status": "error", "error": "brak NAS/IP sesji (radacct)", "username": username}
        if not session_id:
            return {"status": "error", "error": "brak Acct-Session-Id", "username": username}

        attrs = dict(attributes)
        attrs[USER_NAME] = username
        attrs[ACCT_SESSION_ID] = session_id

        try:
            client = self.client(nas)
            pyrad_attrs = {k.replace("-", "_"): v for k, v in attrs.items() if v is not None}
            request = client.CreateCoAPacket(code=code, **pyrad_attrs)
            reply = client.SendPacket(request)
            result = {
                "status": "ok" if reply.code in (pkt.CoAACK, pkt.DisconnectACK) else "error",
                "code": int(reply.code),
                "nas": nas,
                "session_id": session_id,
                "username": username,
                "kind": "coa" if code == pkt.CoARequest else "disconnect",
            }
            self.logger.display("p2" if result["status"] == "ok" else "e2",
                                f"{result['kind']} {username} nas={nas} code={reply.code}",
                                "RADIUS")
            return result
        except Exception as exc:
            self.logger.display("e2", f"{username}@{nas}: {exc}", "RADIUS")
            return {"status": "error", "error": str(exc), "nas": nas,
                    "session_id": session_id, "username": username}

    def coa(self, username, down, up, nas=None, session_id=None):
        from pyrad import packet as pkt
        attributes = {
            self.attr_down: int(down),
            self.attr_up: int(up),
            self.attr_unit: "qos:rate-unit=kbps",
        }
        return self.send(pkt.CoARequest, username, attributes, nas, session_id)

    def disconnect(self, username, nas=None, session_id=None):
        from pyrad import packet as pkt
        return self.send(pkt.DisconnectRequest, username, {}, nas, session_id)

    def health(self):
        return {"secret": bool(self.secret), "dictionary": str(self.dictionary_path),
                "dictionary_exists": self.dictionary_path.exists()}