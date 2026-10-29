"""CoA / Disconnect-Request: cache sesji RADIUS, retry, fallback NAS."""
from __future__ import annotations

from .logger import Logger
from .paths import resolve

USER_NAME = "User-Name"
ACCT_SESSION_ID = "Acct-Session-Id"
AVPAIR = "Huawei-AVpair"


class RadiusControl:
    def __init__(self, config: dict, logger=None, db=None, state=None, nas_resolver=None):
        self.config = config or {}
        self.logger = logger or Logger()
        self.db = db
        self.state = state
        self.nas_resolver = nas_resolver
        cfg = (config or {}).get("radius", {}) or {}
        self.secret = (cfg.get("secret") or "").encode()
        self.dictionary_path = resolve(cfg.get("dictionary", "data/dictionary"))
        self.timeout = int(cfg.get("timeout", 30))
        self.retries = int(cfg.get("retries", 2))
        self.session_ttl = int(cfg.get("session_cache_ttl", 120))
        self.active_days = int(cfg.get("active_session_days", 30))
        self.allow_without_session_id = bool(cfg.get("allow_without_session_id", True))
        self.nas_fallback = bool(cfg.get("nas_fallback", True))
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
                self.logger.display("err", f"brak dictionary: {self.dictionary_path}", "RADIUS")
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

    # ------------------------------------------------------------------ sesja (radacct)
    def _cache_key(self, username):
        return f"radius:session:{str(username).lower()}"

    def session(self, username):
        if self.state is not None:
            cached = self.state.get_json(self._cache_key(username))
            if cached:
                return cached
        info = None
        if self.db is not None:
            try:
                rows = self.db.session_id(username, days=self.active_days)
                if rows:
                    row = rows[0]
                    info = {"session_id": row[0], "nas": row[1],
                            "framed_ip": row[2] if len(row) > 2 else None,
                            "unique_id": row[3] if len(row) > 3 else None}
            except Exception as exc:
                self.logger.display("e1", f"radacct: {exc}", "RADIUS")
        if info and self.state is not None:
            self.state.set_json(self._cache_key(username), info, ttl=self.session_ttl)
        return info

    def resolve(self, username, router=None):
        """(session_id, nas) - z radacct, cache lub fallback host routera."""
        info = self.session(username) or {}
        session_id = info.get("session_id")
        nas = info.get("nas")
        if not nas and router and self.nas_fallback and self.nas_resolver:
            try:
                nas = self.nas_resolver(router)
                if nas:
                    self.logger.display("e3", f"{username}: NAS z configu ({nas})", "RADIUS")
            except Exception:
                nas = None
        return session_id, nas

    # ------------------------------------------------------------------ wysyłka
    def send(self, code, username, attributes, nas=None, session_id=None, router=None):
        from pyrad import packet as pkt

        if not session_id or not nas:
            db_session, db_nas = self.resolve(username, router)
            session_id = session_id or db_session
            nas = nas or db_nas
        if not nas:
            return {"status": "error", "username": username,
                    "error": "brak NAS (radacct + fallback)"}
        if not session_id and not self.allow_without_session_id:
            return {"status": "error", "username": username, "nas": nas,
                    "error": "brak Acct-Session-Id (wymagane)"}

        attrs = dict(attributes)
        attrs[USER_NAME] = username
        if session_id:
            attrs[ACCT_SESSION_ID] = session_id

        kind = "coa" if code == pkt.CoARequest else "disconnect"
        try:
            client = self.client(nas)
            params = {k.replace("-", "_"): v for k, v in attrs.items() if v is not None}
            reply = client.SendPacket(client.CreateCoAPacket(code=code, **params))
            ok = reply.code in (pkt.CoAACK, pkt.DisconnectACK)
            result = {"status": "ok" if ok else "error", "code": int(reply.code),
                      "nas": nas, "session_id": session_id, "username": username,
                      "kind": kind, "partial": not session_id}
            self.logger.display("p2" if ok else "e2",
                                f"{kind} {username} nas={nas} code={reply.code}", "RADIUS")
            return result
        except Exception as exc:
            detail = self._exc_text(exc)
            self.logger.display("e2", f"{kind} {username}@{nas}: {detail}", "RADIUS")
            return {"status": "error", "error": detail, "nas": nas,
                    "session_id": session_id, "username": username, "kind": kind}
    @staticmethod
    def _exc_text(exc):
        """pyrad.Timeout ma puste str() - zawsze zwroc czytelny opis."""
        text = str(exc).strip()
        name = type(exc).__name__
        if text:
            return f"{name}: {text}"
        if "timeout" in name.lower():
            return "timeout: brak odpowiedzi NAS (CoA/Disconnect UDP 3799)"
        return name or "nieznany blad RADIUS"

    def coa(self, username, down, up, nas=None, session_id=None, router=None):
        from pyrad import packet as pkt
        attributes = {self.attr_down: int(down), self.attr_up: int(up),
                      self.attr_unit: "qos:rate-unit=kbps"}
        return self.send(pkt.CoARequest, username, attributes, nas, session_id, router)

    def disconnect(self, username, nas=None, session_id=None, router=None):
        from pyrad import packet as pkt
        return self.send(pkt.DisconnectRequest, username, {}, nas, session_id, router)

    def health(self):
        return {"secret": bool(self.secret), "dictionary": str(self.dictionary_path),
                "dictionary_exists": self.dictionary_path.exists()}