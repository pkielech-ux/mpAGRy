"""CoA / Disconnect-Request dla Huawei NE8000.

Kolejność ustalania Acct-Session-Id:
  1. session_id przekazane z cache routera (display access-user ... verbose)
  2. najnowsza aktywna sesja z tabeli radacct (acctstoptime IS NULL)

Kolejność ustalania adresu NAS dla CoA/DM:
  1. jawny parametr w config.json:
       router.<ROUTER>.radius_nas (lub aliasy: nas_ip, nas, coa_nas)
       albo radius.radius_nas / radius.nas_ip / radius.nas_map.<ROUTER>
  2. jeśli parametr w config.json jest pusty -> nasipaddress z radacct

CLI diagnostyczne:
  python3 -m application.radius --session LOGIN --router AGR34
  python3 -m application.radius --session LOGIN --router AGR34 --coa 51200 3072 --send
  python3 -m application.radius --session LOGIN --router AGR34 --disconnect --send
"""
from __future__ import annotations

import argparse
import json
import sys

from .client import extract_session_id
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
        self.coaport = int(cfg.get("coaport", 3799) or 3799)
        self.timeout = int(cfg.get("timeout", 5) or 5)
        self.retries = int(cfg.get("retries", 1) if cfg.get("retries") is not None else 1)
        self.session_ttl = int(cfg.get("session_cache_ttl", 120))
        self.active_days = int(cfg.get("active_session_days", 30))
        # Huawei NE8000 wymaga Acct-Session-Id; pakiet bez ID jest ignorowany przez NAS
        self.allow_without_session_id = False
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
                        coaport=int(port or self.coaport or 3799))
        client.timeout = self.timeout
        client.retries = self.retries
        return client

    # ------------------------------------------------------------------ NAS z config.json
    def configured_nas(self, router=None):
        """Zwraca jawnie skonfigurowany adres IP do CoA/DM z config.json (lub None)."""
        if router and self.nas_resolver:
            try:
                resolved = self.nas_resolver(router)
                if resolved not in (None, ""):
                    return str(resolved).strip()
            except Exception as exc:
                self.logger.display("e3", f"NAS resolver {router}: {exc}", "RADIUS")

        routers_cfg = (self.config.get("router") or {})
        if router:
            entry = routers_cfg.get(router)
            if entry is None:
                for key, val in routers_cfg.items():
                    if str(key).lower() == str(router).lower():
                        entry = val
                        break
            if isinstance(entry, dict):
                for field_name in ("radius_nas", "nas_ip", "nas", "coa_nas",
                                   "radius_host", "nasipaddress"):
                    val = entry.get(field_name)
                    if val not in (None, ""):
                        return str(val).strip()

        rad_cfg = (self.config.get("radius") or {})
        nas_map = rad_cfg.get("nas_map")
        if router and isinstance(nas_map, dict):
            for key, val in nas_map.items():
                if str(key).lower() == str(router).lower() and val not in (None, ""):
                    return str(val).strip()

        for field_name in ("radius_nas", "nas_ip", "nas", "coa_nas",
                           "nas_override", "server", "host"):
            val = rad_cfg.get(field_name)
            if val not in (None, ""):
                return str(val).strip()

        return None

    # ------------------------------------------------------------------ sesja (cache / radacct)
    def _cache_key(self, username=None, ip=None):
        ident = (username or ip or "").strip().lower()
        return f"radius:session:{ident}"

    def _session_from_redis_cache(self, username=None, ip=None):
        """Próbuje odczytać sesję bezpośrednio z SessionCache w Redisie (mpagr:cache:sessions)."""
        if self.state is None:
            return None
        r = getattr(self.state, "r", None)
        prefix = getattr(self.state, "prefix", "mpagr")
        if r is None:
            return None
        key = f"{prefix}:cache:sessions"
        try:
            if ip:
                raw = r.hget(key, str(ip).strip().split("/")[0])
                if raw:
                    data = json.loads(raw)
                    sid = (data.get("session_id")
                           or data.get("acct_session_id")
                           or extract_session_id(data.get("raw") or {}))
                    if sid:
                        return {
                            "session_id": sid,
                            "router": data.get("router"),
                            "framed_ip": data.get("pppoe_ip"),
                            "source": "cache routera",
                        }
            if username:
                uname = str(username).strip().lower()
                all_sessions = r.hgetall(key) or {}
                for raw in all_sessions.values():
                    try:
                        data = json.loads(raw)
                    except Exception:
                        continue
                    if str(data.get("username") or "").strip().lower() == uname:
                        sid = (data.get("session_id")
                               or data.get("acct_session_id")
                               or extract_session_id(data.get("raw") or {}))
                        if sid:
                            return {
                                "session_id": sid,
                                "router": data.get("router"),
                                "framed_ip": data.get("pppoe_ip"),
                                "source": "cache routera",
                            }
        except Exception:
            pass
        return None

    def session(self, username=None, ip=None):
        """Zwraca najnowszą aktywną sesję z radacct."""
        if self.db is None:
            return None
        try:
            rows = self.db.session_id(username=username, days=self.active_days, ip=ip)
            if rows:
                row = rows[0]
                return {
                    "session_id": row[0],
                    "nas": row[1],
                    "framed_ip": row[2] if len(row) > 2 else None,
                    "unique_id": row[3] if len(row) > 3 else None,
                    "source": "radacct",
                }
        except Exception as exc:
            self.logger.display("e1", f"radacct: {exc}", "RADIUS")
        return None

    def resolve(self, username, router=None, session_id=None, ip=None):
        """Zwraca (Acct-Session-Id, NAS).

        Acct-Session-Id:
          1. przekazany z cache routera (session_id) lub odczytany z SessionCache
          2. najnowsza aktywna sesja z radacct
        NAS:
          1. jawny parametr w config.json (radius_nas / nas_ip)
          2. nasipaddress z radacct (gdy parametr w config.json jest pusty)
        """
        cached_id = str(session_id).strip() if session_id else None
        source = "cache routera" if cached_id else None

        if not cached_id:
            cached_info = self._session_from_redis_cache(username=username, ip=ip)
            if cached_info and cached_info.get("session_id"):
                cached_id = cached_info["session_id"]
                router = router or cached_info.get("router")
                ip = ip or cached_info.get("framed_ip")
                source = cached_info.get("source", "cache routera")

        cfg_nas = self.configured_nas(router)
        db_id = None
        db_nas = None

        # Odpytaj radacct tylko gdy brakuje session_id lub gdy w config.json nie podano NAS
        if not cached_id or not cfg_nas:
            info = self.session(username=username, ip=ip)
            if info:
                db_id = info.get("session_id")
                db_nas = info.get("nas")
                if not source and db_id:
                    source = "radacct"

        resolved_id = cached_id or db_id
        resolved_nas = cfg_nas or db_nas

        if not resolved_id:
            self.logger.display(
                "e2",
                f"{username}: brak aktywnego Acct-Session-Id (cache routera + radacct) - nie wysyłam",
                "RADIUS",
            )
        else:
            nas_src = "config" if cfg_nas else ("radacct" if db_nas else "brak")
            self.logger.display(
                "2v",
                f"sesja RADIUS {username}: id={resolved_id} ({source}) nas={resolved_nas or '-'} ({nas_src})",
                "RADIUS",
            )

        return resolved_id, resolved_nas

    @staticmethod
    def _reply_attr(reply, name):
        try:
            value = reply[name]
        except (KeyError, TypeError, AttributeError):
            return None
        if isinstance(value, (list, tuple)):
            value = value[0] if value else None
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        return value

    @staticmethod
    def _disconnect_cause_text(value):
        if value is None:
            return None
        try:
            cause = int(value)
        except (TypeError, ValueError):
            return str(value)

        descriptions = {
            201: "Huawei: Residual Session Context Removed / brak kontekstu po CID",
            202: "Invalid EAP Packet (Ignored)",
            401: "Unsupported Attribute",
            402: "Missing Attribute",
            403: "NAS Identification Mismatch",
            404: "Invalid Request",
            405: "Unsupported Service",
            406: "Unsupported Extension",
            501: "Administratively Prohibited",
            502: "Request Not Routable (Proxy)",
            503: "Session Context Not Found",
            504: "Session Context Not Removable",
            505: "Other Proxy Processing Error",
            506: "Resources Unavailable",
            507: "Request Initiated",
        }
        return "%s (%s)" % (descriptions.get(cause, "nieznany Error-Cause"), cause)

    # ------------------------------------------------------------------ wysyłka
    def send(self, code, username, attributes, nas=None, session_id=None,
             router=None, ip=None):
        from pyrad import packet as pkt

        is_coa = code == pkt.CoARequest
        kind = "coa" if is_coa else "disconnect"

        resolved_id, resolved_nas = self.resolve(
            username,
            router=router,
            session_id=session_id,
            ip=ip,
        )
        session_id = session_id or resolved_id
        nas = nas or resolved_nas

        if not session_id:
            return {
                "status": "error",
                "kind": kind,
                "username": username,
                "ip": ip,
                "router": router,
                "nas": nas,
                "error": "brak Acct-Session-Id (cache routera + radacct puste) - pakiet niewysłany",
            }

        if not nas:
            return {
                "status": "error",
                "kind": kind,
                "username": username,
                "ip": ip,
                "router": router,
                "session_id": session_id,
                "error": "brak adresu NAS (uzupełnij radius_nas w config.json lub radacct)",
            }

        attrs = dict(attributes or {})
        attrs[USER_NAME] = username
        attrs[ACCT_SESSION_ID] = session_id

        try:
            client = self.client(nas)
            params = {
                key.replace("-", "_"): value
                for key, value in attrs.items()
                if value is not None
            }
            request = client.CreateCoAPacket(code=code, **params)
            reply = client.SendPacket(request)

            reply_code = int(reply.code)
            expected_ack = pkt.CoAACK if is_coa else pkt.DisconnectACK
            ok = reply_code == expected_ack

            cause_raw = self._reply_attr(reply, "Error-Cause")
            cause_text = self._disconnect_cause_text(cause_raw)
            reply_message = self._reply_attr(reply, "Reply-Message")

            error = None
            if not ok:
                response_name = (
                    "Disconnect-NAK" if not is_coa and reply_code == 42
                    else "CoA-NAK" if is_coa and reply_code == 45
                    else f"RADIUS code {reply_code}"
                )
                details = [response_name]
                if cause_text:
                    details.append(f"Error-Cause: {cause_text}")
                if reply_message:
                    details.append(f"Reply-Message: {reply_message}")
                error = "; ".join(details)

            result = {
                "status": "ok" if ok else "error",
                "kind": kind,
                "code": reply_code,
                "error_cause": cause_raw,
                "reply_message": reply_message,
                "error": error,
                "username": username,
                "ip": ip,
                "router": router,
                "nas": nas,
                "session_id": session_id,
                "partial": False,
            }

            self.logger.display(
                "p2" if ok else "e2",
                "%s %s nas=%s session_id=%s code=%s%s"
                % (
                    kind,
                    username,
                    nas,
                    session_id,
                    reply_code,
                    " | " + error if error else "",
                ),
                "RADIUS",
            )
            return result

        except Exception as exc:
            detail = self._exc_text(exc)
            self.logger.display(
                "e2",
                f"{kind} {username}@{nas} (id={session_id}): {detail}",
                "RADIUS",
            )
            return {
                "status": "error",
                "kind": kind,
                "username": username,
                "ip": ip,
                "router": router,
                "nas": nas,
                "session_id": session_id,
                "error": detail,
            }

    @staticmethod
    def _exc_text(exc):
        text = str(exc).strip()
        if text:
            return f"{type(exc).__name__}: {text}"
        if "timeout" in type(exc).__name__.lower():
            return "timeout: brak odpowiedzi NAS (CoA/Disconnect UDP 3799)"
        return type(exc).__name__

    def coa(self, username, down, up, nas=None, session_id=None,
            router=None, ip=None):
        from pyrad import packet as pkt

        attributes = {
            self.attr_down: int(down),
            self.attr_up: int(up),
            self.attr_unit: "qos:rate-unit=kbps",
        }
        return self.send(
            pkt.CoARequest,
            username,
            attributes,
            nas=nas,
            session_id=session_id,
            router=router,
            ip=ip,
        )

    def disconnect(self, username, nas=None, session_id=None,
                   router=None, ip=None):
        from pyrad import packet as pkt

        return self.send(
            pkt.DisconnectRequest,
            username,
            {},
            nas=nas,
            session_id=session_id,
            router=router,
            ip=ip,
        )

    def health(self):
        return {
            "secret": bool(self.secret),
            "dictionary": str(self.dictionary_path),
            "dictionary_exists": self.dictionary_path.exists(),
            "timeout": self.timeout,
            "retries": self.retries,
            "configured_nas": self.configured_nas(),
        }


def _main(argv=None):
    from .config import ConfigLoader
    from .db import DB
    from .redis_server import RedisGuard
    from .cache import StateStore

    parser = argparse.ArgumentParser(description="Diagnostyka RADIUS CoA / Disconnect")
    parser.add_argument("--config", default=None)
    parser.add_argument("--session", required=True, help="login PPPoE")
    parser.add_argument("--router", default="AGR34")
    parser.add_argument("--ip", default=None)
    parser.add_argument("--nas", default=None, help="nadpisz IP NAS dla tego testu")
    parser.add_argument("--session-id", default=None, help="jawny Acct-Session-Id")
    parser.add_argument("--coa", nargs=2, type=int, metavar=("DOWN", "UP"))
    parser.add_argument("--disconnect", action="store_true")
    parser.add_argument("--send", action="store_true", help="faktycznie wyślij pakiet")
    args = parser.parse_args(argv)

    cfg = ConfigLoader(args.config).getConfig()
    logger = Logger(cfg)
    db = DB(cfg, logger)
    state = None
    try:
        guard = RedisGuard(cfg, logger)
        state = StateStore(guard.client(), (cfg.get("redis") or {}).get("prefix", "mpagr"))
    except Exception:
        pass

    rad = RadiusControl(cfg, logger, db, state=state)
    sid, nas = rad.resolve(args.session, router=args.router,
                           session_id=args.session_id, ip=args.ip)
    if args.nas:
        nas = args.nas

    print(json.dumps({
        "username": args.session,
        "router": args.router,
        "session_id": sid,
        "nas_effective": nas,
        "nas_from_config": rad.configured_nas(args.router),
        "timeout": rad.timeout,
        "retries": rad.retries,
    }, indent=2, ensure_ascii=False))

    if not args.send:
        return 0

    if args.coa:
        res = rad.coa(args.session, args.coa[0], args.coa[1],
                      nas=nas, session_id=sid, router=args.router, ip=args.ip)
    elif args.disconnect:
        res = rad.disconnect(args.session, nas=nas, session_id=sid,
                             router=args.router, ip=args.ip)
    else:
        print("Podaj --coa DOWN UP albo --disconnect razem z --send")
        return 2

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("status") == "ok" else 1


if __name__ == "__main__":
    sys.exit(_main())