"""Diagnostyka MPAGR - jedno zrodlo danych dla shell / web / API.

Kontrakt: title, kv[{title,items}], tables[{title,columns,rows,align,footer,note}],
notes[], error, count, returned, results, summary.

Zmiany:
  * kazdy klient jest uzupelniany przez ClientPPPoE.backfill_from_raw()
    (predkosci realtime, RX/TX, pakiety, uptime, session_id, parent_iface),
  * sesje per interfejs grupujemy po parent_iface (accel: vlan1426 z inbound-if,
    NE: Virtual-Ethernet0/2/2.2912) - nie po pppXXX,
  * sortowanie i limit dla pppoe show,
  * nat444 find/lookup z rozwiazaniem loginu.
"""
from __future__ import annotations

import time
from datetime import datetime

from .client import (ClientPPPoE, human_bytes, human_duration,
                     extract_session_id)
from .logger import Logger

SHOW_FIELDS = {
    "ip": "pppoe_ip", "login": "username", "username": "username",
    "client": "client_id", "client_id": "client_id", "ip6": "pppoe_ip6",
    "ip6dp": "pppoe_ip6_dp", "pd": "pppoe_ip6_dp", "if": "iface", "iface": "iface",
    "mac": "mac", "router": "router", "band": "band", "state": "state",
    "desc": "description",
}

SESS_COLS = ["login", "ip", "ip6 /64", "ip6 PD", "user-group", "iface", "band",
             "uptime", "router", "client_id", "state"]
RADACCT_COLS = ["start", "stop", "ip", "session_id", "cause", "duration", "rx",
                "tx", "nas"]
RADACCT_ALIGN = {"duration": "r", "rx": "r", "tx": "r"}
NAT444_COLS = ["public_ip", "ports", "framed_ip", "session_id", "start", "stop",
               "stan", "minutes"]
NAT444_ALIGN = {"minutes": "r"}
NAT1N_COLS = ["external_ip", "start", "stop", "active"]
FW_COLS = ["id", "action", "proto", "src_ip", "sport", "dst_ip", "dport"]
FW_ALIGN = {"id": "r", "sport": "r", "dport": "r"}
ACTION_COLS = ["time", "id", "kind", "login", "ip", "method", "status", "ms",
               "nas", "error"]
ACTION_ALIGN = {"ms": "r"}
LONG_FIELDS = {"output", "raw", "steps"}

SORT_KEYS = {
    "uptime": lambda s: (s.get("uptime") if s.get("uptime") is not None else -1),
    "login": lambda s: str(s.get("username") or "").lower(),
    "ip": lambda s: str(s.get("pppoe_ip") or ""),
    "router": lambda s: str(s.get("router") or "").lower(),
    "band": lambda s: _band_down(s.get("band")),
    "client_id": lambda s: str(s.get("client_id") or ""),
}


def _table(title, columns, rows, align=None, footer=None, note=None):
    out = []
    for row in rows or []:
        out.append([row.get(c) for c in columns] if isinstance(row, dict)
                   else list(row))
    block = {"title": title, "columns": list(columns), "rows": out}
    if align:
        block["align"] = align
    if footer:
        block["footer"] = list(footer)
    if note:
        block["note"] = note
    return block


def _kv(title, items):
    return {"title": title,
            "items": [[str(k), "" if v is None else str(v)] for k, v in items]}


def _iso(ts):
    try:
        return datetime.fromtimestamp(float(ts)).isoformat(timespec="seconds") if ts else None
    except (TypeError, ValueError, OSError):
        return None


def _ts(value):
    if not value:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except (TypeError, ValueError):
        return None


def _band_down(value):
    try:
        return int(float(str(value).split("/")[0]))
    except (TypeError, ValueError, IndexError):
        return -1


def _band_text(value):
    if not value:
        return "-"
    try:
        down, up = str(value).split("/")[:2]
        return "%s/%s kbps" % (int(float(down)), int(float(up)))
    except (ValueError, AttributeError):
        return str(value)


def _is_accel(client):
    return str(getattr(client, "src", "") or "").lower() == "accel" or \
        str(getattr(client, "router_kind", "") or "").lower() == "accel"


def _short(value, limit=90):
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _action_login(item):
    for key in ("login", "username", "user"):
        value = (item or {}).get(key)
        if value:
            return value
    return ""


def _action_error(item):
    item = item or {}
    for key in ("error", "exception", "detail"):
        if item.get(key):
            return item[key]
    status = str(item.get("status") or "")
    if status in ("error", "blocked", "not_found", "timeout", "skipped"):
        reason = item.get("reason")
        return "status=%s%s" % (status, " (%s)" % reason if reason else "")
    return ""


class Diagnostics:
    def __init__(self, ctx, logger=None):
        self.ctx = ctx
        self.logger = logger or getattr(ctx, "logger", Logger())
        cfg = ((getattr(ctx, "cfg", {}) or {}).get("pppoe") or {}) \
            .get("diagnostics") or {}
        self.nat444_days = int(cfg.get("nat444_days", 7))
        self.timeline_days = int(cfg.get("timeline_days", 7))
        self.timeline_fallback_days = int(cfg.get("timeline_fallback_days", 30))
        self.history_limit = int(cfg.get("history_limit", 25))
        self.max_targets = int(cfg.get("max_targets", 25))
        self.action_limit = int(cfg.get("action_limit", 100))
        self.last_radacct_error = None

    # ------------------------------------------------------------ infrastruktura
    def _sessions(self):
        try:
            return self.ctx.cache.all() or {}
        except Exception as exc:
            self.logger.log("exception", "cache: %s" % exc, "DIAG")
            return {}

    @staticmethod
    def _from_session(session):
        client = ClientPPPoE.from_dict(session)
        return client.backfill_from_raw()

    def routers(self):
        out = []
        try:
            for info in self.ctx.routers.status():
                out.append({"name": info["name"], "host": info["host"],
                            "port": info["port"], "alive": info["alive"],
                            "last_ok": info.get("last_ok"),
                            "last_error": info.get("last_error")})
        except Exception as exc:
            self.logger.log("exception", "routers: %s" % exc, "DIAG")
        return out

    def router_name(self, value):
        if not value:
            return None
        needle = str(value).strip().lower()
        for item in self.routers():
            names = {item["name"].lower(), str(item["host"]).lower(),
                     ("%s:%s" % (item["host"], item["port"])).lower()}
            if needle in names:
                return item["name"]
        return None

    def _call(self, method, *args, **kwargs):
        fn = getattr(self.ctx.db, method, None)
        if fn is None:
            return None
        try:
            return fn(*args, **kwargs)
        except TypeError:
            try:
                return fn(*args)
            except Exception as exc:
                self.logger.log("exception", "%s: %s" % (method, exc), "DIAG")
                return None
        except Exception as exc:
            self.logger.log("exception", "%s: %s" % (method, exc), "DIAG")
            return None

    def _cache_age(self):
        try:
            return self.ctx.cache.age()
        except Exception:
            return "?"

    def _jobs_size(self):
        try:
            return self.ctx.jobs.size()
        except Exception:
            return "?"

    def _ppp_attr(self, attr):
        return getattr(getattr(self.ctx, "ppp", None), attr, None)

    def _version(self):
        try:
            return self.ctx.status().get("version")
        except Exception:
            return "?"

    # ------------------------------------------------------------ wyszukiwanie
    def _match(self, field="login", match="", router=None):
        key = str(field or "login").strip().lower()
        attr = None if key in ("all", "*", "", "any") else SHOW_FIELDS.get(key)
        if key not in ("all", "*", "", "any") and attr is None:
            raise ValueError("nieznane pole '%s' (dozwolone: %s)"
                             % (field, ", ".join(sorted(SHOW_FIELDS))))
        needle = str(match or "").strip().lower()
        router_name = self.router_name(router) or router
        router_needle = str(router_name).lower() if router_name else None

        found = []
        for session in self._sessions().values():
            if not isinstance(session, dict):
                continue
            if router_needle and str(session.get("router") or "").lower() != router_needle:
                continue
            if attr is None and not needle:
                found.append(session)
                continue
            values = [session.get(attr)] if attr else list(session.values())
            nested = session.get("db")
            if attr and isinstance(nested, dict):
                values.append(nested.get(attr))
            haystack = " ".join("" if v is None else str(v) for v in values).lower()
            if not needle or needle in haystack:
                found.append(session)
        found.sort(key=lambda s: str(s.get("pppoe_ip") or ""))
        return found

    def _match_ident(self, ident):
        ident = str(ident or "").strip()
        if not ident:
            return []
        by_ip = [s for s in self._match("ip", ident)
                 if str(s.get("pppoe_ip") or "").lower() == ident.lower()]
        if by_ip:
            return by_ip
        return [s for s in self._match("login", ident)
                if str(s.get("username") or "").lower() == ident.lower()]

    def _radacct(self, ident, days=None, limit=None, active_only=False):
        self.last_radacct_error = None
        days = int(days or self.nat444_days)
        limit = int(limit or self.history_limit)
        try:
            return self.ctx.db.pppoe_history(ident=ident, days=days, limit=limit,
                                             active_only=active_only) or []
        except Exception as exc:
            self.last_radacct_error = "%s: %s" % (type(exc).__name__, exc)
            self.logger.log("exception", "radacct: %s" % self.last_radacct_error,
                            "DIAG")
            return []

    # ------------------------------------------------------------ pppoe stats
    def stats(self):
        clients = [self._from_session(s) for s in self._sessions().values()
                   if isinstance(s, dict)]
        per_router = {}
        for client in clients:
            per_router[client.router or "?"] = per_router.get(client.router or "?", 0) + 1

        router_rows, total = [], 0
        for info in self.routers():
            count = per_router.get(info["name"], 0)
            total += count
            router_rows.append([
                info["name"], "%s:%s" % (info["host"], info["port"]),
                "UP" if info["alive"] else "DOWN", count,
                time.strftime("%H:%M:%S", time.localtime(info["last_ok"]))
                if info.get("last_ok") else "-",
                _short(info.get("last_error") or "", 60)])

        buckets = {"< 5 min": 0, "< 1 h": 0, "< 1 d": 0, ">= 1 d": 0, "brak": 0}
        bands, states = {}, {}
        for client in clients:
            uptime = client.uptime
            if uptime is None:
                buckets["brak"] += 1
            elif uptime < 300:
                buckets["< 5 min"] += 1
            elif uptime < 3600:
                buckets["< 1 h"] += 1
            elif uptime < 86400:
                buckets["< 1 d"] += 1
            else:
                buckets[">= 1 d"] += 1
            bands[client.band or "brak"] = bands.get(client.band or "brak", 0) + 1
            states[client.state or "?"] = states.get(client.state or "?", 0) + 1

        # --- sesje per interfejs globalny (accel: inbound-if, NE: access interface)
        iface_agg = {}
        for client in clients:
            name = (client.parent_iface or client.iface or "-").lower()
            key = (client.router or "?", name)
            item = iface_agg.setdefault(key, {"n": 0, "rx": 0, "tx": 0, "bands": {}})
            item["n"] += 1
            item["rx"] += client.rx_bytes or 0
            item["tx"] += client.tx_bytes or 0
            if client.band:
                item["bands"][client.band] = item["bands"].get(client.band, 0) + 1
        iface_rows = []
        for (router, name), item in sorted(iface_agg.items(),
                                           key=lambda kv: -kv[1]["n"]):
            band = "-"
            if item["bands"]:
                band = sorted(item["bands"].items(), key=lambda kv: -kv[1])[0][0]
            iface_rows.append([router, name, item["n"], human_bytes(item["rx"]),
                               human_bytes(item["tx"]), band])

        top_rx = sorted(clients, key=lambda c: c.rx_bytes or 0, reverse=True)[:10]
        top_tx = sorted(clients, key=lambda c: c.tx_bytes or 0, reverse=True)[:10]
        actions = self.actions(15)
        action_rows = [[a.get("time"), a.get("id"), a.get("kind"),
                        _action_login(a), a.get("ip"), a.get("method") or "-",
                        a.get("status"), a.get("duration_ms"), a.get("nas"),
                        _short(_action_error(a), 60)] for a in actions]

        rx_total = sum(c.rx_bytes or 0 for c in clients)
        tx_total = sum(c.tx_bytes or 0 for c in clients)
        ppp_cfg = (getattr(self.ctx, "cfg", {}) or {}).get("pppoe") or {}

        return {
            "title": "pppoe stats",
            "kv": [_kv("Podsumowanie", [
                ("sesje w cache", len(clients)),
                ("wiek cache [s]", self._cache_age()),
                ("per router", ", ".join("%s=%s" % (k, v)
                                         for k, v in sorted(per_router.items())) or "-"),
                ("w stanach", ", ".join("%s=%s" % (k, v)
                                        for k, v in sorted(states.items())) or "-"),
                ("z IPv6 ND", sum(1 for c in clients if c.pppoe_ip6)),
                ("z IPv6 PD", sum(1 for c in clients if c.pppoe_ip6_dp)),
                ("zablokowani", sum(1 for c in clients if c.started is False)),
                ("ruch RX / TX", "%s / %s" % (human_bytes(rx_total),
                                             human_bytes(tx_total))),
                ("ostatni cykl", self._ppp_attr("last_summary") or "-"),
                ("blad ostatni", self._ppp_attr("last_error") or "-"),
                ("kolejka jobs", self._jobs_size()),
                ("orphan_policy", ppp_cfg.get("orphan_policy", "report")),
                ("dry_run", (getattr(self.ctx, "cfg", {}) or {}).get("dry_run")),
                ("wersja", self._version()),
            ])],
            "tables": [
                _table("Routery", ["router", "adres", "stan", "sesje", "last_ok",
                                   "blad"], router_rows, align={"sesje": "r"},
                       footer=["SUM", "", "", total, "", ""]),
                _table("Uptime sesji", ["bucket", "sesje"],
                       [[k, v] for k, v in buckets.items()], align={"sesje": "r"}),
                _table("Interfejsy", ["router", "interfejs", "sesje", "rx", "tx",
                                      "band"], iface_rows,
                       align={"sesje": "r", "rx": "r", "tx": "r"},
                       note="accel: interface globalny z 'inbound-if' (vlanXXX)"),
                _table("Top 10 RX", ["login", "ip", "rx", "tx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.rx_bytes),
                         human_bytes(c.tx_bytes)] for c in top_rx],
                       align={"rx": "r", "tx": "r"}),
                _table("Top 10 TX", ["login", "ip", "tx", "rx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.tx_bytes),
                         human_bytes(c.rx_bytes)] for c in top_tx],
                       align={"rx": "r", "tx": "r"}),
                _table("Predkosci (down/up)", ["band", "sesje"],
                       [[k, v] for k, v in sorted(bands.items(),
                                                  key=lambda x: -x[1])[:12]],
                       align={"sesje": "r"}),
                _table("Ostatnie akcje", ACTION_COLS, action_rows, align=ACTION_ALIGN,
                       note="szczegoly: 'action <id>' / GET /diag/action/<id>"),
            ],
        }

    # ------------------------------------------------------------ pppoe show
    def show(self, field="login", match="", router=None, limit=200,
             sort="uptime", direction="desc"):
        router_name = self.router_name(router)
        found = self._match(field, match, router_name or router)
        total = len(found)

        key = SORT_KEYS.get(str(sort or "uptime").lower(), SORT_KEYS["uptime"])
        reverse = str(direction or "desc").lower() != "asc"
        try:
            found.sort(key=key, reverse=reverse)
        except TypeError:
            pass

        shown = found[: int(limit)]
        rows = []
        for session in shown:
            client = self._from_session(session)
            rows.append({**session, **client.to_dict(include_raw=False)})

        columns = [[s.get("username"), s.get("pppoe_ip"),
                    s.get("pppoe_ip6") or "-", s.get("pppoe_ip6_dp") or "-",
                    s.get("user_group") or "-", s.get("iface") or "-",
                    s.get("band") or "-", human_duration(s.get("uptime")),
                    s.get("router") or "-", s.get("client_id") or "-",
                    s.get("state") or "-"] for s in rows]

        result = {"title": "pppoe show", "count": total, "returned": len(rows),
                  "limit": int(limit), "sort": sort, "direction": direction,
                  "rows": rows, "show_count": True,
                  "tables": [_table("pppoe show %s '%s'%s"
                                    % (field, match,
                                       " router=%s" % router_name if router_name else ""),
                                    SESS_COLS, columns,
                                    align={"band": "c", "uptime": "r"})]}
        if router and not router_name:
            result["notes"] = ["nieznany router '%s' - szukam we wszystkich (%s)"
                               % (router, ", ".join(r["name"] for r in self.routers())
                                  or "brak")]
        return result

    # ------------------------------------------------------------ client show
    def client(self, ident, days=None, include_raw=False, history=None, **kwargs):
        days = int(days or self.nat444_days)
        limit = int(history or self.history_limit)
        result = {"title": "client show %s" % ident, "ident": str(ident),
                  "days": days, "found": False, "kv": [], "tables": [],
                  "notes": [], "session": {}}
        sessions = self._match_ident(ident)

        if not sessions:
            hist = self._radacct(ident, days=days, limit=limit)
            result["notes"].append("brak aktywnej sesji w cache dla %s (klient "
                                   "rozlaczony / inny router)" % ident)
            if self.last_radacct_error:
                result["notes"].append("radacct: %s" % self.last_radacct_error)
            if hist:
                result["tables"].append(_table("radacct (%s dni)" % days,
                                               RADACCT_COLS, hist,
                                               align=RADACCT_ALIGN))
            return result

        result["found"] = True
        for session in sessions:
            client = self._from_session(session)
            client.nat444 = self._call("nat444_by_ip", client.pppoe_ip,
                                       days=days) or []
            client.nat1n = self._call("nat1n_actual", client.pppoe_ip) or []
            firewall = self._call("fw_forward_list", client.pppoe_ip) or []
            customer = (client.db or {}).get("customer")
            if customer is None:
                cid = client.client_id or self._call("client_id_by_username",
                                                     client.username)
                customer = self._call("client_info", cid) if cid else None
            hist = self._radacct(client.username, days=days, limit=limit)
            if self.last_radacct_error:
                result["notes"].append("radacct: %s" % self.last_radacct_error)

            result["session"] = client.to_dict(include_raw=include_raw)

            result["kv"].append(_kv("Sesja: %s" % client.username, [
                ("login", client.username),
                ("User-Group", client.user_group or "-"),
                ("client_id", client.client_id),
                ("ip (framed)", client.pppoe_ip),
                ("MAC", client.mac),
                ("interfejs", client.iface),
                ("interfejs globalny", client.parent_iface or "-"),
                ("router", client.router),
                ("stan", client.state),
                ("started", client.started),
                ("uptime", client.uptime_human() or "-"),
                ("uptime [s]", client.uptime if client.uptime is not None else "-"),
                ("polaczony od", client.connected_at() or "-"),
            ]))
            result["kv"].append(_kv("Adresy", [
                ("IPv4", client.pppoe_ip),
                ("IPv6 ND /64", client.pppoe_ip6 or "-"),
                ("IPv6 PD", client.pppoe_ip6_dp or "-"),
                ("MAC (calling-station-id)", client.mac),
                ("NAT444 (aktywne)", client.nat_active() or "-"),
                ("NAT 1:1/1:N (aktywny ext IP)",
                 next((n.get("external_ip") for n in client.nat1n
                       if n.get("active")), "-") if _is_accel(client) else "-"),
            ]))
            result["kv"].append(_kv("Predkosci i ruch", [
                ("band (router)", client.band_text()),
                ("band (baza)", _band_text((client.db or {}).get("band"))),
                ("download/upload (real)", client.rate_text()),
                ("download/upload (real) ipv4", client.rate_text("ipv4")),
                ("download/upload (real) ipv6", client.rate_text("ipv6")),
                ("RX / TX", "%s / %s" % (human_bytes(client.rx_bytes),
                                         human_bytes(client.tx_bytes))),
                ("pakiety RX / TX", "%s / %s" % (client.rx_pkts, client.tx_pkts)),
            ]))
            if client.time_limit is not None or client.time_remain is not None:
                result["kv"].append(_kv("Limit czasu sesji", [
                    ("Session time limit", client.time_limit_text()),
                    ("pozostalo", client.time_remain_text()),
                    ("wykorzystano", client.time_used_text()),
                    ("State", client.state or "-"),
                ]))
            if customer:
                result["kv"].append(_kv("Abonent (ISAS)", [
                    ("client_code", customer.get("client_code")),
                    ("nazwa", customer.get("name")),
                    ("adres", customer.get("address")),
                    ("ID", customer.get("id")),
                ]))

            if hist:
                result["tables"].append(_table("radacct (%s dni, %s sesji)"
                                               % (days, len(hist)),
                                               RADACCT_COLS, hist,
                                               align=RADACCT_ALIGN))
            if client.nat444:
                result["tables"].append(_table("NAT444 (ostatnie %s dni)" % days,
                                               NAT444_COLS, client.nat444,
                                               align=NAT444_ALIGN))
            if client.nat1n and _is_accel(client):
                result["tables"].append(_table("Historia NAT 1:N (AGRyPrzeladowanie)",
                                               NAT1N_COLS, client.nat1n))
            if firewall:
                result["tables"].append(_table("Firewall (forward)", FW_COLS,
                                               firewall, align=FW_ALIGN))
            if include_raw and client.raw:
                rows = client.raw_rows()
                result["tables"].append(_table("Parametry z routera (%s)" % len(rows),
                                               ["parametr", "wartosc"], rows))
        return result

    # ------------------------------------------------------------ NAT444
    def nat444(self, ip, days=None, limit=200, active_only=False):
        rows = self._call("nat444_by_ip", ip, days=days or self.nat444_days,
                          limit=limit, active_only=active_only) or []
        return {"title": "nat444 %s" % ip, "count": len(rows), "kv": [],
                "show_count": True,
                "tables": [_table("NAT444 dla %s" % ip, NAT444_COLS, rows,
                                  align=NAT444_ALIGN)], "rows": rows}

    def _login_for_session(self, session_id, days=None):
        hist = self._radacct(session_id, days=int(days or 30), limit=1)
        if hist:
            return hist[0].get("username"), hist[0].get("ip")
        return None, None

    def nat444_find(self, public_ip, port, when=None, limit=500):
        found = self._call("nat444_find", public_ip, port, when=when)
        if not found:
            return {"title": "nat444 find", "kv": [], "tables": [],
                    "error": "brak przypisania %s:%s" % (public_ip, port)}
        session_id = found.get("session_id")
        login, ip = self._login_for_session(session_id)
        kv = _kv("NAT444 find", [
            ("publiczny IP", public_ip), ("port", port),
            ("moment", found.get("when")), ("Acct-Session-Id", session_id or "-"),
            ("login", login or "-"), ("framed IP", ip or "-"),
            ("zrodlo", found.get("source")),
        ])
        rows = [{"public_ip": public_ip, "port": port, "session_id": session_id,
                 "login": login, "framed_ip": ip, "stan": "ACTIVE",
                 "when": found.get("when")}]
        return {"title": "nat444 find", "count": 1 if session_id else 0,
                "kv": [kv], "show_count": True,
                "tables": [_table("Kto mial %s:%s" % (public_ip, port),
                                  ["public_ip", "port", "session_id", "login",
                                   "framed_ip", "stan", "when"], rows)],
                "rows": rows}

    def nat444_lookup(self, public_ip, port, when=None, limit=500):
        data = self._call("nat444_lookup", public_ip, port, when=when,
                          limit=limit) or {}
        rows = list(data.get("rows") or [])
        if not rows:
            return {"title": "nat444 lookup", "kv": [], "tables": [],
                    "error": "brak przypisania %s:%s" % (public_ip, port)}

        # kilka wpisow tej samej sesji (update po CoA) -> jeden wiersz
        agg = {}
        for row in rows:
            sid = row.get("session_id") or "-"
            item = agg.get(sid)
            start = row.get("start")
            stop = row.get("stop")
            if item is None:
                item = agg[sid] = {"public_ip": row.get("public_ip"),
                                   "ports": row.get("ports"),
                                   "framed_ip": row.get("framed_ip"),
                                   "session_id": sid, "start": start,
                                   "stop": stop, "active": bool(row.get("active")),
                                   "updates": 0}
            else:
                if start and (not item["start"] or start < item["start"]):
                    item["start"] = start
                if stop:
                    if not item["stop"] or stop > item["stop"]:
                        item["stop"] = stop
                item["active"] = item["active"] or bool(row.get("active"))
            item["updates"] += 1

        for sid, item in agg.items():
            item["stan"] = "ACTIVE" if item["active"] else "CLOSED"
            item["minutes"] = self._minutes(item.get("start"), item.get("stop"))
            item["login"], item["framed_ip_resolved"] = self._login_for_session(sid)

        rows = sorted(agg.values(), key=lambda x: str(x.get("start") or ""),
                      reverse=True)
        return {"title": "nat444 lookup",
                "count": len(rows), "show_count": True,
                "kv": [_kv("NAT444 lookup", [
                    ("publiczny IP", public_ip), ("port", port),
                    ("moment", data.get("when") or when or "-"),
                    ("sesje (unikalne)", len(rows)),
                    ("zrodlo", data.get("source")),
                ])],
                "tables": [_table("Przypisania %s:%s" % (public_ip, port),
                                  ["public_ip", "ports", "framed_ip", "session_id",
                                   "login", "start", "stop", "stan", "minutes",
                                   "updates"], rows, align={"minutes": "r"})],
                "rows": rows}

    @staticmethod
    def _minutes(start, stop):
        try:
            begin = datetime.fromisoformat(str(start))
            end = datetime.fromisoformat(str(stop)) if stop else datetime.now()
            return int((end - begin).total_seconds() // 60)
        except (TypeError, ValueError):
            return None

    def nat444_session(self, session_id, limit=500):
        rows = self._call("nat444_session", session_id, limit=limit) or {}
        return {"title": "nat444 %s" % session_id, "count": rows.get("count", 0),
                "show_count": True, "rows": rows.get("rows") or [],
                "tables": [_table("NAT444 sesji %s" % session_id, NAT444_COLS,
                                  rows.get("rows") or [],
                                  align=NAT444_ALIGN)]}

    # ------------------------------------------------------------ historia
    def history(self, ident, days=None, limit=None, active_only=False):
        days = int(days or self.nat444_days)
        limit = int(limit or self.history_limit)
        rows = self._radacct(ident, days=days, limit=limit,
                             active_only=active_only)
        notes = ["szukano po login / acctuniqueid / acctsessionid / IPv4 - okno "
                 "%s dni, limit %s" % (days, limit)]
        error = self.last_radacct_error
        if not rows and not error:
            span = max(days, self.timeline_fallback_days)
            rows = self._radacct(ident, days=span, limit=limit,
                                 active_only=active_only)
            error = self.last_radacct_error
            if rows:
                notes.append("brak w %s dni - poszerzono do %s dni" % (days, span))
        if error:
            notes.append("blad radacct: %s" % error)
        result = {"title": "radacct %s" % ident, "count": len(rows), "kv": [],
                  "notes": notes, "show_count": True,
                  "tables": [_table("radacct: %s (%s sesji)" % (ident, len(rows)),
                                    RADACCT_COLS, rows, align=RADACCT_ALIGN)],
                  "rows": rows}
        if error and not rows:
            result["error"] = "radacct: %s" % error
        return result

    # ------------------------------------------------------------ timeline
    @staticmethod
    def _merge_runs(items, gap=180, now=None):
        now = now or time.time()
        runs = []
        for item in sorted(items, key=lambda i: i["start_ts"]):
            start = float(item["start_ts"])
            stop = float(item.get("stop_ts") or now)
            if runs and runs[-1]["ip"] == item["ip"] and \
                    start - runs[-1]["stop_ts"] <= gap:
                runs[-1]["stop_ts"] = max(runs[-1]["stop_ts"], stop)
            else:
                runs.append({"ip": item["ip"], "start_ts": start, "stop_ts": stop})
        return runs

    def timeline(self, ident, days=None):
        now = time.time()
        req_days = int(days or self.timeline_days)
        notes = []

        hist = self._radacct(ident, days=req_days, limit=2000)
        error = self.last_radacct_error
        if not hist and not error:
            span = max(req_days, self.timeline_fallback_days)
            hist = self._radacct(ident, days=span, limit=2000)
            error = self.last_radacct_error
            if hist:
                notes.append("brak sesji w %s dni - okno poszerzone do %s dni"
                             % (req_days, span))
        if error:
            notes.append("radacct: %s" % error)

        sessions = self._match_ident(ident)
        client = self._from_session(sessions[0]) if sessions else None
        login = client.username if client else (hist[0].get("username") if hist else None)
        ip = client.pppoe_ip if client else (hist[0].get("ip") if hist else None)

        starts = [h["start_ts"] for h in hist if h.get("start_ts")]
        window_from = min([now - req_days * 86400] + starts)
        if client is not None and client.uptime:
            window_from = min(window_from, now - client.uptime)

        def bar(from_ts, to_ts, label, kind, meta=None):
            to_ts = to_ts or now
            return {"from_ts": float(from_ts), "to_ts": float(to_ts),
                    "from": _iso(from_ts), "to": _iso(to_ts),
                    "label": label or "", "kind": kind, "meta": meta or {}}

        session_bars = []
        for item in hist:
            if not item.get("start_ts"):
                continue
            session_bars.append(bar(item["start_ts"], item.get("stop_ts"),
                                    item.get("cause") or ("active" if item.get("active")
                                                          else ""),
                                    "active" if item.get("active") else "done",
                                    {k: item.get(k) for k in ("ip", "session_id",
                                                              "nas", "duration",
                                                              "rx", "tx")}))
        if client is not None and client.uptime and \
                not any(b["kind"] == "active" for b in session_bars):
            session_bars.append(bar(now - client.uptime, now, "active (cache)",
                                    "active", {"ip": client.pppoe_ip,
                                               "source": "cache"}))

        raw_v4 = [{"ip": item["ip"], "start_ts": item["start_ts"],
                   "stop_ts": item.get("stop_ts")} for item in hist
                  if item.get("start_ts") and item.get("ip")]
        merged = self._merge_runs(raw_v4, now=now)
        ipv4_bars = [bar(run["start_ts"], run["stop_ts"], run["ip"], "v4")
                     for run in merged]
        if client is not None and not ipv4_bars:
            ipv4_bars.append(bar(now - (client.uptime or 0), now,
                                 client.pppoe_ip, "v4", {"source": "cache"}))

        samples = []
        store = getattr(self.ctx, "history", None)
        if login and store is not None:
            try:
                samples = store.series(login, since=window_from - 3600) or []
            except Exception as exc:
                self.logger.log("exception", "history: %s" % exc, "DIAG")
        samples.sort(key=lambda s: s.get("ts") or 0)

        def runs(field, kind):
            out, current = [], None
            for sample in samples:
                value = sample.get(field)
                if value in (None, ""):
                    continue
                ts = sample.get("ts")
                if current is None or current["label"] != str(value):
                    if current is not None:
                        current["to_ts"] = float(ts)
                        current["to"] = _iso(ts)
                        out.append(current)
                    current = bar(ts, None, str(value), kind)
            if current is not None:
                out.append(current)
            return out

        nat_bars = []
        if ip:
            for row in self._call("nat444_by_ip", ip, days=max(req_days, 30),
                                  limit=1000) or []:
                start_ts = row.get("start_ts") or _ts(row.get("start"))
                if not start_ts:
                    continue
                nat_bars.append(bar(start_ts, row.get("stop_ts") or _ts(row.get("stop")),
                                    "%s:%s-%s" % (row.get("public_ip"),
                                                  row.get("port_start"),
                                                  row.get("port_end")),
                                    "active" if row.get("active") else "nat", row))
        nat1n_bars = []
        if ip:
            for row in self._call("nat1n_actual", ip, limit=200) or []:
                start_ts = _ts(row.get("start"))
                if not start_ts:
                    continue
                nat1n_bars.append(bar(start_ts, _ts(row.get("stop")),
                                      row.get("external_ip"),
                                      "active" if row.get("active") else "nat", row))

        ips = [run["ip"] for run in merged]
        summary = {"sessions": len(session_bars),
                   "ip_changes": max(0, len(ips) - 1),
                   "unique_ips": len(set(ips)), "samples": len(samples),
                   "nat444": len(nat_bars)}
        if summary["ip_changes"]:
            notes.append("zmian IPv4 w oknie: %s (unikalnych adresow: %s)"
                         % (summary["ip_changes"], summary["unique_ips"]))

        return {"ident": str(ident), "login": login, "ip": ip,
                "from": _iso(window_from), "to": _iso(now),
                "from_ts": window_from, "to_ts": now, "days": req_days,
                "samples": len(samples), "sessions": hist, "notes": notes,
                "summary": summary,
                "lanes": [
                    {"id": "session", "label": "Sesje PPPoE", "css": "sess",
                     "bars": session_bars},
                    {"id": "ipv4", "label": "IPv4 (adresacja)", "css": "v4",
                     "bars": ipv4_bars},
                    {"id": "ipv6_nd", "label": "IPv6 ND /64", "css": "v6",
                     "bars": runs("ip6", "v6")},
                    {"id": "ipv6_pd", "label": "IPv6 PD", "css": "v6pd",
                     "bars": runs("ip6dp", "v6pd")},
                    {"id": "band", "label": "Predkosc d/u", "css": "band",
                     "bars": runs("band", "band")},
                    {"id": "nat444", "label": "NAT444 public IP", "css": "nat",
                     "bars": nat_bars},
                    {"id": "nat1n", "label": "NAT 1:N (AGRyPrzeladowanie)",
                     "css": "nat1n", "bars": nat1n_bars},
                ]}

    # ------------------------------------------------------------ akcje
    def actions(self, limit=50):
        try:
            items = self.ctx.action_log.last(int(limit)) or []
        except Exception as exc:
            self.logger.log("exception", "actions: %s" % exc, "DIAG")
            return []
        for item in items:
            ts = item.get("ts")
            item["time"] = time.strftime("%Y-%m-%d %H:%M:%S",
                                         time.localtime(ts)) if ts else "-"
            if not item.get("login"):
                item["login"] = _action_login(item)
        return items

    def actions_view(self, limit=None):
        limit = int(limit or self.action_limit)
        items = self.actions(limit)
        rows = [[a.get("time"), a.get("id"), a.get("kind"), _action_login(a),
                 a.get("ip"), a.get("method") or "-", a.get("status"),
                 a.get("duration_ms"), a.get("nas"), _short(_action_error(a), 70)]
                for a in items]
        return {"title": "actions", "count": len(items), "kv": [],
                "show_count": True, "rows": items,
                "tables": [_table("Ostatnie akcje (%s)" % len(items),
                                  ACTION_COLS, rows, align=ACTION_ALIGN,
                                  note="szczegoly: 'action <id>' / "
                                       "GET /diag/action/<id>")]}

    def action(self, action_id):
        found = next((item for item in self.actions(500)
                      if str(item.get("id")) == str(action_id)), None)
        if found is None:
            return {"title": "action %s" % action_id, "kv": [], "tables": [],
                    "error": "nie znaleziono akcji %s (ostatnie 500)" % action_id}
        kv = _kv("Akcja %s" % action_id, [
            ("czas", found.get("time")), ("kind", found.get("kind")),
            ("login", _action_login(found)), ("ip", found.get("ip")),
            ("router", found.get("router")), ("metoda", found.get("method")),
            ("status", found.get("status")), ("powod", found.get("reason")),
            ("nas", found.get("nas")),
            ("acct-session-id", found.get("session_id")),
            ("kod RADIUS", found.get("code")), ("partial", found.get("partial")),
            ("czas [ms]", found.get("duration_ms")), ("cut", found.get("cut")),
            ("blad", _action_error(found)),
        ])
        tables = []
        output = found.get("output") or []
        if output:
            tables.append(_table("Odpowiedz urzadzenia (%s linii)" % len(output),
                                 ["linia"], [[line] for line in output]))
        raw = [[k, _short(v, 120)] for k, v in sorted(found.items())
               if k not in LONG_FIELDS]
        if raw:
            tables.append(_table("Wszystkie pola akcji (%s)" % len(raw),
                                 ["pole", "wartosc"], raw,
                                 note="pelny zapis z ActionLog (redis)"))
        return {"title": "action %s" % action_id, "kv": [kv], "tables": tables,
                "action": found}

    # ------------------------------------------------------------ terminate
    @staticmethod
    def _method(method):
        method = str(method or "auto").lower()
        if method in ("ssh", "router", "cut"):
            return "ssh"
        if method in ("telnet", "accel"):
            return "telnet"
        if method in ("radius", "coa", "disconnect"):
            return "radius"
        return "auto"

    @staticmethod
    def _result_table(results):
        return _table("Wynik rozlaczenia",
                      ["login", "ip", "router", "method", "status", "cut", "nas",
                       "error"],
                      [[r.get("login") or r.get("username"), r.get("ip"),
                        r.get("router"), r.get("method"), r.get("status"),
                        r.get("cut"), r.get("nas"), _short(_action_error(r), 70)]
                       for r in results])

    def terminate(self, field="login", match=None, router=None, method="auto",
                  force=False, dry_run=None, reason="diagnostics", **kwargs):
        from .compare import Action

        if not match:
            raise ValueError("brak kryterium (match)")
        method = self._method(method)
        router_name = self.router_name(router) or router
        notes = []
        targets = self._match(field, match, router_name)
        if not targets and router_name and field != "router":
            targets = self._match(field, match, None)
            notes.append("filtr routera %s nie dal trafien - szukano globalnie"
                         % router_name)
        if not targets:
            return {"status": "not_found", "count": 0, "method": method,
                    "results": [], "notes": notes, "show_count": True,
                    "tables": [self._result_table([])],
                    "error": "brak sesji dla %s=%s%s"
                             % (field, match,
                                " (router %s)" % router_name if router_name else "")}
        if len(targets) > self.max_targets and not force:
            return {"status": "blocked", "count": len(targets), "method": method,
                    "results": [], "notes": notes, "tables": [],
                    "error": "%s sesji > limit %s - uzyj force"
                             % (len(targets), self.max_targets)}

        dry = ((getattr(self.ctx, "cfg", {}) or {}).get("dry_run")
               if dry_run is None else bool(dry_run))
        actions = []
        for session in targets:
            client = self._from_session(session)
            actions.append(Action("disconnect", client.username, client.pppoe_ip,
                                  client.router, reason,
                                  session_id=client.session_id))

        executor = getattr(self.ctx, "executor", None)
        if dry or executor is None:
            results = [{"login": a.username, "username": a.username, "ip": a.ip,
                        "router": a.router, "method": method, "status": "skipped",
                        "reason": "dry_run" if dry else "brak executor"}
                       for a in actions]
        else:
            results = executor.execute_all(actions, method=method, force=True) or []

        logins = sorted({str(a.router) for a in actions})
        if logins:
            notes.append("routery: %s (jedno logowanie na router)" % ", ".join(logins))
        for record in results:
            status = record.get("status")
            level = "p2" if status == "ok" else (
                "e3" if status in ("reported", "skipped") else "e2")
            self.logger.display(level, "terminate %s@%s via %s: %s%s"
                                % (record.get("login") or record.get("username"),
                                   record.get("ip"), record.get("method") or method,
                                   status,
                                   (" [%s]" % _action_error(record))
                                   if _action_error(record) else ""), "DIAG")
        return {"status": "ok", "count": len(results), "method": method,
                "dry_run": dry, "results": results, "notes": notes,
                "show_count": True,
                "tables": [self._result_table(results)]}