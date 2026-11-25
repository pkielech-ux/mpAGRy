"""application/diagnostics.py

Jedno zrodlo danych dla shell / web / API.

Kazdy dostep do cache i do DB jest defensywny (.get + try), bo to wlasnie
AttributeError/KeyError w stats() dawalo HTTP 500 na /diag/stats.

Kontrakt: title, kv[{title,items}], tables[{title,columns,rows,align,footer,note}],
notes[], error, count, returned, rows.
"""
from __future__ import annotations

import time
from datetime import datetime

from .client import ClientPPPoE, human_bytes, human_duration
from .logger import Logger
from .mem import Mem

SHOW_FIELDS = {
    "ip": "pppoe_ip", "login": "username", "username": "username",
    "client": "client_id", "client_id": "client_id", "ip6": "pppoe_ip6",
    "ip6dp": "pppoe_ip6_dp", "pd": "pppoe_ip6_dp", "if": "iface",
    "iface": "iface", "ifin": "inbound_if", "inbound": "inbound_if",
    "mac": "mac", "router": "router", "band": "band", "state": "state",
    "group": "user_group", "desc": "description",
}
SORT_KEYS = ("uptime", "login", "ip", "router", "band", "client_id", "state")

RADACCT_COLS = ["start", "stop", "ip", "session_id", "cause", "duration",
                "rx", "tx", "nas", "active"]
RADACCT_ALIGN = {"duration": "r", "rx": "r", "tx": "r", "active": "c"}
NAT444_COLS = ["public_ip", "ports", "start", "stop", "stan", "minutes",
               "session_id"]
NAT444_ALIGN = {"minutes": "r", "stan": "c"}
NAT1N_COLS = ["external_ip", "start", "stop", "active"]
FW_COLS = ["id", "action", "proto", "src_ip", "sport", "dst_ip", "dport"]
FW_ALIGN = {"id": "r", "sport": "r", "dport": "r"}
ACTION_COLS = ["time", "id", "kind", "login", "ip", "method", "status", "ms",
               "nas", "error"]
ACTION_ALIGN = {"ms": "r"}

LONG_FIELDS = {"output", "raw", "steps"}
BUCKETS = (("< 5 min", 300), ("5 min - 1 h", 3600), ("1 h - 1 d", 86400),
           ("1 d - 7 d", 7 * 86400), ("7 d - 30 d", 30 * 86400),
           (">= 30 d", None))


# ------------------------------------------------------------------ helpery
def _table(title, columns, rows, align=None, footer=None, note=None):
    out = []
    for row in rows or []:
        out.append([row.get(col) for col in columns]
                   if isinstance(row, dict) else list(row))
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
        return datetime.fromtimestamp(float(ts)).isoformat(timespec="seconds") \
            if ts else None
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


def _band_text(value):
    if not value:
        return "-"
    try:
        down, up = str(value).split("/")[:2]
        return "%s/%s kbps" % (int(float(down)), int(float(up)))
    except (TypeError, ValueError, AttributeError):
        return str(value)


def _is_accel(client):
    return str(getattr(client, "src", "") or "").lower() == "accel"


def _short(value, limit=90):
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _int(value, default=None):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _action_login(item):
    for key in ("login", "username", "user"):
        value = (item or {}).get(key)
        if value:
            return value
    return ""


def _action_error(item):
    item = item or {}
    for key in ("error", "exception", "detail"):
        value = item.get(key)
        if value:
            return value
    status = str(item.get("status") or "")
    if status in ("error", "blocked", "not_found", "timeout", "skipped"):
        reason = item.get("reason")
        return "status=%s%s" % (status, " (%s)" % reason if reason else "")
    return ""


class Diagnostics:
    def __init__(self, ctx, logger=None):
        self.ctx = ctx
        self.logger = logger or getattr(ctx, "logger", Logger())
        diag = (((getattr(ctx, "cfg", {}) or {}).get("pppoe") or {})
                .get("diagnostics") or {})
        self.nat444_days = int(diag.get("nat444_days", 7))
        self.radacct_days = int(diag.get("radacct_days", 60))
        self.timeline_days = int(diag.get("timeline_days", 7))
        self.timeline_fallback_days = int(diag.get("timeline_fallback_days", 30))
        self.history_limit = int(diag.get("history_limit", 10))
        self.client_history_limit = int(diag.get("client_history_limit", 25))
        self.max_targets = int(diag.get("max_targets", 25))
        self.action_limit = int(diag.get("action_limit", 100))
        self.last_radacct_error = None

    # ------------------------------------------------------------ infrastruktura
    def _sessions(self):
        try:
            return self.ctx.cache.all() or {}
        except Exception as exc:
            self.logger.log("exception", "cache: %s" % exc, "DIAG")
            return {}

    @staticmethod
    def _to_client(session):
        try:
            return ClientPPPoE.from_dict(session)
        except Exception:
            return ClientPPPoE()

    def routers(self):
        out = []
        try:
            for info in self.ctx.routers.status():
                out.append({"name": info.get("name"),
                            "host": info.get("host"),
                            "port": info.get("port"),
                            "kind": info.get("kind", "huawei"),
                            "group": info.get("group", "default"),
                            "mode": info.get("mode", "enforce"),
                            "fetch_mode": info.get("fetch_mode"),
                            "alive": bool(info.get("alive")),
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
            names = {str(item.get("name") or "").lower(),
                     str(item.get("host") or "").lower(),
                     ("%s:%s" % (item.get("host"), item.get("port"))).lower()}
            if needle in names:
                return item.get("name")
        return None

    def _call(self, method, *args, **kwargs):
        fn = getattr(getattr(self.ctx, "db", None), method, None)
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
            return None

    def _jobs_size(self):
        try:
            return self.ctx.jobs.size()
        except Exception:
            return None

    def _ppp_attr(self, attr):
        return getattr(getattr(self.ctx, "ppp", None), attr, None)

    def _version(self):
        try:
            return self.ctx.status().get("version")
        except Exception:
            return None

    def _exec_stats(self):
        executor = getattr(self.ctx, "executor", None)
        fn = getattr(executor, "stats", None)
        if not callable(fn):
            return {}
        try:
            return fn() or {}
        except Exception:
            return {}

    def _telemetry_status(self):
        store = getattr(self.ctx, "telemetry_store", None)
        fn = getattr(store, "status", None)
        if not callable(fn):
            return {}
        try:
            return fn() or {}
        except Exception:
            return {}

    # ------------------------------------------------------------ wyszukiwanie
    def _match(self, field="login", match="", router=None):
        key = str(field or "login").strip().lower()
        attr = None if key in ("all", "*", "", "any") else SHOW_FIELDS.get(key)
        if key not in ("all", "*", "", "any") and attr is None:
            raise ValueError("nieznane pole '%s' (dozwolone: %s)"
                             % (field, ", ".join(sorted(SHOW_FIELDS))))
        needle = str(match or "").strip().lower()
        router_needle = str(self.router_name(router) or router or "").lower() or None

        found = []
        for session in self._sessions().values():
            if not isinstance(session, dict):
                continue
            if router_needle and \
                    str(session.get("router") or "").lower() != router_needle:
                continue
            if attr is None:
                if not needle:
                    found.append(session)
                    continue
                values = list(session.values())
            else:
                values = [session.get(attr)]
                nested = session.get("db")
                if isinstance(nested, dict):
                    values.append(nested.get(attr))
            haystack = " ".join("" if v is None else str(v)
                                for v in values).lower()
            if not needle or needle in haystack:
                found.append(session)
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

    @staticmethod
    def _sort_sessions(sessions, sort="uptime", direction="desc"):
        key = str(sort or "uptime").lower()
        reverse = str(direction or "desc").lower() != "asc"

        def value(session):
            if key in ("login", "username"):
                return str(session.get("username") or "")
            if key == "ip":
                return str(session.get("pppoe_ip") or "")
            if key == "router":
                return str(session.get("router") or "")
            if key == "band":
                return _int(str(session.get("band") or "0/0").split("/")[0], 0) or 0
            if key == "client_id":
                return _int(session.get("client_id"), 0) or 0
            if key == "state":
                return str(session.get("state") or "")
            return _int(session.get("uptime"), -1)

        return sorted(sessions, key=lambda s: (value(s), str(s.get("pppoe_ip") or "")),
                      reverse=reverse)

    # ------------------------------------------------------------ radacct
    def _radacct(self, ident, days=None, limit=None, active_only=False):
        self.last_radacct_error = None
        days = int(days or self.radacct_days)
        limit = int(limit or self.client_history_limit)
        try:
            rows = self.ctx.db.pppoe_history(ident=ident, days=days,
                                             limit=limit,
                                             active_only=active_only) or []
        except TypeError:
            try:
                rows = self.ctx.db.pppoe_history(ident, limit=limit) or []
            except Exception as exc:
                self.last_radacct_error = "%s: %s" % (type(exc).__name__, exc)
                rows = []
        except Exception as exc:
            self.last_radacct_error = "%s: %s" % (type(exc).__name__, exc)
            rows = []

        if self.last_radacct_error:
            self.logger.log("exception", "radacct: %s" % self.last_radacct_error,
                            "DIAG")

        for row in rows:
            active = bool(row.get("active"))
            row["active"] = "ACTIVE" if active else "closed"
            if active:
                row["duration"] = "-"
        return rows

    # ------------------------------------------------------------ pppoe stats
    def stats(self):
        sessions = [s for s in self._sessions().values()
                    if isinstance(s, dict)]
        clients = [self._to_client(s) for s in sessions]

        # --- per router
        per_router, sources = {}, {}
        for client in clients:
            name = client.router or "?"
            per_router[name] = per_router.get(name, 0) + 1
            src = str(client.src or client.router_kind or "?").lower()
            sources[src] = sources.get(src, 0) + 1

        router_rows, total = [], 0
        for info in self.routers():
            count = per_router.get(info.get("name"), 0)
            total += count
            router_rows.append([
                info.get("name"),
                "%s:%s" % (info.get("host") or "-", info.get("port") or "-"),
                "UP" if info.get("alive") else "DOWN",
                count,
                time.strftime("%H:%M:%S",
                              time.localtime(info["last_ok"]))
                if info.get("last_ok") else "-",
                _short(info.get("last_error") or "", 60)])

        # --- per interfejs (accel: inbound_if = vlanXXXX, NE: iface)
        iface_map = {}
        for client in clients:
            kind = str(client.router_kind or client.src or "").lower()
            iface = (client.inbound_if if kind == "accel" else None) \
                or client.iface or "-"
            key = (client.router or "?", str(iface).lower())
            bucket = iface_map.setdefault(key, {"n": 0, "rx": 0, "tx": 0})
            bucket["n"] += 1
            bucket["rx"] += int(client.rx_bytes or 0)
            bucket["tx"] += int(client.tx_bytes or 0)

        iface_rows = []
        for (router_name, iface), data in iface_map.items():
            iface_rows.append([router_name, iface, data["n"],
                               human_bytes(data["rx"]), human_bytes(data["tx"]),
                               "-"])
        iface_rows.sort(key=lambda row: (str(row[0]), -int(row[2] or 0)))

        # --- uptime buckets / stany / predkosci
        buckets = {name: 0 for name, _ in BUCKETS}
        bands, states = {}, {}
        for client in clients:
            uptime = client.uptime
            if uptime is None:
                buckets["brak"] = buckets.get("brak", 0) + 1
            else:
                for name, limit in BUCKETS:
                    if limit is None or uptime < limit:
                        buckets[name] = buckets.get(name, 0) + 1
                        break
            band = client.band or "brak"
            bands[band] = bands.get(band, 0) + 1
            state = client.state or "?"
            states[state] = states.get(state, 0) + 1

        top_rx = sorted(clients, key=lambda c: c.rx_bytes or 0,
                        reverse=True)[:10]
        top_tx = sorted(clients, key=lambda c: c.tx_bytes or 0,
                        reverse=True)[:10]

        actions = self.actions(15)
        action_rows = [[a.get("time"), a.get("id"), a.get("kind"),
                        _action_login(a), a.get("ip"),
                        a.get("method") or "-", a.get("status"),
                        a.get("duration_ms"), a.get("nas"),
                        _short(_action_error(a), 60)] for a in actions]

        rx_total = sum(c.rx_bytes or 0 for c in clients)
        tx_total = sum(c.tx_bytes or 0 for c in clients)
        ppp_cfg = (getattr(self.ctx, "cfg", {}) or {}).get("pppoe") or {}
        counters = self._exec_stats()

        return {
            "title": "pppoe stats",
            "kv": [_kv("Podsumowanie", [
                ("sesje w cache", len(clients)),
                ("wiek cache [s]", self._cache_age()),
                ("zrodla", ", ".join("%s=%s" % (k, v)
                                     for k, v in sorted(sources.items())) or "-"),
                ("per router", ", ".join("%s=%s" % (k, v)
                                         for k, v in sorted(per_router.items()))
                 or "-"),
                ("w stanach", ", ".join("%s=%s" % (k, v)
                                        for k, v in sorted(states.items())) or "-"),
                ("interfejsow", len(iface_map)),
                ("z IPv6 ND", sum(1 for c in clients if c.pppoe_ip6)),
                ("z IPv6 PD", sum(1 for c in clients if c.pppoe_ip6_dp)),
                ("zablokowani", sum(1 for c in clients if c.started is False)),
                ("ruch RX / TX", "%s / %s" % (human_bytes(rx_total),
                                              human_bytes(tx_total))),
                ("akcje (cykl)", self._exec_summary(counters)),
                ("ostatni cykl", self._ppp_attr("last_summary") or "-"),
                ("blad ostatni", self._ppp_attr("last_error") or "-"),
                ("kolejka jobs", self._jobs_size()),
                ("orphan_policy", ppp_cfg.get("orphan_policy", "report")),
                ("dry_run", (getattr(self.ctx, "cfg", {}) or {}).get("dry_run")),
                ("wersja", self._version()),
            ])],
            "tables": [
                _table("Routery", ["router", "adres", "stan", "sesje",
                                   "last_ok", "blad"],
                       router_rows, align={"sesje": "r"},
                       footer=["SUM", "", "", total, "", ""]),
                _table("Interfejsy", ["router", "interfejs", "sesje", "rx",
                                      "tx", "band"],
                       iface_rows, align={"sesje": "r"},
                       note="accel: inbound-if (vlanXXXX), NE8000: interface"),
                _table("Uptime sesji", ["bucket", "sesje"],
                       [[name, buckets.get(name, 0)] for name, _ in BUCKETS],
                       align={"sesje": "r"}),
                _table("Top 10 RX", ["login", "ip", "rx", "tx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.rx_bytes),
                         human_bytes(c.tx_bytes)] for c in top_rx],
                       align={"rx": "r", "tx": "r"}),
                _table("Top 10 TX", ["login", "ip", "tx", "rx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.tx_bytes),
                         human_bytes(c.rx_bytes)] for c in top_tx],
                       align={"rx": "r", "tx": "r"}),
                _table("Predkosci (down/up)", ["band", "sesje"],
                       [[k, v] for k, v in
                        sorted(bands.items(), key=lambda x: -x[1])[:12]],
                       align={"sesje": "r"}),
                _table("Ostatnie akcje", ACTION_COLS, action_rows,
                       align=ACTION_ALIGN,
                       note="szczegoly: 'action <id>' / GET /diag/action/<id>"),
            ],
        }

    @staticmethod
    def _exec_summary(counters):
        if not counters:
            return "-"
        parts = []
        for name in ("coa", "disconnect", "terminate", "skipped", "error"):
            value = counters.get(name)
            if value:
                parts.append("%s=%s" % (name, value))
        return " ".join(parts) or "brak akcji"

    # ------------------------------------------------------------ pppoe show
    def show(self, field="login", match="", router=None, limit=200,
             sort="uptime", direction="desc"):
        router_name = self.router_name(router)
        found = self._match(field, match, router_name or router)
        found = self._sort_sessions(found, sort, direction)
        total = len(found)
        rows_sessions = found[: max(1, int(limit))]

        rows = [[s.get("username"), s.get("pppoe_ip"), s.get("pppoe_ip6") or "-",
                 s.get("pppoe_ip6_dp") or "-", s.get("user_group") or "-",
                 s.get("iface") or "-", s.get("band") or "-",
                 human_duration(s.get("uptime")), s.get("router") or "-",
                 s.get("client_id") or "-", s.get("state") or "-"]
                for s in rows_sessions]

        result = {
            "title": "pppoe show",
            "count": total,
            "returned": len(rows_sessions),
            "limit": int(limit),
            "sort": str(sort),
            "direction": str(direction),
            "show_count": True,
            "rows": rows_sessions,
            "kv": [],
            "tables": [_table(
                "pppoe show %s '%s'%s" % (field, match,
                                          " router=%s" % router_name
                                          if router_name else ""),
                ["login", "ip", "ip6 /64", "ip6 PD", "user-group", "iface",
                 "band", "uptime", "router", "client_id", "state"],
                rows, align={"band": "c", "uptime": "r"})],
        }
        if router and not router_name:
            result["notes"] = ["nieznany router '%s' - szukano we wszystkich (%s)"
                               % (router, ", ".join(r["name"] for r in self.routers())
                                  or "brak")]
        return result

    # ------------------------------------------------------------ client show
    def client(self, ident, days=None, include_raw=False, history=None):
        days = int(days or self.nat444_days)
        limit = int(history or self.client_history_limit)
        result = {"title": "client show %s" % ident, "ident": str(ident),
                  "days": days, "found": False, "kv": [], "tables": [],
                  "notes": []}
        sessions = self._match_ident(ident)

        if not sessions:
            hist = self._radacct(ident, days=self.radacct_days, limit=limit)
            result["notes"].append(
                "brak aktywnej sesji w cache dla %s (klient offline)" % ident)
            if self.last_radacct_error:
                result["notes"].append("radacct: %s" % self.last_radacct_error)
            if hist:
                result["tables"].append(_table(
                    "radacct (%s dni, %s sesji)" % (self.radacct_days, len(hist)),
                    RADACCT_COLS, hist, align=RADACCT_ALIGN))
            return result

        result["found"] = True
        for session in sessions:
            client = self._to_client(session)
            client.nat444 = self._call("nat444_by_ip", client.pppoe_ip,
                                       days=days) or []
            client.nat1n = self._call("nat1n_actual", client.pppoe_ip) or []
            firewall = self._call("fw_forward_list", client.pppoe_ip) or []

            customer = (client.db or {}).get("customer")
            if customer is None:
                cid = client.client_id or self._call("client_id_by_username",
                                                    client.username)
                customer = self._call("client_info", cid) if cid else None

            hist = self._radacct(client.username, days=self.radacct_days,
                                 limit=limit)
            if self.last_radacct_error:
                result["notes"].append("radacct: %s" % self.last_radacct_error)

            result["kv"].append(_kv("Sesja: %s" % client.username, [
                ("login", client.username),
                ("User-Group", client.user_group or "-"),
                ("client_id", client.client_id),
                ("ip (framed)", client.pppoe_ip),
                ("MAC", client.mac),
                ("interfejs", client.iface or "-"),
                ("interfejs wejsciowy", client.inbound_if or "-"),
                ("router", client.router),
                ("zrodlo", "%s / %s" % (client.router_kind or "-",
                                        client.src or "-")),
                ("stan", client.state or "-"),
                ("started", client.started),
                ("uptime", client.uptime_human() or "-"),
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
                result["tables"].append(_table(
                    "radacct (%s dni, %s sesji)" % (self.radacct_days, len(hist)),
                    RADACCT_COLS, hist, align=RADACCT_ALIGN))
            if client.nat444:
                result["tables"].append(_table(
                    "NAT444 (ostatnie %s dni)" % days, NAT444_COLS,
                    client.nat444, align=NAT444_ALIGN))
            if client.nat1n and _is_accel(client):
                result["tables"].append(_table(
                    "Historia NAT 1:N (AGRyPrzeladowanie)", NAT1N_COLS,
                    client.nat1n))
            if firewall:
                result["tables"].append(_table("Firewall (forward)", FW_COLS,
                                               firewall, align=FW_ALIGN))
            if include_raw and client.raw:
                result["tables"].append(_table(
                    "Parametry z routera (%s)" % len(client.raw),
                    ["parametr", "wartosc"], client.raw_rows()))
            result["session"] = client.to_dict(include_raw=include_raw)
        return result

    # ------------------------------------------------------------ NAT444 / historia
    def nat444(self, ip, days=None, limit=200, active_only=False):
        rows = self._call("nat444_by_ip", ip, days=days or self.nat444_days,
                          limit=limit, active_only=active_only) or []
        return {"title": "nat444 %s" % ip, "count": len(rows), "kv": [],
                "show_count": True,
                "tables": [_table("NAT444 dla %s" % ip, NAT444_COLS, rows,
                                  align=NAT444_ALIGN)], "rows": rows}

    def nat444_find(self, public_ip, port, when=None, limit=500):
        data = self._call("nat444_find", public_ip, port, when) or {}
        session_id = data.get("session_id")
        rows = []
        if session_id:
            rows = self._call("nat444_by_session", session_id, limit=limit) or []
        result = {"title": "nat444 find %s:%s" % (public_ip, port),
                  "count": len(rows), "show_count": True, "rows": rows,
                  "kv": [_kv("Szukanie po publicznym IP + porcie", [
                      ("publiczny IP", public_ip), ("port", port),
                      ("moment", data.get("when")),
                      ("Acct-Session-Id", session_id or "-"),
                      ("zrodlo", data.get("source")),
                  ])],
                  "notes": ["para IP+port -> Acct-Session-Id -> wszystkie "
                            "przypisania portow tej sesji"]}
        if rows:
            result["tables"] = [_table("Przypisania portow sesji %s" % session_id,
                                       NAT444_COLS, rows, align=NAT444_ALIGN)]
        if not session_id:
            result["notes"].append("brak przypisania w podanym momencie")
        return result

    def nat444_lookup(self, public_ip, port, when=None, limit=500):
        data = self._call("nat444_lookup", public_ip, port, when,
                          limit=limit) or {}
        rows = data.get("rows") or []
        for row in rows:
            row.setdefault("stan", row.get("stan")
                           or ("ACTIVE" if row.get("active") else "CLOSED"))
        return {"title": "nat444 lookup %s:%s" % (public_ip, port),
                "count": int(data.get("count") or len(rows)),
                "show_count": True, "rows": rows,
                "kv": [_kv("Lookup (procedura MySQL nat444_lookup)", [
                    ("publiczny IP", public_ip), ("port", port),
                    ("moment", data.get("when")),
                    ("zrodlo", data.get("source")),
                    ("trafien", data.get("count")),
                ])],
                "tables": [_table("NAT444 (%s trafien)" % len(rows),
                                  NAT444_COLS, rows, align=NAT444_ALIGN)],
                "notes": ["wiecej niz 1 wiersz = ten sam port byl przypisany "
                          "wielokrotnie (update po CoA) - sprawdz 'stan'"]}

    def history(self, ident, days=None, limit=None, active_only=False):
        days = int(days or self.radacct_days)
        limit = int(limit or self.history_limit)
        rows = self._radacct(ident, days=days, limit=limit,
                             active_only=active_only)
        notes = ["radacct: okno %s dni, limit %s" % (days, limit)]
        error = self.last_radacct_error
        if not rows and not error:
            span = max(days, self.timeline_fallback_days)
            rows = self._radacct(ident, days=span, limit=limit,
                                 active_only=active_only)
            error = self.last_radacct_error
            if rows:
                notes.append("brak w %s dni - poszerzono do %s dni"
                             % (days, span))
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
            if runs and runs[-1]["ip"] == item["ip"] \
                    and start - runs[-1]["stop_ts"] <= gap:
                runs[-1]["stop_ts"] = max(runs[-1]["stop_ts"], stop)
            else:
                runs.append({"ip": item["ip"], "start_ts": start,
                             "stop_ts": stop})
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
        client = self._to_client(sessions[0]) if sessions else None
        login = client.username if client else (
            hist[0].get("username") if hist else None)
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
            session_bars.append(bar(
                item["start_ts"], item.get("stop_ts"),
                item.get("cause") or ("active" if item.get("active") else ""),
                "active" if item.get("active") else "done",
                {k: item.get(k) for k in ("ip", "session_id", "nas",
                                          "duration", "rx", "tx")}))
        if client is not None and client.uptime and \
                not any(b["kind"] == "active" for b in session_bars):
            session_bars.append(bar(now - client.uptime, now, "active (cache)",
                                    "active", {"ip": client.pppoe_ip,
                                               "source": "cache"}))

        raw_v4 = [{"ip": item["ip"], "start_ts": item["start_ts"],
                   "stop_ts": item.get("stop_ts")}
                  for item in hist if item.get("start_ts") and item.get("ip")]
        merged = self._merge_runs(raw_v4, now=now)
        ipv4_bars = [bar(run["start_ts"], run["stop_ts"], run["ip"], "v4")
                     for run in merged]
        if client is not None and not ipv4_bars:
            ipv4_bars.append(bar(now - (client.uptime or 0), now,
                                 client.pppoe_ip, "v4", {"source": "cache"}))

        samples = []
        store = getattr(self.ctx, "history", None)
        if login and store is not None:
            fn = getattr(store, "series", None)
            if callable(fn):
                try:
                    samples = fn(login, since=window_from - 3600) or []
                except Exception as exc:
                    self.logger.log("exception", "history: %s" % exc, "DIAG")
        samples = [s for s in samples if isinstance(s, dict)]
        samples.sort(key=lambda s: s.get("ts") or 0)
        if not samples and not hist:
            notes.append("brak probek historii - pojawia sie po kilku cyklach")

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
            for row in self._call("nat444_by_ip", ip,
                                  days=max(req_days, 30), limit=1000) or []:
                start_ts = _ts(row.get("start"))
                if not start_ts:
                    continue
                nat_bars.append(bar(
                    start_ts, _ts(row.get("stop")),
                    "%s:%s-%s" % (row.get("public_ip"), row.get("port_start"),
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
                                      "active" if row.get("active") else "nat",
                                      row))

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
                 a.get("duration_ms"), a.get("nas"),
                 _short(_action_error(a), 70)] for a in items]
        return {"title": "actions", "count": len(items), "kv": [],
                "show_count": True, "rows": items,
                "tables": [_table("Ostatnie akcje (%s)" % len(items),
                                  ACTION_COLS, rows, align=ACTION_ALIGN,
                                  note="szczegoly: 'action <id>' / "
                                       "GET /diag/action/<id>")]}

    def action(self, action_id):
        found = None
        for item in self.actions(500):
            if str(item.get("id")) == str(action_id):
                found = item
                break
        if found is None:
            return {"title": "action %s" % action_id, "kv": [], "tables": [],
                    "error": "nie znaleziono akcji %s (ostatnie 500)" % action_id}

        kv = _kv("Akcja %s" % action_id, [
            ("czas", found.get("time")),
            ("kind", found.get("kind")),
            ("login", _action_login(found)),
            ("ip", found.get("ip")),
            ("router", found.get("router")),
            ("metoda", found.get("method")),
            ("status", found.get("status")),
            ("powod", found.get("reason")),
            ("nas", found.get("nas")),
            ("acct-session-id", found.get("session_id")),
            ("kod RADIUS", found.get("code")),
            ("partial", found.get("partial")),
            ("czas [ms]", found.get("duration_ms")),
            ("cut", found.get("cut")),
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
        return _table(
            "Wynik rozlaczenia",
            ["login", "ip", "router", "method", "status", "cut", "nas", "error"],
            [[r.get("login") or r.get("username"), r.get("ip"),
              r.get("router"), r.get("method"), r.get("status"),
              r.get("cut"), r.get("nas"), _short(_action_error(r), 70)]
             for r in results or []],
            align={"status": "c"})

    def terminate(self, field="login", match=None, router=None, method="auto",
                  force=False, dry_run=None, reason="diagnostics", **kwargs):
        from .compare import Action

        if not match:
            raise ValueError("brak kryterium (match)")

        cfg = getattr(self.ctx, "cfg", {}) or {}
        if str(field).lower() == "router" and not bool(
                (cfg.get("safety") or {}).get("allow_router_cut", False)):
            return {"status": "blocked", "count": 0, "method": method,
                    "tables": [self._result_table([])], "results": [],
                    "error": "masowe rozlaczenie routera jest wylaczone "
                             "(safety.allow_router_cut=false)"}

        method = self._method(method)
        router_name = self.router_name(router) or router
        notes = []
        targets = self._match(field if str(field).lower() != "router" else "router",
                              match if str(field).lower() != "router" else router_name,
                              router_name)
        if str(field).lower() == "router":
            targets = self._match("all", "", router_name)
        if not targets and router_name and str(field).lower() != "router":
            targets = self._match(field, match, None)
            notes.append("filtr routera %s nie dal trafien - szukano globalnie"
                         % router_name)
        if not targets:
            return {"status": "not_found", "count": 0, "method": method,
                    "results": [], "notes": notes, "show_count": True,
                    "tables": [self._result_table([])],
                    "error": "brak sesji dla %s=%s%s"
                             % (field, match, " (router %s)" % router_name
                                if router_name else "")}
        if len(targets) > self.max_targets and not force:
            return {"status": "blocked", "count": len(targets),
                    "method": method, "results": [], "notes": notes,
                    "tables": [],
                    "error": "%s sesji > limit %s - uzyj force"
                             % (len(targets), self.max_targets)}

        dry = (cfg.get("dry_run") if dry_run is None else bool(dry_run))
        actions = []
        for session in targets:
            client = self._to_client(session)
            actions.append(Action("disconnect", client.username,
                                  client.pppoe_ip, client.router, reason,
                                  session_id=session.get("session_id")))

        executor = getattr(self.ctx, "executor", None)
        results = []
        if dry or executor is None:
            results = [{"login": a.username, "username": a.username,
                        "ip": a.ip, "router": a.router, "method": method,
                        "status": "skipped",
                        "reason": "dry_run" if dry else "brak executor"}
                       for a in actions]
        else:
            try:
                results = executor.execute_all(actions, method=method,
                                               force=True) or []
            except Exception as exc:
                results = [{"login": a.username, "username": a.username,
                            "ip": a.ip, "router": a.router, "method": method,
                            "status": "error",
                            "error": "%s: %s" % (type(exc).__name__, exc)}
                           for a in actions]

        routers_hit = sorted({str(a.router) for a in actions if a.router})
        if routers_hit:
            notes.append("routery: %s" % ", ".join(routers_hit))
        for record in results:
            status = record.get("status")
            level = "p2" if status == "ok" else (
                "e3" if status in ("reported", "skipped") else "e2")
            self.logger.display(
                level, "terminate %s@%s via %s: %s%s"
                % (record.get("login") or record.get("username"),
                   record.get("ip"), record.get("method") or method, status,
                   (" [%s]" % _action_error(record))
                   if _action_error(record) else ""), "DIAG")

        ok = len([r for r in results if r.get("status") == "ok"])
        return {"status": "ok" if ok or not results else "error",
                "count": len(results), "method": method, "dry_run": dry,
                "results": results, "notes": notes, "show_count": True,
                "tables": [self._result_table(results)]}