"""Diagnostyka MPAGR — jedno źródło dla shell / web / API.

Kontrakt odpowiedzi:
  {"title", "kv": [{"title", "items"}], "tables": [{"title","columns","rows",
   "align": {col: "l|r|c"}, "footer": [...] , "note"}], "notes": [...], "error"}
"""
from __future__ import annotations

import time
from datetime import datetime

from .client import ClientPPPoE, human_bytes, human_duration
from .logger import Logger

SHOW_FIELDS = {
    "ip": "pppoe_ip", "login": "username", "username": "username",
    "client": "client_id", "client_id": "client_id", "ip6": "pppoe_ip6",
    "ip6dp": "pppoe_ip6_dp", "pd": "pppoe_ip6_dp", "if": "iface",
    "mac": "mac", "router": "router", "band": "band", "state": "state",
}

RADACCT_COLS = ["start", "stop", "ip", "session_id", "cause", "duration", "rx", "tx", "nas"]
RADACCT_ALIGN = {"duration": "r", "rx": "r", "tx": "r"}
NAT444_COLS = ["public_ip", "ports", "start", "stop", "active", "minutes", "session_id"]
NAT444_ALIGN = {"minutes": "r"}
NAT1N_COLS = ["external_ip", "start", "stop", "active"]
FW_COLS = ["id", "action", "proto", "src_ip", "sport", "dst_ip", "dport"]
FW_ALIGN = {"id": "r", "sport": "r", "dport": "r"}


def _table(title, columns, rows, align=None, footer=None, note=None):
    out = []
    for row in rows or []:
        if isinstance(row, dict):
            out.append([row.get(col) for col in columns])
        else:
            out.append(list(row))
    block = {"title": title, "columns": list(columns), "rows": out}
    if align:
        block["align"] = align
    if footer:
        block["footer"] = list(footer)
    if note:
        block["note"] = note
    return block


def _kv(title, items):
    return {"title": title, "items": [[str(k), "" if v is None else str(v)]
                                      for k, v in items]}


def _iso(ts):
    return datetime.fromtimestamp(float(ts)).isoformat(timespec="seconds") if ts else None


class Diagnostics:
    def __init__(self, ctx, logger=None):
        self.ctx = ctx
        self.logger = logger or getattr(ctx, "logger", Logger())
        cfg = ((getattr(ctx, "cfg", {}) or {}).get("pppoe") or {}).get("diagnostics") or {}
        self.nat444_days = int(cfg.get("nat444_days", 7))
        self.history_limit = int(cfg.get("history_limit", 25))
        self.timeline_days = int(cfg.get("timeline_days", cfg.get("nat444_days", 7)))
        self.max_targets = int(cfg.get("max_targets", 25))

    # ------------------------------------------------------------------ bazowe
    def _sessions(self):
        try:
            return self.ctx.cache.all()
        except Exception as exc:
            self.logger.log("exception", f"cache: {exc}", "DIAG")
            return {}

    @staticmethod
    def _to_client(session):
        return ClientPPPoE.from_dict(session)

    def _match(self, field, match, router=None):
        attr = SHOW_FIELDS.get(str(field or "login").lower())
        if attr is None:
            raise ValueError(f"nieznane pole '{field}' (dozwolone: {sorted(SHOW_FIELDS)})")
        needle = str(match or "").lower()
        found = []
        for session in self._sessions().values():
            if router and str(session.get("router", "")).lower() != str(router).lower():
                continue
            value = session.get(attr)
            if value is None and isinstance(session.get("db"), dict):
                value = session["db"].get(attr)
            if value is None:
                continue
            if not needle or needle in str(value).lower():
                found.append(session)
        found.sort(key=lambda s: str(s.get("pppoe_ip") or ""))
        return found

    def _match_ident(self, ident):
        ident = str(ident).strip()
        by_ip = self._match("ip", ident)
        if by_ip:
            return by_ip
        return [s for s in self._match("login", ident)
                if str(s.get("username", "")).lower() == ident.lower()]

    def _radacct(self, ident, days=None, limit=None, active_only=False):
        try:
            return self.ctx.db.pppoe_history(ident, days=days or self.nat444_days,
                                             limit=limit or self.history_limit,
                                             active_only=active_only)
        except Exception as exc:
            self.logger.log("exception", f"radacct: {exc}", "DIAG")
            return []

    # ------------------------------------------------------------------ pppoe stats
    def stats(self):
        clients = [self._to_client(s) for s in self._sessions().values()]

        per_router = {}
        for client in clients:
            per_router[client.router or "?"] = per_router.get(client.router or "?", 0) + 1

        router_rows, total_sessions = [], 0
        try:
            for info in self.ctx.routers.status():
                count = per_router.get(info["name"], 0)
                total_sessions += count
                router_rows.append([
                    info["name"], f"{info['host']}:{info['port']}",
                    "UP" if info["alive"] else "DOWN", count,
                    time.strftime("%H:%M:%S", time.localtime(info["last_ok"])) if info.get("last_ok") else "-",
                    info.get("last_error") or "",
                ])
        except Exception:
            pass

        buckets = {"< 5 min": 0, "< 1 h": 0, "< 1 d": 0, ">= 1 d": 0, "brak": 0}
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

        top_rx = sorted(clients, key=lambda c: c.rx_bytes or 0, reverse=True)[:10]
        top_tx = sorted(clients, key=lambda c: c.tx_bytes or 0, reverse=True)[:10]
        bands = {}
        for client in clients:
            bands[client.band or "brak"] = bands.get(client.band or "brak", 0) + 1
        states = {}
        for client in clients:
            states[client.state or "?"] = states.get(client.state or "?", 0) + 1

        actions = []
        try:
            actions = self.ctx.action_log.last(15)
        except Exception:
            pass
        action_rows = [[time.strftime("%H:%M:%S", time.localtime(a.get("ts", 0))),
                        a.get("kind"), a.get("username"), a.get("ip"), a.get("method") or "-",
                        a.get("status"), a.get("error") or a.get("reason") or ""]
                       for a in actions]

        rx_total = sum(c.rx_bytes or 0 for c in clients)
        tx_total = sum(c.tx_bytes or 0 for c in clients)
        policy = (self.ctx.cfg.get("pppoe") or {}).get("orphan_policy", "report")

        return {
            "title": "pppoe stats",
            "kv": [_kv("Podsumowanie", [
                ("sesje w cache", len(clients)),
                ("wiek cache [s]", self.ctx.cache.age()),
                ("per router", ", ".join(f"{k}={v}" for k, v in sorted(per_router.items())) or "-"),
                ("w stanach", ", ".join(f"{k}={v}" for k, v in sorted(states.items())) or "-"),
                ("z IPv6 ND", sum(1 for c in clients if c.pppoe_ip6)),
                ("z IPv6 PD", sum(1 for c in clients if c.pppoe_ip6_dp)),
                ("zablokowani (started=False)", sum(1 for c in clients if c.started is False)),
                ("ruch RX / TX", f"{human_bytes(rx_total)} / {human_bytes(tx_total)}"),
                ("ostatni cykl", self.ctx.ppp.last_summary or "-"),
                ("last_poll", time.strftime("%Y-%m-%d %H:%M:%S",
                                            time.localtime(self.ctx.ppp.last_poll))
                 if self.ctx.ppp.last_poll else "-"),
                ("błąd ostatni", self.ctx.ppp.last_error or "-"),
                ("kolejka jobs", self.ctx.jobs.size()),
                ("orphan_policy", policy),
                ("dry_run", self.ctx.cfg.get("dry_run")),
            ])],
            "tables": [
                _table("Routery", ["router", "adres", "stan", "sesje", "last_ok", "błąd"],
                       router_rows, align={"sesje": "r"},
                       footer=["SUM", "", "", total_sessions, "", ""]),
                _table("Uptime sesji", ["bucket", "sesje"],
                       [[k, v] for k, v in buckets.items()], align={"sesje": "r"}),
                _table("Top 10 RX", ["login", "ip", "rx", "tx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.rx_bytes), human_bytes(c.tx_bytes)]
                        for c in top_rx], align={"rx": "r", "tx": "r"}),
                _table("Top 10 TX", ["login", "ip", "tx", "rx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.tx_bytes), human_bytes(c.rx_bytes)]
                        for c in top_tx], align={"rx": "r", "tx": "r"}),
                _table("Prędkości (down/up)", ["band", "sesje"],
                       [[k, v] for k, v in sorted(bands.items(), key=lambda x: -x[1])[:12]],
                       align={"sesje": "r"}),
                _table("Ostatnie akcje",
                       ["czas", "kind", "login", "ip", "metoda", "status", "opis"], action_rows),
            ],
        }

    # ------------------------------------------------------------------ pppoe show
    def show(self, field="login", match="", router=None, limit=200):
        sessions = self._match(field, match, router)[: int(limit)]
        rows = [[s.get("username"), s.get("pppoe_ip"), s.get("pppoe_ip6") or "-",
                 s.get("pppoe_ip6_dp") or "-", s.get("iface") or "-", s.get("band") or "-",
                 human_duration(s.get("uptime")), s.get("router") or "-",
                 s.get("client_id") or "-", s.get("state") or "-"] for s in sessions]
        table = _table(f"pppoe show {field} '{match}'" + (f" router={router}" if router else ""),
                       ["login", "ip", "ip6 /64", "ip6 PD", "iface", "band", "uptime",
                        "router", "client_id", "state"],
                       rows, align={"band": "c", "uptime": "r"})
        return {"title": "pppoe show", "count": len(sessions), "kv": [],
                "tables": [table], "rows": sessions}

    # ------------------------------------------------------------------ client show
    def client(self, ident, days=None, include_raw=False, history=None):
        days = int(days or self.nat444_days)
        history = int(history or self.history_limit)
        result = {"title": f"client show {ident}", "ident": str(ident), "days": days,
                  "found": False, "kv": [], "tables": [], "notes": []}
        sessions = self._match_ident(ident)

        if not sessions:
            hist = self._radacct(ident, days=days, limit=history)
            result["notes"].append(f"brak aktywnej sesji w cache dla {ident} "
                                   f"(klient offline?)")
            if hist:
                result["tables"].append(_table(f"Historia RADIUS / radacct ({days} dni)",
                                               RADACCT_COLS, hist,
                                               align=RADACCT_ALIGN))
            return result

        result["found"] = True
        for session in sessions:
            client = self._to_client(session)
            try:
                client.nat444 = self.ctx.db.nat444_by_ip(client.pppoe_ip, days=days)
            except Exception as exc:
                self.logger.log("exception", f"nat444: {exc}", "DIAG")
            try:
                client.nat1n = self.ctx.db.nat1n_actual(client.pppoe_ip)
            except Exception as exc:
                self.logger.log("exception", f"nat1n: {exc}", "DIAG")
            firewall = []
            try:
                firewall = self.ctx.db.fw_forward_list(client.pppoe_ip)
            except Exception as exc:
                self.logger.log("exception", f"firewall: {exc}", "DIAG")

            customer = (client.db or {}).get("customer")
            if customer is None:
                try:
                    cid = client.client_id or self.ctx.db.client_id_by_username(client.username)
                    customer = self.ctx.db.client_info(cid) if cid else None
                except Exception as exc:
                    self.logger.log("exception", f"client_info: {exc}", "DIAG")
                    customer = None

            hist = self._radacct(client.username, days=days, limit=history)
            down, up = client.band_pair()

            result["kv"].append(_kv(f"Sesja: {client.username}", [
                ("login", client.username),
                ("client_id", client.client_id),
                ("ip (framed)", client.pppoe_ip),
                ("MAC", client.mac),
                ("interfejs", client.iface),
                ("router", client.router),
                ("stan", client.state),
                ("started", client.started),
                ("uptime", client.uptime_human()),
                ("połączony od", client.connected_at()),
                ("pobrano z routera", time.strftime("%Y-%m-%d %H:%M:%S",
                                                    time.localtime(client.collected_at))
                 if client.collected_at else "-"),
            ]))
            result["kv"].append(_kv("Adresy", [
                ("IPv4", client.pppoe_ip),
                ("IPv6 ND /64", client.pppoe_ip6 or "-"),
                ("IPv6 PD", client.pppoe_ip6_dp or "-"),
                ("MAC (calling-station-id)", client.mac),
                ("NAT444 (aktywne mapowanie)", client.nat_active() or "-"),
                ("NAT 1:1/1:N (aktualny ext IP)",
                 next((n["external_ip"] for n in client.nat1n if n.get("active")), "-")),
            ]))
            result["kv"].append(_kv("Prędkości i ruch", [
                ("band (router)", client.band),
                ("band (baza)", (client.db or {}).get("band")),
                ("down / up [kbps]", f"{down} / {up}"),
                ("RX / TX", f"{human_bytes(client.rx_bytes)} / {human_bytes(client.tx_bytes)}"),
                ("pakiety RX / TX", f"{client.rx_pkts} / {client.tx_pkts}"),
            ]))
            if customer:
                result["kv"].append(_kv("Abonent (ISAS)", [
                    ("client_code", customer.get("client_code")),
                    ("nazwa", customer.get("name")),
                    ("adres", customer.get("address")),
                    ("ID", customer.get("id")),
                ]))

            if client.nat444:
                result["tables"].append(_table(f"NAT444 (ostatnie {days} dni)", NAT444_COLS,
                                               client.nat444, align=NAT444_ALIGN))
            if client.nat1n:
                result["tables"].append(_table("Historia NAT 1:1 / 1:N", NAT1N_COLS,
                                               client.nat1n))
            if hist:
                result["tables"].append(_table(f"Historia RADIUS / radacct ({days} dni)",
                                               RADACCT_COLS, hist, align=RADACCT_ALIGN))
            if firewall:
                result["tables"].append(_table("Firewall (forward)", FW_COLS, firewall,
                                               align=FW_ALIGN))
            if include_raw and client.raw:
                rows = client.raw_rows()
                result["tables"].append(_table(f"Parametry z routera ({len(rows)})",
                                               ["parametr", "wartość"], rows))
            result["session"] = client.to_dict(include_raw=include_raw)
        return result

    # ------------------------------------------------------------------ NAT444 / historia
    def nat444(self, ip, days=None, limit=200, active_only=False):
        rows = self.ctx.db.nat444_by_ip(ip, days=days or self.nat444_days,
                                        limit=limit, active_only=active_only)
        return {"title": f"nat444 {ip}", "count": len(rows), "kv": [],
                "tables": [_table(f"NAT444 dla {ip}", NAT444_COLS, rows, align=NAT444_ALIGN)],
                "rows": rows}

    def history(self, ident, days=None, limit=None, active_only=False):
        days = int(days or self.nat444_days)
        limit = int(limit or self.history_limit)
        rows = self._radacct(ident, days=days, limit=limit, active_only=active_only)
        return {"title": f"radacct {ident}", "count": len(rows), "kv": [],
                "notes": [f"szukano po: login / acctuniqueid / acctsessionid / IPv4 | "
                          f"okno {days} dni | limit {limit}"],
                "tables": [_table(f"radacct: {ident}", RADACCT_COLS, rows,
                                  align=RADACCT_ALIGN, footer=None)],
                "rows": rows}

    # ------------------------------------------------------------------ timeline
    def timeline(self, ident, days=None):
        now = time.time()
        days = int(days or self.timeline_days)
        since = now - days * 86400

        sessions = self._match_ident(ident)
        client = self._to_client(sessions[0]) if sessions else None
        hist = self._radacct(ident, days=days, limit=500)
        login = client.username if client else (hist[0]["username"] if hist else None)
        ip = client.pppoe_ip if client else (hist[0]["ip"] if hist else None)

        lanes = []

        # 1) sesje z radacct
        bars = []
        for item in reversed(hist):
            start = item.get("start_ts")
            stop = item.get("stop_ts") or now
            if not start:
                continue
            bars.append({"from_ts": start, "to_ts": stop,
                         "label": item.get("cause") or ("active" if item.get("active") else ""),
                         "kind": "active" if item.get("active") else "done",
                         "meta": {k: item.get(k) for k in ("ip", "session_id", "nas",
                                                           "duration", "rx", "tx")}})
        lanes.append({"id": "session", "label": "Sesje PPPoE", "css": "sess", "bars": bars})

        # 2) adresacja IPv4 w czasie (z radacct)
        bars = []
        for bar in lanes[0]["bars"]:
            value = (bar["meta"] or {}).get("ip")
            if value:
                bars.append({"from_ts": bar["from_ts"], "to_ts": bar["to_ts"],
                             "label": value, "kind": "v4", "meta": {}})
        lanes.append({"id": "ipv4", "label": "IPv4", "css": "v4", "bars": bars})

        # 3) IPv6 / PD / prędkości z próbek historii MPAGR (redis)
        samples = []
        if login and getattr(self.ctx, "history", None) is not None:
            try:
                samples = self.ctx.history.series(login, since=since)
            except Exception as exc:
                self.logger.log("exception", f"history: {exc}", "DIAG")
        samples.sort(key=lambda s: s.get("ts") or 0)

        def runs(field, kind):
            out, current = [], None
            for sample in samples:
                value = sample.get(field)
                if value in (None, ""):
                    continue
                ts = sample.get("ts")
                if current is None or current["label"] != str(value):
                    if current:
                        current["to_ts"] = ts
                        out.append(current)
                    current = {"from_ts": ts, "to_ts": None, "label": str(value),
                               "kind": kind, "meta": {}}
            if current:
                current["to_ts"] = now
                out.append(current)
            return out

        lanes.append({"id": "ipv6_nd", "label": "IPv6 ND /64", "css": "v6",
                      "bars": runs("ip6", "v6")})
        lanes.append({"id": "ipv6_pd", "label": "IPv6 PD", "css": "v6pd",
                      "bars": runs("ip6dp", "v6")})
        lanes.append({"id": "band", "label": "Prędkość d/u", "css": "band",
                      "bars": runs("band", "band")})

        # 4) NAT444 (public IP + porty)
        nat_bars = []
        if ip:
            try:
                for row in self.ctx.db.nat444_by_ip(ip, days=days, limit=500):
                    nat_bars.append({
                        "from_ts": row.get("start_ts") or since,
                        "to_ts": row.get("stop_ts") or now,
                        "label": f"{row.get('public_ip')}:{row.get('port_start')}-{row.get('port_end')}",
                        "kind": "active" if row.get("active") else "nat",
                        "meta": row,
                    })
            except Exception as exc:
                self.logger.log("exception", f"timeline nat444: {exc}", "DIAG")
        lanes.append({"id": "nat444", "label": "NAT444 (public IP:porty)",
                      "css": "nat", "bars": nat_bars})

        for lane in lanes:
            for bar in lane["bars"]:
                bar["from"] = _iso(bar["from_ts"])
                bar["to"] = _iso(bar["to_ts"])

        return {
            "ident": str(ident), "login": login, "ip": ip,
            "from": _iso(since), "to": _iso(now),
            "from_ts": since, "to_ts": now, "days": days,
            "lanes": lanes,
            "samples": len(samples),
            "sessions": hist,
        }

    # ------------------------------------------------------------------ terminate
    @staticmethod
    def _method(method):
        method = str(method or "radius").lower()
        return "ssh" if method in ("ssh", "router", "cut") else "radius"

    def terminate(self, field="login", match=None, router=None, method="radius",
                  force=False, dry_run=None, reason="diagnostics"):
        from .compare import Action

        method = self._method(method)
        if not match:
            raise ValueError("brak kryterium (match)")

        targets = self._match(field, match, router)
        if not targets:
            return {"status": "not_found", "count": 0, "method": method,
                    "results": [], "error": f"brak sesji dla {field}={match}",
                    "tables": []}
        if len(targets) > self.max_targets and not force:
            return {"status": "blocked", "count": len(targets), "method": method,
                    "results": [], "tables": [],
                    "error": f"{len(targets)} sesji > limit {self.max_targets} — użyj force"}

        dry = self.ctx.cfg.get("dry_run") if dry_run is None else bool(dry_run)
        results = []
        for session in targets:
            client = self._to_client(session)
            record = {"login": client.username, "ip": client.pppoe_ip,
                      "router": client.router, "method": method}
            if dry:
                record.update(status="skipped", reason="dry_run")
            elif method == "ssh":
                record.update(self._terminate_ssh(client))
            else:
                action = Action("disconnect", client.username, client.pppoe_ip,
                                client.router, reason)
                record.update(self.ctx.executor.execute(action, force=True))
            if record.get("status") == "ok":
                self.logger.display("p2", f"terminate {client.username}@{client.pppoe_ip} "
                                          f"via {method}", "DIAG")
            else:
                self.logger.display("e2", f"terminate {client.username}@{client.pppoe_ip} "
                                          f"via {method}: {record.get('error') or record.get('status')}",
                                    "DIAG")
            results.append(record)

        table = _table("Wynik rozłączenia",
                       ["login", "ip", "router", "method", "status", "cut", "error"],
                       [[r.get("login"), r.get("ip"), r.get("router"), r.get("method"),
                         r.get("status"), r.get("cut"), r.get("error") or r.get("reason") or ""]
                        for r in results])
        return {"status": "ok", "count": len(results), "method": method,
                "dry_run": dry, "results": results, "tables": [table]}

    def _terminate_ssh(self, client):
        router = self.ctx.routers.get(client.router) if self.ctx.routers else None
        if router is None:
            return {"status": "error", "error": f"brak routera {client.router}"}
        try:
            out = router.cut_access_user(client.username)
        except Exception as exc:
            self.logger.log("exception", f"cut_access_user: {exc}", "ROUTER")
            return {"status": "error", "error": str(exc)}
        return {"status": out.get("status", "ok"), "cut": out.get("cut"),
                "output": out.get("output"), "error": out.get("error")}