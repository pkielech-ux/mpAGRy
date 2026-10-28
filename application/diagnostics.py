"""Diagnostyka MPAGR — jedno źródło dla shell / web / API.

Kontrakt: {"title","kv":[{"title","items"}],"tables":[{"title","columns","rows",
"align","footer","note"}],"notes":[...],"error","count","results"}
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
ACTION_COLS = ["time", "id", "kind", "login", "ip", "method", "status", "ms", "nas", "error"]
ACTION_ALIGN = {"ms": "r"}


def _table(title, columns, rows, align=None, footer=None, note=None):
    out = []
    for row in rows or []:
        out.append([row.get(col) for col in columns] if isinstance(row, dict) else list(row))
    block = {"title": title, "columns": list(columns), "rows": out}
    if align:
        block["align"] = align
    if footer:
        block["footer"] = list(footer)
    if note:
        block["note"] = note
    return block


def _kv(title, items):
    return {"title": title, "items": [[str(k), "" if v is None else str(v)] for k, v in items]}


def _iso(ts):
    return datetime.fromtimestamp(float(ts)).isoformat(timespec="seconds") if ts else None


class Diagnostics:
    def __init__(self, ctx, logger=None):
        self.ctx = ctx
        self.logger = logger or getattr(ctx, "logger", Logger())
        cfg = ((getattr(ctx, "cfg", {}) or {}).get("pppoe") or {}).get("diagnostics") or {}
        self.nat444_days = int(cfg.get("nat444_days", 7))
        self.timeline_days = int(cfg.get("timeline_days", 7))
        self.timeline_fallback_days = int(cfg.get("timeline_fallback_days", 30))
        self.history_limit = int(cfg.get("history_limit", 25))
        self.max_targets = int(cfg.get("max_targets", 25))
        self.action_limit = int(cfg.get("action_limit", 100))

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

    def routers(self):
        out = []
        try:
            for info in self.ctx.routers.status():
                out.append({"name": info["name"], "host": info["host"], "port": info["port"],
                            "alive": info["alive"]})
        except Exception:
            pass
        return out

    def router_name(self, value):
        """'agr34' | '192.168.100.34' | '192.168.100.34:55222' -> 'AGR34'."""
        if not value:
            return None
        needle = str(value).strip().lower()
        for item in self.routers():
            candidates = {item["name"].lower(), str(item["host"]).lower(),
                          f"{item['host']}:{item['port']}".lower()}
            if needle in candidates:
                return item["name"]
        return None

    # ------------------------------------------------------------ wyszukiwanie
    def _match(self, field="login", match="", router=None):
        """Filtr sesji z cache: pole z SHOW_FIELDS (lub 'all'), fraza, router."""
        key = str(field or "login").strip().lower()
        if key in ("all", "*", "", "any"):
            attr = None
        else:
            attr = SHOW_FIELDS.get(key)
            if attr is None:
                raise ValueError("nieznane pole '%s' (dozwolone: %s)"
                                 % (field, ", ".join(sorted(SHOW_FIELDS))))
        needle = str(match or "").strip().lower()
        router_name = self.router_name(router) or router
        router_needle = str(router_name).lower() if router_name else None

        found = []
        for _code, session in self._sessions().items():
            if not isinstance(session, dict):
                continue
            if router_needle:
                if str(session.get("router") or "").lower() != router_needle:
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
        """IP -> dokladnie ta sesja; login -> wszystkie sesje tego loginu."""
        ident = str(ident or "").strip()
        if not ident:
            return []
        by_ip = [s for s in self._match("ip", ident)
                 if str(s.get("pppoe_ip") or "").lower() == ident.lower()]
        if by_ip:
            return by_ip
        return [s for s in self._match("login", ident)
                if str(s.get("username") or "").lower() == ident.lower()]

    def _radacct(self, ident, days=None, limit=None, active_only=False, **kwargs):
        try:
            return self.ctx.db.pppoe_history(ident=ident, days=days or self.nat444_days,
                                             limit=limit or self.history_limit,
                                             active_only=active_only, **kwargs)
        except TypeError:
            # zabezpieczenie: stara sygnatura w db.py
            try:
                return self.ctx.db.pppoe_history(ident, limit=limit or self.history_limit)
            except Exception as exc:
                self.logger.log("exception", f"radacct: {exc}", "DIAG")
                return []
        except Exception as exc:
            self.logger.log("exception", f"radacct: {exc}", "DIAG")
            return []

    # ------------------------------------------------------------------ pppoe stats
    def stats(self):
        clients = [self._to_client(s) for s in self._sessions().values()]
        per_router = {}
        for client in clients:
            per_router[client.router or "?"] = per_router.get(client.router or "?", 0) + 1

        router_rows, total = [], 0
        for info in self.routers():
            count = per_router.get(info["name"], 0)
            total += count
            detail = None
            for status in (self.ctx.routers.status() if self.ctx.routers else []):
                if status["name"] == info["name"]:
                    detail = status
            router_rows.append([info["name"], f"{info['host']}:{info['port']}",
                                "UP" if info["alive"] else "DOWN", count,
                                time.strftime("%H:%M:%S", time.localtime(detail["last_ok"]))
                                if detail and detail.get("last_ok") else "-",
                                (detail or {}).get("last_error") or ""])

        buckets = {"< 5 min": 0, "< 1 h": 0, "< 1 d": 0, ">= 1 d": 0, "brak": 0}
        for client in clients:
            u = client.uptime
            if u is None:
                buckets["brak"] += 1
            elif u < 300:
                buckets["< 5 min"] += 1
            elif u < 3600:
                buckets["< 1 h"] += 1
            elif u < 86400:
                buckets["< 1 d"] += 1
            else:
                buckets[">= 1 d"] += 1

        top_rx = sorted(clients, key=lambda c: c.rx_bytes or 0, reverse=True)[:10]
        top_tx = sorted(clients, key=lambda c: c.tx_bytes or 0, reverse=True)[:10]
        bands, states = {}, {}
        for client in clients:
            bands[client.band or "brak"] = bands.get(client.band or "brak", 0) + 1
            states[client.state or "?"] = states.get(client.state or "?", 0) + 1

        actions = self.actions(15)
        action_rows = [[a.get("time"), a.get("id"), a.get("kind"), a.get("login"),
                        a.get("ip"), a.get("method"), a.get("status"),
                        a.get("duration_ms"), a.get("nas"),
                        a.get("error") or a.get("reason") or ""] for a in actions]

        rx_total = sum(c.rx_bytes or 0 for c in clients)
        tx_total = sum(c.tx_bytes or 0 for c in clients)

        return {
            "title": "pppoe stats",
            "kv": [_kv("Podsumowanie", [
                ("sesje w cache", len(clients)),
                ("wiek cache [s]", self.ctx.cache.age()),
                ("per router", ", ".join(f"{k}={v}" for k, v in sorted(per_router.items())) or "-"),
                ("w stanach", ", ".join(f"{k}={v}" for k, v in sorted(states.items())) or "-"),
                ("z IPv6 ND", sum(1 for c in clients if c.pppoe_ip6)),
                ("z IPv6 PD", sum(1 for c in clients if c.pppoe_ip6_dp)),
                ("zablokowani", sum(1 for c in clients if c.started is False)),
                ("ruch RX / TX", f"{human_bytes(rx_total)} / {human_bytes(tx_total)}"),
                ("ostatni cykl", self.ctx.ppp.last_summary or "-"),
                ("last_poll", time.strftime("%Y-%m-%d %H:%M:%S",
                                            time.localtime(self.ctx.ppp.last_poll))
                 if self.ctx.ppp.last_poll else "-"),
                ("błąd ostatni", self.ctx.ppp.last_error or "-"),
                ("kolejka jobs", self.ctx.jobs.size()),
                ("orphan_policy", (self.ctx.cfg.get("pppoe") or {}).get("orphan_policy", "report")),
                ("dry_run", self.ctx.cfg.get("dry_run")),
            ])],
            "tables": [
                _table("Routery", ["router", "adres", "stan", "sesje", "last_ok", "błąd"],
                       router_rows, align={"sesje": "r"},
                       footer=["SUM", "", "", total, "", ""]),
                _table("Uptime sesji", ["bucket", "sesje"], [[k, v] for k, v in buckets.items()],
                       align={"sesje": "r"}),
                _table("Top 10 RX", ["login", "ip", "rx", "tx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.rx_bytes), human_bytes(c.tx_bytes)]
                        for c in top_rx], align={"rx": "r", "tx": "r"}),
                _table("Top 10 TX", ["login", "ip", "tx", "rx"],
                       [[c.username, c.pppoe_ip, human_bytes(c.tx_bytes), human_bytes(c.rx_bytes)]
                        for c in top_tx], align={"rx": "r", "tx": "r"}),
                _table("Prędkości (down/up)", ["band", "sesje"],
                       [[k, v] for k, v in sorted(bands.items(), key=lambda x: -x[1])[:12]],
                       align={"sesje": "r"}),
                _table("Ostatnie akcje", ACTION_COLS, action_rows, align=ACTION_ALIGN,
                       note="szczegóły: 'action <id>' w shellu lub /actions/<id> w API"),
            ],
        }

    # ------------------------------------------------------------------ pppoe show
    def show(self, field="login", match="", router=None, limit=200):
        router_name = self.router_name(router) or router
        sessions = self._match(field, match, router_name)[: int(limit)]
        rows = [[s.get("username"), s.get("pppoe_ip"), s.get("pppoe_ip6") or "-",
                 s.get("pppoe_ip6_dp") or "-", s.get("iface") or "-", s.get("band") or "-",
                 human_duration(s.get("uptime")), s.get("router") or "-",
                 s.get("client_id") or "-", s.get("state") or "-"] for s in sessions]
        table = _table(f"pppoe show {field} '{match}'" +
                       (f" router={router_name}" if router_name else ""),
                       ["login", "ip", "ip6 /64", "ip6 PD", "iface", "band", "uptime",
                        "router", "client_id", "state"], rows,
                       align={"band": "c", "uptime": "r"})
        result = {"title": "pppoe show", "count": len(sessions), "kv": [],
                  "tables": [table], "rows": sessions, "show_count": True}
        if router and not router_name:
            result["notes"] = [f"nieznany router '{router}' — szukam we wszystkich "
                               f"(dozwolone: {', '.join(r['name'] for r in self.routers())})"]
        return result

    # ------------------------------------------------------------------ client show
    def client(self, ident, days=None, include_raw=False, history=None):
        days = int(days or self.nat444_days)
        history = int(history or self.history_limit)
        result = {"title": f"client show {ident}", "ident": str(ident), "days": days,
                  "found": False, "kv": [], "tables": [], "notes": []}
        sessions = self._match_ident(ident)

        if not sessions:
            hist = self._radacct(ident, days=days, limit=history)
            result["notes"].append(f"brak aktywnej sesji w cache dla {ident} (offline?)")
            if hist:
                result["tables"].append(_table(f"radacct ({days} dni)", RADACCT_COLS, hist,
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
            try:
                firewall = self.ctx.db.fw_forward_list(client.pppoe_ip)
            except Exception as exc:
                self.logger.log("exception", f"firewall: {exc}", "DIAG")
                firewall = []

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
                ("login", client.username), ("client_id", client.client_id),
                ("ip (framed)", client.pppoe_ip), ("MAC", client.mac),
                ("interfejs", client.iface), ("router", client.router),
                ("stan", client.state), ("started", client.started),
                ("uptime", client.uptime_human()), ("połączony od", client.connected_at()),
                ("pobrano z routera", time.strftime("%Y-%m-%d %H:%M:%S",
                                                    time.localtime(client.collected_at))
                 if client.collected_at else "-"),
            ]))
            result["kv"].append(_kv("Adresy", [
                ("IPv4", client.pppoe_ip), ("IPv6 ND /64", client.pppoe_ip6 or "-"),
                ("IPv6 PD", client.pppoe_ip6_dp or "-"), ("MAC (calling-station-id)", client.mac),
                ("NAT444 (aktywne)", client.nat_active() or "-"),
                ("NAT 1:1/1:N (aktywny ext IP)",
                 next((n["external_ip"] for n in client.nat1n if n.get("active")), "-")),
            ]))
            result["kv"].append(_kv("Prędkości i ruch", [
                ("band (router)", client.band), ("band (baza)", (client.db or {}).get("band")),
                ("down / up [kbps]", f"{down} / {up}"),
                ("RX / TX", f"{human_bytes(client.rx_bytes)} / {human_bytes(client.tx_bytes)}"),
                ("pakiety RX / TX", f"{client.rx_pkts} / {client.tx_pkts}"),
            ]))
            if customer:
                result["kv"].append(_kv("Abonent (ISAS)", [
                    ("client_code", customer.get("client_code")),
                    ("nazwa", customer.get("name")), ("adres", customer.get("address")),
                    ("ID", customer.get("id")),
                ]))

            if client.nat444:
                result["tables"].append(_table(f"NAT444 (ostatnie {days} dni)", NAT444_COLS,
                                               client.nat444, align=NAT444_ALIGN))
            if client.nat1n:
                result["tables"].append(_table("Historia NAT 1:1 / 1:N", NAT1N_COLS,
                                               client.nat1n))
            if hist:
                result["tables"].append(_table(f"radacct ({days} dni)", RADACCT_COLS, hist,
                                               align=RADACCT_ALIGN))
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
        return {"title": f"nat444 {ip}", "count": len(rows), "kv": [], "show_count": True,
                "tables": [_table(f"NAT444 dla {ip}", NAT444_COLS, rows,
                                  align=NAT444_ALIGN)], "rows": rows}

    def history(self, ident, days=None, limit=None, active_only=False):
        days = int(days or self.nat444_days)
        limit = int(limit or self.history_limit)
        rows = self._radacct(ident, days=days, limit=limit, active_only=active_only)
        notes = [f"szukano po login / acctuniqueid / acctsessionid / IPv4 — okno {days} dni, limit {limit}"]
        if not rows:
            rows = self._radacct(ident, days=max(days, self.timeline_fallback_days),
                                 limit=limit, active_only=active_only)
            if rows:
                notes.append(f"brak w {days} dni — poszerzono do {self.timeline_fallback_days} dni")
        return {"title": f"radacct {ident}", "count": len(rows), "kv": [], "notes": notes,
                "tables": [_table(f"radacct: {ident}", RADACCT_COLS, rows,
                                  align=RADACCT_ALIGN)], "rows": rows, "show_count": True}

    # ------------------------------------------------------------------ timeline
    def timeline(self, ident, days=None):
        now = time.time()
        req_days = int(days or self.timeline_days)
        notes = []

        hist = self._radacct(ident, days=req_days, limit=1000)
        if not hist:
            hist = self._radacct(ident, days=max(req_days, self.timeline_fallback_days),
                                 limit=1000)
            if hist:
                notes.append(f"brak sesji w {req_days} dni — okno poszerzone do "
                             f"{max(req_days, self.timeline_fallback_days)} dni")

        sessions = self._match_ident(ident)
        client = self._to_client(sessions[0]) if sessions else None
        login = client.username if client else (hist[0]["username"] if hist else None)
        ip = client.pppoe_ip if client else (hist[0]["ip"] if hist else None)

        starts = [h["start_ts"] for h in hist if h.get("start_ts")]
        window_from = min([now - req_days * 86400] + starts)
        if client and client.uptime:
            window_from = min(window_from, now - client.uptime)
        window_to = now

        def bar(from_ts, to_ts, label, kind, meta=None):
            return {"from_ts": float(from_ts), "to_ts": float(to_ts or now),
                    "from": _iso(from_ts), "to": _iso(to_ts or now),
                    "label": label or "", "kind": kind, "meta": meta or {}}

        # 1) sesje PPPoE
        sessions_lane = []
        for item in hist:
            if not item.get("start_ts"):
                continue
            sessions_lane.append(bar(item["start_ts"], item.get("stop_ts"),
                                     item.get("cause") or ("active" if item.get("active") else ""),
                                     "active" if item.get("active") else "done",
                                     {k: item.get(k) for k in ("ip", "session_id", "nas",
                                                               "duration", "rx", "tx")}))
        if client and client.uptime and not any(s["kind"] == "active" for s in sessions_lane):
            sessions_lane.append(bar(now - client.uptime, now, "active (cache)", "active",
                                     {"ip": client.pppoe_ip, "source": "cache"}))

        # 2) IPv4 z radacct
        ipv4_lane = []
        for item in hist:
            if item.get("start_ts") and item.get("ip"):
                ipv4_lane.append(bar(item["start_ts"], item.get("stop_ts"), item["ip"], "v4",
                                     {"nas": item.get("nas")}))
        if client and not ipv4_lane:
            ipv4_lane.append(bar(now - (client.uptime or 0), now, client.pppoe_ip, "v4",
                                 {"source": "cache"}))

        # 3) próbki MPAGR: IPv6 / PD / prędkość
        samples = []
        if login and getattr(self.ctx, "history", None) is not None:
            try:
                samples = self.ctx.history.series(login, since=window_from - 3600)
            except Exception as exc:
                self.logger.log("exception", f"history: {exc}", "DIAG")
        samples.sort(key=lambda s: s.get("ts") or 0)
        if not samples:
            notes.append("brak próbek historii MPAGR (IPv6/PD/prędkość) — "
                         "pojawią się po kilku cyklach poll")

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
                        current["to"] = _iso(ts)
                        out.append(current)
                    current = bar(ts, None, str(value), kind)
            if current:
                out.append(current)
            return out

        # 4) NAT444
        nat_lane = []
        if ip:
            try:
                for row in self.ctx.db.nat444_by_ip(ip, days=max(req_days, 30), limit=1000):
                    if not row.get("start_ts"):
                        continue
                    nat_lane.append(bar(row["start_ts"], row.get("stop_ts"),
                                        f"{row.get('public_ip')}:{row.get('port_start')}-"
                                        f"{row.get('port_end')}",
                                        "active" if row.get("active") else "nat", row))
            except Exception as exc:
                self.logger.log("exception", f"timeline nat444: {exc}", "DIAG")

        # 5) NAT 1:1 / 1:N (publiczne IP)
        nat1n_lane = []
        if ip:
            try:
                for row in self.ctx.db.nat1n_actual(ip, limit=200):
                    start_ts = _ts(row.get("start"))
                    if not start_ts:
                        continue
                    nat1n_lane.append(bar(start_ts, _ts(row.get("stop")),
                                          str(row.get("external_ip")),
                                          "active" if row.get("active") else "nat", row))
            except Exception as exc:
                self.logger.log("exception", f"timeline nat1n: {exc}", "DIAG")

        lanes = [
            {"id": "session", "label": "Sesje PPPoE", "css": "sess", "bars": sessions_lane},
            {"id": "ipv4", "label": "IPv4 (adresacja)", "css": "v4", "bars": ipv4_lane},
            {"id": "ipv6_nd", "label": "IPv6 ND /64", "css": "v6", "bars": runs("ip6", "v6")},
            {"id": "ipv6_pd", "label": "IPv6 PD", "css": "v6pd", "bars": runs("ip6dp", "v6pd")},
            {"id": "band", "label": "Prędkość d/u", "css": "band", "bars": runs("band", "band")},
            {"id": "nat444", "label": "NAT444 public IP", "css": "nat", "bars": nat_lane},
            {"id": "nat1n", "label": "NAT 1:1 / 1:N", "css": "nat1n", "bars": nat1n_lane},
        ]

        return {"ident": str(ident), "login": login, "ip": ip,
                "from": _iso(window_from), "to": _iso(window_to),
                "from_ts": window_from, "to_ts": window_to, "days": req_days,
                "lanes": lanes, "samples": len(samples), "sessions": hist, "notes": notes}

    # ------------------------------------------------------------------ akcje
    def actions(self, limit=50):
        try:
            items = self.ctx.action_log.last(int(limit))
        except Exception as exc:
            self.logger.log("exception", f"actions: {exc}", "DIAG")
            return []
        for item in items:
            ts = item.get("ts")
            item["time"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"
        return items

    def actions_view(self, limit=100):
        items = self.actions(limit)
        rows = [[a.get("time"), a.get("id"), a.get("kind"), a.get("login"), a.get("ip"),
                 a.get("method"), a.get("status"), a.get("duration_ms"), a.get("nas"),
                 a.get("error") or a.get("reason") or ""] for a in items]
        return {"title": "actions", "count": len(items), "kv": [], "show_count": True,
                "tables": [_table(f"Ostatnie akcje ({len(items)})", ACTION_COLS, rows,
                                  align=ACTION_ALIGN,
                                  note="szczegóły: 'action <id>' / GET /actions/<id>")],
                "rows": items}

    def action(self, action_id):
        for item in self.actions(500):
            if str(item.get("id")) == str(action_id):
                kv = _kv(f"Akcja {action_id}", [
                    ("czas", item.get("time")), ("kind", item.get("kind")),
                    ("login", item.get("login")), ("ip", item.get("ip")),
                    ("router", item.get("router")), ("metoda", item.get("method")),
                    ("status", item.get("status")), ("powód", item.get("reason")),
                    ("nas", item.get("nas")), ("acct-session-id", item.get("session_id")),
                    ("kod RADIUS", item.get("code")), ("partial", item.get("partial")),
                    ("czas [ms]", item.get("duration_ms")), ("cut", item.get("cut")),
                    ("błąd", item.get("error")),
                ])
                tables = []
                output = item.get("output") or []
                if output:
                    tables.append(_table("Odpowiedź urządzenia", ["linia"],
                                         [[line] for line in output]))
                return {"title": f"action {action_id}", "kv": [kv], "tables": tables}
        return {"title": f"action {action_id}", "kv": [], "tables": [],
                "error": f"nie znaleziono akcji {action_id} (ostatnie 500)"}

    # ------------------------------------------------------------------ terminate
    @staticmethod
    def _method(method):
        method = str(method or "radius").lower()
        return "ssh" if method in ("ssh", "router", "cut") else "radius"

    def _result_table(self, results):
        return _table("Wynik rozłączenia",
                      ["login", "ip", "router", "method", "status", "cut", "nas", "error"],
                      [[r.get("login"), r.get("ip"), r.get("router"), r.get("method"),
                        r.get("status"), r.get("cut"), r.get("nas"),
                        r.get("error") or r.get("reason") or ""] for r in results])

    def terminate(self, field="login", match=None, router=None, method="radius",
                  force=False, dry_run=None, reason="diagnostics"):
        from .compare import Action

        method = self._method(method)
        if not match:
            raise ValueError("brak kryterium (match)")

        router_name = self.router_name(router)
        notes = []
        targets = self._match(field, match, router_name)
        if not targets and router_name:
            targets = self._match(field, match, None)
            notes.append(f"filtr routera {router_name} nie dał trafień — szukano globalnie")
        if not targets:
            return {"status": "not_found", "count": 0, "method": method, "results": [],
                    "tables": [_table("Wynik rozłączenia", ["login", "ip", "status"], [])],
                    "notes": notes,
                    "error": f"brak sesji dla {field}={match}"
                             + (f" (router {router_name})" if router_name else "")}
        if len(targets) > self.max_targets and not force:
            return {"status": "blocked", "count": len(targets), "method": method,
                    "results": [], "notes": notes, "tables": [],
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
            record["method"] = method
            log = "p2" if record.get("status") == "ok" else "e2"
            self.logger.display(log, f"terminate {client.username}@{client.pppoe_ip} "
                                     f"via {method}: {record.get('status')}"
                                     f"{' — ' + record['error'] if record.get('error') else ''}",
                                "DIAG")
            results.append(record)

        return {"status": "ok", "count": len(results), "method": method, "dry_run": dry,
                "results": results, "notes": notes,
                "tables": [self._result_table(results)], "show_count": True}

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


def _ts(value):
    if not value:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except ValueError:
        return None