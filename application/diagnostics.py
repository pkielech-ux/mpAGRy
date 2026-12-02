"""Diagnostyka MPAGR dla shell / web / API.

Kontrakt wyników:
  title, kv[{title,items}], tables[{title,columns,rows,align,footer,note}],
  notes[], error, count, show_count, results, summary.

Modul jest celowo odporny na rozne wersje ClientPPPoE:
  * parent_iface jest wyznaczane z raw['inbound-if'] / raw['access-interface'],
  * brak metod parent_iface/backfill_from_raw/apply_deltas/normalize NIE jest
    wymagany,
  * brak IPv4, IPv6 albo IPv6-PD nie jest traktowany jak blad,
  * wszystkie bledy bazodanowe sa opisywane w notes zamiast konczyc sie HTTP 500.
"""
from __future__ import annotations

import ipaddress
import re
import time
from datetime import datetime
from types import SimpleNamespace

from .client import ClientPPPoE


# ---------------------------------------------------------------------------
# Prezentacja
# ---------------------------------------------------------------------------

SHOW_FIELDS = {
    "ip": "pppoe_ip",
    "login": "username",
    "username": "username",
    "client": "client_id",
    "client_id": "client_id",
    "ip6": "pppoe_ip6",
    "ip6dp": "pppoe_ip6_dp",
    "pd": "pppoe_ip6_dp",
    "if": "iface",
    "iface": "iface",
    "mac": "mac",
    "router": "router",
    "band": "band",
    "state": "state",
    "desc": "description",
}

RADACCT_COLS = [
    "start", "stop", "ip", "session_id", "cause",
    "duration", "rx", "tx", "nas", "active",
]


RADACCT_ALIGN = {"duration": "r", "rx": "r", "tx": "r"}
NAT444_COLS = [
    "public_ip", "ports", "framed_ip", "session_id",
    "start", "stop", "active", "minutes",
]
NAT444_ALIGN = {"minutes": "r"}
NAT1N_COLS = ["external_ip", "start", "stop", "active"]
FW_COLS = ["id", "action", "proto", "src_ip", "sport", "dst_ip", "dport"]
FW_ALIGN = {"id": "r", "sport": "r", "dport": "r"}
ACTION_COLS = [
    "time", "id", "kind", "login", "ip", "method", "status", "ms", "nas", "error",
]
ACTION_ALIGN = {"ms": "r"}
SESS_COLS = [
    "login", "ip", "ip6 /64", "ip6 PD", "User-Group", "iface", "band",
    "uptime", "router", "grupa", "tryb", "client_id", "state",
]
LONG_FIELDS = {"output", "raw", "steps"}


def _table(title, columns, rows, align=None, footer=None, note=None):
    result = []
    for row in rows or []:
        if isinstance(row, dict):
            result.append([row.get(column) for column in columns])
        else:
            result.append(list(row))
    block = {"title": title, "columns": list(columns), "rows": result}
    if align:
        block["align"] = align
    if footer:
        block["footer"] = list(footer)
    if note:
        block["note"] = note
    return block


def _kv(title, items):
    return {
        "title": title,
        "items": [[str(key), "" if value is None else str(value)]
                  for key, value in items],
    }


def _iso(timestamp):
    try:
        if timestamp is None:
            return None
        return datetime.fromtimestamp(float(timestamp)).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _ts(value):
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("T", " ")
    if not text:
        return None
    for fmt in (
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d",
        "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M",
    ):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            pass
    try:
        return float(text)
    except ValueError:
        return None


def _short(value, limit=90):
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _band_text(value):
    if value is None or value == "":
        return "-"
    try:
        down, up = str(value).split("/")[:2]
        return "%s/%s kbps" % (int(float(down)), int(float(up)))
    except (ValueError, TypeError, AttributeError):
        return str(value)


def _band_pair(client):
    method = getattr(client, "band_pair", None)
    if callable(method):
        try:
            return method()
        except Exception:
            pass
    value = getattr(client, "band", None)
    if not value:
        return None, None
    try:
        down, up = str(value).split("/")[:2]
        return int(float(down)), int(float(up))
    except (ValueError, TypeError, AttributeError):
        return None, None


def _human_duration(seconds):
    if seconds is None:
        return "-"
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "-"
    negative = seconds < 0
    seconds = abs(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    result = (
        "%dd %02d:%02d:%02d" % (days, hours, minutes, secs)
        if days else "%02d:%02d:%02d" % (hours, minutes, secs)
    )
    return ("-" if negative else "") + result


def _human_duration_long(seconds):
    if seconds is None:
        return "-"
    try:
        seconds = abs(int(seconds))
    except (TypeError, ValueError):
        return "-"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if days:
        parts.append("%dd" % days)
    if hours:
        parts.append("%dh" % hours)
    if minutes:
        parts.append("%dmin" % minutes)
    if secs or not parts:
        parts.append("%ds" % secs)
    return " ".join(parts)


def _human_bytes(value):
    try:
        value = float(value or 0)
    except (TypeError, ValueError):
        value = 0.0
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(value) < 1024.0:
            return "%.1f %s" % (value, unit)
        value /= 1024.0
    return "%.1f PiB" % value


def _hms_to_seconds(value):
    """Parsuje uptime z NE8000 i accel do sekund.

    Obslugiwane:
      '01:24:02', '546:55:32', '58.12:41:32' (=58 dni),
      '1d 02:03:04', '3600', wartosci numeryczne.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if not text or text in ("-", "n/a", "unknown"):
        return None

    match = re.fullmatch(r"(\d+)\.(\d{1,2}):(\d{1,2}):(\d{1,2})", text)
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(
        r"(\d+)\s*d(?:ay)?s?[, ]\s*(\d{1,2}):(\d{1,2}):(\d{1,2})",
        text,
        flags=re.I,
    )
    if match:
        days, hours, minutes, seconds = (int(x) for x in match.groups())
        return days * 86400 + hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,6}):(\d{1,2}):(\d{1,2})", text)
    if match:
        hours, minutes, seconds = (int(x) for x in match.groups())
        return hours * 3600 + minutes * 60 + seconds

    match = re.fullmatch(r"(\d{1,6}):(\d{1,2})", text)
    if match:
        minutes, seconds = (int(x) for x in match.groups())
        return minutes * 60 + seconds

    if text.isdigit():
        return int(text)
    return None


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


def _parent_interface(client):
    """Nazwa interfejsu zbiorczego dla statystyk.

    Nie wymaga atrybutu parent_iface. W accel preferuje inbound-if.
    Dla NE8000 uzywa access-interface, a na koncu zwyklego iface.
    """
    explicit = getattr(client, "parent_iface", None)
    if explicit:
        return explicit

    raw = getattr(client, "raw", None)
    if not isinstance(raw, dict):
        raw = {}
    for key in (
        "inbound-if", "inbound_if", "access-interface", "access_interface",
        "User access interface", "interface",
    ):
        value = raw.get(key)
        if value not in (None, "", "-"):
            return str(value)

    for key in ("access-user-basic-info", "basic"):
        nested = raw.get(key)
        if isinstance(nested, dict):
            for subkey in ("access-interface", "interface"):
                if nested.get(subkey):
                    return str(nested[subkey])
    return getattr(client, "iface", None) or "-"


def _json_client(client, include_raw=False):
    if hasattr(client, "to_dict"):
        try:
            return client.to_dict(include_raw=include_raw)
        except TypeError:
            try:
                return client.to_dict()
            except Exception:
                pass
        except Exception:
            pass
    result = dict(vars(client))
    if not include_raw:
        result["raw"] = {}
    return result


# ---------------------------------------------------------------------------
# Glowna klasa
# ---------------------------------------------------------------------------
class Diagnostics:
    def __init__(self, ctx, logger=None):
        self.ctx = ctx
        self.logger = logger
        cfg = ((getattr(ctx, "cfg", {}) or {}).get("pppoe") or {})
        diag_cfg = cfg.get("diagnostics") or {}
        self.timeline_fallback_days = int(
            diag_cfg.get("timeline_fallback_days", 30)
        )
        self.action_limit = int(diag_cfg.get("action_limit", 100))

        self.nat444_days = int(cfg.get("nat444_days", 7))
        self.radacct_days = int(cfg.get("radacct_days", 60))
        self.timeline_days = int(cfg.get("timeline_days", 7))
        self.timeline_fallback_days = int(cfg.get("timeline_fallback_days", 30))
        self.history_limit = int(cfg.get("history_limit", 10))
        self.max_targets = int(cfg.get("max_targets", 25))
        self.action_limit = int(cfg.get("action_limit", 100))

        self.last_radacct_error = None

    # ---------------------------------------------------------- podstawy
    def _log(self, kind, message):
        if self.logger is not None:
            try:
                self.logger.log(kind, message, "DIAG")
            except Exception:
                pass

    def _sessions(self):
        try:
            return self.ctx.cache.all() or {}
        except Exception as exc:
            self._log("exception", "cache: %s" % exc)
            return {}

    @staticmethod
    def _to_client(session):
        try:
            return ClientPPPoE.from_dict(session)
        except Exception:
            return SimpleNamespace()

    def _call(self, method, *args, **kwargs):
        function = getattr(self.ctx.db, method, None)
        if not callable(function):
            return None
        try:
            return function(*args, **kwargs)
        except Exception as exc:
            self._log("exception", "%s: %s" % (method, exc))
            return None

    def routers(self):
        result = []
        try:
            statuses = self.ctx.routers.status()
        except Exception as exc:
            self._log("exception", "routers: %s" % exc)
            return result
        for info in statuses or []:
            result.append({
                "name": info.get("name"),
                "host": info.get("host"),
                "port": info.get("port"),
                "alive": bool(info.get("alive")),
                "last_ok": info.get("last_ok"),
                "last_error": info.get("last_error"),
                "kind": info.get("kind"),
                "group": info.get("group"),
                "mode": info.get("mode"),
            })
        return result

    def router_name(self, value):
        if not value:
            return None
        needle = str(value).strip().lower()
        for item in self.routers():
            names = {
                str(item.get("name") or "").lower(),
                str(item.get("host") or "").lower(),
                ("%s:%s" % (item.get("host"), item.get("port"))).lower(),
            }
            if needle in names:
                return item["name"]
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

    def _ppp_attr(self, name):
        return getattr(getattr(self.ctx, "ppp", None), name, None)

    def _version(self):
        try:
            return self.ctx.status().get("version")
        except Exception:
            return "?"

    # ---------------------------------------------------------- wyszukiwanie
    def _match(self, field="login", match="", router=None):
        key = str(field or "login").strip().lower()
        if key in ("", "all", "*", "any"):
            attr = None
        else:
            attr = SHOW_FIELDS.get(key)
            if attr is None:
                raise ValueError(
                    "nieznane pole %r (dozwolone: %s)"
                    % (field, ", ".join(sorted(SHOW_FIELDS)))
                )

        needle = str(match or "").strip().lower()
        router_resolved = self.router_name(router) or router
        router_needle = str(router_resolved or "").lower() or None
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
            haystack = " ".join("" if value is None else str(value)
                                for value in values).lower()
            if not needle or needle in haystack:
                found.append(session)
        return found

    def _match_ident(self, ident):
        ident = str(ident or "").strip().lower()
        if not ident:
            return []
        exact_ip = [
            session for session in self._match("ip", ident)
            if str(session.get("pppoe_ip") or "").lower() == ident
        ]
        if exact_ip:
            return exact_ip
        return [
            session for session in self._match("login", ident)
            if str(session.get("username") or "").lower() == ident
        ]

    def _radacct(self, ident, days=None, limit=None, active_only=False):
        self.last_radacct_error = None
        days = int(days or self.radacct_days)
        limit = int(limit or self.history_limit)

        try:
            rows = self.ctx.db.pppoe_history(
                ident=ident,
                days=days,
                limit=limit,
                active_only=active_only,
            ) or []
        except TypeError:
            try:
                rows = self.ctx.db.pppoe_history(
                    ident,
                    days=days,
                    limit=limit,
                ) or []
            except Exception as exc:
                self.last_radacct_error = "%s: %s" % (
                    type(exc).__name__, exc,
                )
                rows = []
        except Exception as exc:
            self.last_radacct_error = "%s: %s" % (
                type(exc).__name__, exc,
            )
            rows = []

        if self.last_radacct_error:
            self.logger.log(
                "exception",
                "radacct: %s" % self.last_radacct_error,
                "DIAG",
            )
            return []

        for row in rows:
            active = bool(row.get("active"))
            row["active"] = "ACTIVE" if active else "CLOSED"
            if active:
                # Nie pokazujemy sztucznego czasu trwania dla otwartej sesji.
                row["duration"] = "—"
        return rows

    # ---------------------------------------------------------- statystyki
    def stats(self):
        clients = [
            self._to_client(session)
            for session in self._sessions().values()
            if isinstance(session, dict)
        ]

        per_router = {}
        for client in clients:
            name = getattr(client, "router", None) or "?"
            per_router[name] = per_router.get(name, 0) + 1

        router_rows = []
        total = 0
        for info in self.routers():
            count = per_router.get(info["name"], 0)
            total += count
            router_rows.append([
                info["name"],
                "%s:%s" % (info["host"], info["port"]),
                "UP" if info["alive"] else "DOWN",
                count,
                time.strftime("%H:%M:%S", time.localtime(info["last_ok"]))
                if info.get("last_ok") else "-",
                _short(info.get("last_error") or "", 60),
            ])

        buckets = {
            "< 5 min": 0,
            "5 min - 1 h": 0,
            "1 h - 1 d": 0,
            "1 d - 7 d": 0,
            "7 d - 30 d": 0,
            ">= 30 d": 0,
            "brak": 0,
        }
        interfaces = {}
        bands = {}
        states = {}
        rx_total = 0
        tx_total = 0

        for client in clients:
            seconds = _hms_to_seconds(getattr(client, "uptime", None))
            if seconds is None:
                buckets["brak"] += 1
            elif seconds < 300:
                buckets["< 5 min"] += 1
            elif seconds < 3600:
                buckets["5 min - 1 h"] += 1
            elif seconds < 86400:
                buckets["1 h - 1 d"] += 1
            elif seconds < 7 * 86400:
                buckets["1 d - 7 d"] += 1
            elif seconds < 30 * 86400:
                buckets["7 d - 30 d"] += 1
            else:
                buckets[">= 30 d"] += 1

            band = getattr(client, "band", None) or "brak"
            bands[band] = bands.get(band, 0) + 1
            state = getattr(client, "state", None) or "?"
            states[state] = states.get(state, 0) + 1

            iface = str(_parent_interface(client) or "-")
            router = getattr(client, "router", None) or "?"
            key = (router, iface)
            if key not in interfaces:
                interfaces[key] = {
                    "sessions": 0,
                    "rx": 0,
                    "tx": 0,
                    "band": set(),
                }
            interfaces[key]["sessions"] += 1
            rx = getattr(client, "rx_bytes", 0) or 0
            tx = getattr(client, "tx_bytes", 0) or 0
            interfaces[key]["rx"] += rx
            interfaces[key]["tx"] += tx
            if band != "brak":
                interfaces[key]["band"].add(band)
            rx_total += rx
            tx_total += tx

        top_rx = sorted(
            clients,
            key=lambda item: getattr(item, "rx_bytes", 0) or 0,
            reverse=True,
        )[:10]
        top_tx = sorted(
            clients,
            key=lambda item: getattr(item, "tx_bytes", 0) or 0,
            reverse=True,
        )[:10]

        interface_rows = [
            [
                router,
                iface,
                item["sessions"],
                _human_bytes(item["rx"]),
                _human_bytes(item["tx"]),
                ",".join(sorted(item["band"])) or "-",
            ]
            for (router, iface), item in sorted(
                interfaces.items(), key=lambda pair: (pair[0][0], pair[0][1])
            )
        ]

        actions = self.actions(15)
        action_rows = [
            [
                action.get("time"),
                action.get("id"),
                action.get("kind"),
                _action_login(action),
                action.get("ip"),
                action.get("method") or "-",
                action.get("status"),
                action.get("duration_ms"),
                action.get("nas"),
                _short(_action_error(action), 60),
            ]
            for action in actions
        ]

        return {
            "title": "pppoe stats",
            "kv": [_kv("Podsumowanie", [
                ("sesje w cache", len(clients)),
                ("wiek cache [s]", self._cache_age()),
                (
                    "per router",
                    ", ".join(
                        "%s=%s" % (key, value)
                        for key, value in sorted(per_router.items())
                    ) or "-",
                ),
                (
                    "w stanach",
                    ", ".join(
                        "%s=%s" % (key, value)
                        for key, value in sorted(states.items())
                    ) or "-",
                ),
                (
                    "z IPv6 ND",
                    sum(1 for client in clients if getattr(client, "pppoe_ip6", None)),
                ),
                (
                    "z IPv6 PD",
                    sum(1 for client in clients if getattr(client, "pppoe_ip6_dp", None)),
                ),
                (
                    "zablokowani",
                    sum(1 for client in clients if getattr(client, "started", None) is False),
                ),
                (
                    "ruch RX / TX",
                    "%s / %s" % (_human_bytes(rx_total), _human_bytes(tx_total)),
                ),
                ("ostatni cykl", self._ppp_attr("last_summary") or "-"),
                ("blad ostatni", self._ppp_attr("last_error") or "-"),
                ("kolejka jobs", self._jobs_size()),
                (
                    "orphan_policy",
                    ((getattr(self.ctx, "cfg", {}) or {})
                     .get("pppoe", {}).get("orphan_policy", "report")),
                ),
                ("dry_run", (getattr(self.ctx, "cfg", {}) or {}).get("dry_run")),
                ("wersja", self._version()),
            ])],
            "tables": [
                _table(
                    "Routery",
                    ["router", "adres", "stan", "sesje", "last_ok", "blad"],
                    router_rows,
                    align={"sesje": "r"},
                    footer=["SUM", "", "", total, "", ""],
                ),
                _table(
                    "Interfejsy",
                    ["router", "interfejs", "sesje", "rx", "tx", "band"],
                    interface_rows,
                    align={"sesje": "r"},
                ),
                _table(
                    "Uptime sesji",
                    ["bucket", "sesje"],
                    [[key, value] for key, value in buckets.items()],
                    align={"sesje": "r"},
                ),
                _table(
                    "Top 10 RX",
                    ["login", "ip", "rx", "tx"],
                    [
                        [
                            getattr(client, "username", "-"),
                            getattr(client, "pppoe_ip", "-"),
                            _human_bytes(getattr(client, "rx_bytes", 0)),
                            _human_bytes(getattr(client, "tx_bytes", 0)),
                        ]
                        for client in top_rx
                    ],
                    align={"rx": "r", "tx": "r"},
                ),
                _table(
                    "Top 10 TX",
                    ["login", "ip", "tx", "rx"],
                    [
                        [
                            getattr(client, "username", "-"),
                            getattr(client, "pppoe_ip", "-"),
                            _human_bytes(getattr(client, "tx_bytes", 0)),
                            _human_bytes(getattr(client, "rx_bytes", 0)),
                        ]
                        for client in top_tx
                    ],
                    align={"tx": "r", "rx": "r"},
                ),
                _table(
                    "Predkosci (down/up)",
                    ["band", "sesje"],
                    [
                        [key, value]
                        for key, value in sorted(
                            bands.items(), key=lambda item: (-item[1], item[0])
                        )[:12]
                    ],
                    align={"sesje": "r"},
                ),
                _table(
                    "Ostatnie akcje",
                    ACTION_COLS,
                    action_rows,
                    align=ACTION_ALIGN,
                    note="szczegoly: 'action <id>' / GET /diag/action/<id>",
                ),
            ],
        }

    # ---------------------------------------------------------- lista sesji
    @staticmethod
    def _sort_value(session, field):
        if field == "uptime":
            return _hms_to_seconds(session.get("uptime")) or 0
        if field in ("ip", "pppoe_ip"):
            try:
                return int(ipaddress.ip_address(session.get("pppoe_ip")))
            except (ValueError, TypeError):
                return 0
        if field in ("client", "client_id"):
            try:
                return int(session.get("client_id") or 0)
            except (TypeError, ValueError):
                return 0
        if field == "band":
            return str(session.get("band") or "")
        if field == "router":
            return str(session.get("router") or "")
        if field == "login":
            return str(session.get("username") or "").lower()
        return str(session.get(field) or "").lower()

    def show(self, field="login", match="", router=None, limit=200,
             sort="uptime", direction="desc"):
        router_resolved = self.router_name(router)
        sessions = self._match(field, match, router_resolved or router)

        allowed_sort = {
            "uptime", "login", "ip", "pppoe_ip", "router", "band",
            "client", "client_id", "state", "iface",
        }
        if sort not in allowed_sort:
            sort = "uptime"
        direction = "asc" if str(direction).lower() == "asc" else "desc"
        sessions.sort(
            key=lambda session: self._sort_value(session, sort),
            reverse=direction == "desc",
        )

        limit = max(1, min(int(limit or 200), 5000)
        )
        returned = sessions[:limit]
        rows = [
            [
                session.get("username"),
                session.get("pppoe_ip"),
                session.get("pppoe_ip6") or "-",
                session.get("pppoe_ip6_dp") or "-",
                session.get("user_group") or "-",
                session.get("iface") or "-",
                session.get("band") or "-",
                _human_duration(session.get("uptime")),
                session.get("router") or "-",
                session.get("router_group") or "-",
                session.get("router_mode") or "-",
                session.get("client_id") or "-",
                session.get("state") or "-",
            ]
            for session in returned
        ]

        result = {
            "title": "pppoe show",
            "count": len(sessions),
            "returned": len(returned),
            "limit": limit,
            "sort": sort,
            "direction": direction,
            "kv": [],
            "show_count": True,
            "rows": returned,
            "tables": [
                _table(
                    "pppoe show %s '%s'%s" % (
                        field, match,
                        " router=%s" % router_resolved if router_resolved else "",
                    ),
                    SESS_COLS,
                    rows,
                    align={"band": "c", "uptime": "r"},
                )
            ],
        }
        if router and not router_resolved:
            result["notes"] = [
                "nieznany router '%s' - szukam we wszystkich (%s)"
                % (
                    router,
                    ", ".join(item["name"] for item in self.routers()) or "brak",
                )
            ]
        return result

    # ---------------------------------------------------------- client show
    def client(self, ident, days=None, include_raw=False, history=None):
        days = int(days or 60)
        limit = int(history or self.history_limit)
        result = {
            "title": "client show %s" % ident,
            "ident": str(ident),
            "days": days,
            "found": False,
            "kv": [],
            "tables": [],
            "notes": [],
        }

        sessions = self._match_ident(ident)
        if not sessions:
            hist = self._radacct(ident, days=days, limit=limit)
            result["found"] = False
            result["session"] = None
            result["history"] = hist

            latest = hist[0] if hist else None
            active = next(
                (row for row in hist if row.get("active") == "ACTIVE"),
                None,
            )
            current = active or latest

            if current:
                is_active = current.get("active") == "ACTIVE"
                result["kv"].append(_kv("Klient poza cache PPPoE", [
                    ("stan", "ONLINE w radacct (brak w cache)" if is_active
                    else "OFFLINE (brak sesji w cache)"),
                    ("login", current.get("username") or ident),
                    ("IPv4", current.get("ip") or "-"),
                    ("router / NAS", current.get("nas") or "-"),
                    ("session_id", current.get("session_id") or "-"),
                    ("acctuniqueid", current.get("unique_id") or "-"),
                    ("poczatek sesji", current.get("start") or "-"),
                    ("koniec sesji", current.get("stop") or "nadal aktywna"),
                    ("powod zakonczenia", current.get("cause") or "-"),
                    ("czas trwania", current.get("duration") or "—"),
                    ("RX / TX", "%s / %s" % (
                        current.get("rx") or "-",
                        current.get("tx") or "-",
                    )),
                ]))
            else:
                result["notes"].append(
                    "brak aktywnej sesji w cache dla %s; brak wpisow w radacct "
                    "za ostatnie %s dni" % (ident, days)
                )

            if self.last_radacct_error:
                result["notes"].append(
                    "radacct: %s" % self.last_radacct_error
                )

            if hist:
                result["tables"].append(_table(
                    "radacct (%s dni, %s sesji)" % (days, len(hist)),
                    RADACCT_COLS,
                    hist,
                    align=RADACCT_ALIGN,
                ))
            return result


        result["found"] = True
        for session in sessions:
            client = self._to_client(session)
            client.nat444 = self._call("nat444_by_ip", client.pppoe_ip, days=days) or []
            is_accel = str(getattr(client, "router_kind", "") or "").lower() == "accel"
            client.nat1n = (
                self._call("nat1n_actual", client.pppoe_ip) or []
                if is_accel else []
            )
            firewall = self._call("fw_forward_list", client.pppoe_ip) or []

            customer = (getattr(client, "db", {}) or {}).get("customer")
            if customer is None:
                client_id = getattr(client, "client_id", None) or self._call(
                    "client_id_by_username", client.username
                )
                customer = self._call("client_info", client_id) if client_id else None

            hist = self._radacct(client.username, days=days, limit=limit)
            if self.last_radacct_error:
                result["notes"].append("radacct: %s" % self.last_radacct_error)

            uptime = _hms_to_seconds(getattr(client, "uptime", None))
            connected_at = None
            method = getattr(client, "connected_at", None)
            if callable(method):
                try:
                    connected_at = method()
                except Exception:
                    pass
            if not connected_at and uptime is not None:
                connected_at = _iso(time.time() - uptime)

            down, up = _band_pair(client)
            result["kv"].append(_kv("Sesja: %s" % client.username, [
                ("login", client.username),
                ("User-Group", getattr(client, "user_group", None) or "-"),
                ("client_id", getattr(client, "client_id", None)),
                ("ip (framed)", client.pppoe_ip),
                ("MAC", getattr(client, "mac", None)),
                ("interfejs", _parent_interface(client)),
                ("router", getattr(client, "router", None)),
                ("stan", getattr(client, "state", None)),
                ("started", getattr(client, "started", None)),
                ("uptime", _human_duration(uptime) if uptime is not None else "-"),
                ("polaczony od", connected_at or "-"),
            ]))

            nat_active = None
            method = getattr(client, "nat_active", None)
            if callable(method):
                try:
                    nat_active = method()
                except Exception:
                    pass
            if not nat_active:
                active = [row for row in client.nat444 if row.get("active")]
                if active:
                    row = active[0]
                    nat_active = "%s:%s-%s" % (
                        row.get("public_ip"), row.get("port_start"), row.get("port_end")
                    )

            result["kv"].append(_kv("Adresy", [
                ("IPv4", client.pppoe_ip),
                ("IPv6 ND /64", getattr(client, "pppoe_ip6", None) or "-"),
                ("IPv6 PD", getattr(client, "pppoe_ip6_dp", None) or "-"),
                ("MAC (calling-station-id)", getattr(client, "mac", None)),
                ("NAT444 (aktywne)", nat_active or "-"),
                (
                    "NAT 1:1/1:N (aktywny ext IP)",
                    next(
                        (row.get("external_ip") for row in client.nat1n
                         if row.get("active")),
                        "-",
                    ) if is_accel else "-",
                ),
            ]))

            rate_text = "-"
            method = getattr(client, "rate_text", None)
            if callable(method):
                try:
                    rate_text = method()
                except Exception:
                    pass
            real_v4 = "-"
            real_v6 = "-"
            if callable(method):
                try:
                    real_v4 = method("ipv4")
                    real_v6 = method("ipv6")
                except Exception:
                    pass

            result["kv"].append(_kv("Predkosci i ruch", [
                ("band (router)", _band_text(getattr(client, "band", None))),
                ("band (baza)", _band_text((getattr(client, "db", {}) or {}).get("band"))),
                ("download/upload (real)", rate_text),
                ("download/upload (real) ipv4", real_v4),
                ("download/upload (real) ipv6", real_v6),
                (
                    "RX / TX",
                    "%s / %s" % (
                        _human_bytes(getattr(client, "rx_bytes", 0)),
                        _human_bytes(getattr(client, "tx_bytes", 0)),
                    ),
                ),
                (
                    "pakiety RX / TX",
                    "%s / %s" % (
                        getattr(client, "rx_pkts", 0) or 0,
                        getattr(client, "tx_pkts", 0) or 0,
                    ),
                ),
            ]))

            if getattr(client, "time_limit", None) is not None or \
                    getattr(client, "time_remain", None) is not None:
                result["kv"].append(_kv("Limit czasu sesji", [
                    (
                        "Session time limit",
                        client.time_limit_text()
                        if callable(getattr(client, "time_limit_text", None))
                        else client.time_limit,
                    ),
                    (
                        "pozostalo",
                        client.time_remain_text()
                        if callable(getattr(client, "time_remain_text", None))
                        else client.time_remain,
                    ),
                    (
                        "wykorzystano",
                        client.time_used_text()
                        if callable(getattr(client, "time_used_text", None))
                        else "-",
                    ),
                    ("State", getattr(client, "state", None) or "-"),
                ]))

            if customer:
                result["kv"].append(_kv("Abonent (ISAS)", [
                    ("client_code", customer.get("client_code")),
                    ("nazwa", customer.get("name")),
                    ("adres", customer.get("address")),
                    ("ID", customer.get("id")),
                ]))

            if hist:
                result["tables"].append(
                    _table(
                        "radacct (%s dni, %s sesji)" % (days, len(hist)),
                        RADACCT_COLS,
                        hist,
                        align=RADACCT_ALIGN,
                    )
                )
            if client.nat444:
                result["tables"].append(
                    _table(
                        "NAT444 (ostatnie %s dni)" % days,
                        NAT444_COLS,
                        client.nat444,
                        align=NAT444_ALIGN,
                    )
                )
            if is_accel and client.nat1n:
                result["tables"].append(
                    _table(
                        "Historia NAT 1:N (AGRyPrzeladowanie)",
                        NAT1N_COLS,
                        client.nat1n,
                    )
                )
            if firewall:
                result["tables"].append(
                    _table("Firewall (forward)", FW_COLS, firewall, align=FW_ALIGN)
                )
            if include_raw and isinstance(getattr(client, "raw", None), dict):
                rows = [
                    [key, value]
                    for key, value in sorted(client.raw.items())
                    if not str(key).startswith("_")
                ]
                result["tables"].append(
                    _table(
                        "Parametry z routera (%s)" % len(rows),
                        ["parametr", "wartosc"],
                        rows,
                    )
                )
            result["session"] = _json_client(client, include_raw=include_raw)
        return result

    # ---------------------------------------------------------- NAT / historia
    def nat444(self, ip, days=None, limit=200, active_only=False):
        rows = self._call(
            "nat444_by_ip",
            ip,
            days=days or self.nat444_days,
            limit=limit,
            active_only=active_only,
        ) or []
        return {
            "title": "nat444 %s" % ip,
            "count": len(rows),
            "kv": [],
            "show_count": True,
            "tables": [
                _table(
                    "NAT444 dla %s" % ip,
                    NAT444_COLS,
                    rows,
                    align=NAT444_ALIGN,
                )
            ],
            "rows": rows,
        }

    def nat444_find(self, public_ip, port, when=None, limit=500):
        data = self._call(
            "nat444_find",
            public_ip,
            port,
            when=when,
            limit=limit,
        ) or {}
        rows = data.get("rows") or []
        if not data.get("session_id"):
            unique = sorted({row.get("session_id") for row in rows if row.get("session_id")})
            if len(unique) == 1:
                data["session_id"] = unique[0]
        data.setdefault("count", len(rows))
        data.setdefault("title", "nat444 find %s:%s" % (public_ip, port))
        data["tables"] = [_table(data["title"], NAT444_COLS, rows,
                                  align=NAT444_ALIGN)]
        return data

    def nat444_lookup(self, public_ip, port, when=None, limit=500):
        data = self._call(
            "nat444_lookup",
            public_ip,
            port,
            when=when,
            limit=limit,
        ) or {}
        rows = data.get("rows") or []
        data.setdefault("count", len(rows))
        data.setdefault(
            "title", "nat444 lookup %s:%s" % (public_ip, port)
        )
        data["tables"] = [
            _table(data["title"], NAT444_COLS, rows, align=NAT444_ALIGN)
        ]
        return data

    def history(self, ident, days=None, limit=None, active_only=False):
        days = int(days or 60)
        limit = int(limit or self.history_limit)
        rows = self._radacct(ident, days=days, limit=limit,
                             active_only=active_only)
        notes = [
            "szukano po login / acctuniqueid / acctsessionid / IPv4 - okno %s dni, limit %s"
            % (days, limit)
        ]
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
        result = {
            "title": "radacct %s" % ident,
            "count": len(rows),
            "kv": [],
            "notes": notes,
            "show_count": True,
            "tables": [
                _table(
                    "radacct: %s (%s sesji)" % (ident, len(rows)),
                    RADACCT_COLS,
                    rows,
                    align=RADACCT_ALIGN,
                )
            ],
            "rows": rows,
        }
        if error and not rows:
            result["error"] = "radacct: %s" % error
        return result

    # ---------------------------------------------------------- timeline
    @staticmethod
    def _merge_runs(items, gap=180, now=None):
        now = now or time.time()
        runs = []
        for item in sorted(items, key=lambda row: row["start_ts"]):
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
                notes.append(
                    "brak sesji w %s dni - okno poszerzone do %s dni"
                    % (req_days, span)
                )
        if error:
            notes.append("radacct: %s" % error)

        sessions = self._match_ident(ident)
        client = self._to_client(sessions[0]) if sessions else None
        login = client.username if client else (
            hist[0].get("username") if hist else None
        )
        ip = client.pppoe_ip if client else (hist[0].get("ip") if hist else None)

        starts = [item["start_ts"] for item in hist if item.get("start_ts")]
        window_from = min([now - req_days * 86400] + starts)
        uptime = _hms_to_seconds(getattr(client, "uptime", None)) if client else None
        if uptime:
            window_from = min(window_from, now - uptime)

        def bar(from_ts, to_ts, label, kind, meta=None):
            return {
                "from_ts": float(from_ts),
                "to_ts": float(to_ts or now),
                "from": _iso(from_ts),
                "to": _iso(to_ts or now),
                "label": label or "",
                "kind": kind,
                "meta": meta or {},
            }

        session_bars = []
        for item in hist:
            if not item.get("start_ts"):
                continue
            session_bars.append(
                bar(
                    item["start_ts"],
                    item.get("stop_ts"),
                    item.get("cause") or (
                        "active" if item.get("active") else ""
                    ),
                    "active" if item.get("active") else "done",
                    {
                        key: item.get(key)
                        for key in ("ip", "session_id", "nas", "duration", "rx", "tx")
                    },
                )
            )
        if client and uptime and not any(
                bar_item["kind"] == "active" for bar_item in session_bars):
            session_bars.append(
                bar(
                    now - uptime,
                    now,
                    "active (cache)",
                    "active",
                    {"ip": client.pppoe_ip, "source": "cache"},
                )
            )

        raw_v4 = [
            {
                "ip": item["ip"],
                "start_ts": item["start_ts"],
                "stop_ts": item.get("stop_ts"),
            }
            for item in hist
            if item.get("start_ts") and item.get("ip")
        ]
        merged = self._merge_runs(raw_v4, now=now)
        ipv4_bars = [
            bar(run["start_ts"], run["stop_ts"], run["ip"], "v4")
            for run in merged
        ]
        if client and not ipv4_bars:
            ipv4_bars.append(
                bar(now - (uptime or 0), now, client.pppoe_ip, "v4",
                    {"source": "cache"})
            )

        samples = []
        store = getattr(self.ctx, "history", None)
        if login and store is not None:
            try:
                samples = store.series(login, since=window_from - 3600) or []
            except Exception as exc:
                self._log("exception", "history: %s" % exc)
        samples.sort(key=lambda sample: sample.get("ts") or 0)
        if not samples and not hist:
            notes.append("brak probek historii MPAGR - pojawia sie po kilku cyklach poll")

        def runs(field, kind):
            output = []
            current = None
            for sample in samples:
                value = sample.get(field)
                if value in (None, ""):
                    continue
                timestamp = sample.get("ts")
                if current is None or current["label"] != str(value):
                    if current is not None:
                        current["to_ts"] = float(timestamp)
                        current["to"] = _iso(timestamp)
                        output.append(current)
                    current = bar(timestamp, None, str(value), kind)
            if current is not None:
                output.append(current)
            return output

        nat_bars = []
        if ip:
            for row in self._call(
                    "nat444_by_ip", ip, days=max(req_days, 30), limit=1000) or []:
                start_ts = row.get("start_ts") or _ts(row.get("start"))
                if not start_ts:
                    continue
                nat_bars.append(
                    bar(
                        start_ts,
                        row.get("stop_ts") or _ts(row.get("stop")),
                        "%s:%s-%s" % (
                            row.get("public_ip"),
                            row.get("port_start"),
                            row.get("port_end"),
                        ),
                        "active" if row.get("active") else "nat",
                        row,
                    )
                )

        nat1n_bars = []
        if ip:
            for row in self._call("nat1n_actual", ip, limit=200) or []:
                start_ts = _ts(row.get("start"))
                if not start_ts:
                    continue
                nat1n_bars.append(
                    bar(
                        start_ts,
                        _ts(row.get("stop")),
                        row.get("external_ip"),
                        "active" if row.get("active") else "nat",
                        row,
                    )
                )

        ips = [run["ip"] for run in merged]
        summary = {
            "sessions": len(session_bars),
            "ip_changes": max(0, len(ips) - 1),
            "unique_ips": len(set(ips)),
            "samples": len(samples),
            "nat444": len(nat_bars),
        }
        if summary["ip_changes"]:
            notes.append(
                "zmian IPv4 w oknie: %s (unikalnych adresow: %s)"
                % (summary["ip_changes"], summary["unique_ips"])
            )

        return {
            "ident": str(ident),
            "login": login,
            "ip": ip,
            "from": _iso(window_from),
            "to": _iso(now),
            "from_ts": window_from,
            "to_ts": now,
            "days": req_days,
            "samples": len(samples),
            "sessions": hist,
            "notes": notes,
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
            ],
        }

    # ---------------------------------------------------------- akcje
    def actions(self, limit=50):
        try:
            items = self.ctx.action_log.last(int(limit)) or []
        except Exception as exc:
            self._log("exception", "actions: %s" % exc)
            return []
        for item in items:
            timestamp = item.get("ts")
            item["time"] = (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp))
                if timestamp else "-"
            )
            if not item.get("login"):
                item["login"] = _action_login(item)
        return items

    def actions_view(self, limit=None):
        limit = int(limit or self.action_limit)
        items = self.actions(limit)
        rows = [
            [
                item.get("time"),
                item.get("id"),
                item.get("kind"),
                _action_login(item),
                item.get("ip"),
                item.get("method") or "-",
                item.get("status"),
                item.get("duration_ms"),
                item.get("nas"),
                _short(_action_error(item), 70),
            ]
            for item in items
        ]
        return {
            "title": "actions",
            "count": len(items),
            "kv": [],
            "show_count": True,
            "rows": items,
            "tables": [
                _table(
                    "Ostatnie akcje (%s)" % len(items),
                    ACTION_COLS,
                    rows,
                    align=ACTION_ALIGN,
                    note="szczegoly: 'action <id>' / GET /diag/action/<id>",
                )
            ],
        }

    def action(self, action_id):
        found = next(
            (item for item in self.actions(500)
             if str(item.get("id")) == str(action_id)),
            None,
        )
        if found is None:
            return {
                "title": "action %s" % action_id,
                "kv": [],
                "tables": [],
                "error": "nie znaleziono akcji %s (ostatnie 500)" % action_id,
            }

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
            tables.append(
                _table(
                    "Odpowiedz urzadzenia (%s linii)" % len(output),
                    ["linia"],
                    [[line] for line in output],
                )
            )
        raw = [
            [key, _short(value, 120)]
            for key, value in sorted(found.items())
            if key not in LONG_FIELDS
        ]
        if raw:
            tables.append(
                _table(
                    "Wszystkie pola akcji (%s)" % len(raw),
                    ["pole", "wartosc"],
                    raw,
                    note="pelny zapis z ActionLog (redis)",
                )
            )
        return {
            "title": "action %s" % action_id,
            "kv": [kv],
            "tables": tables,
            "action": found,
        }

    # ---------------------------------------------------------- terminate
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
            [
                [
                    row.get("login") or row.get("username"),
                    row.get("ip"),
                    row.get("router"),
                    row.get("method"),
                    row.get("status"),
                    row.get("cut"),
                    row.get("nas"),
                    _short(_action_error(row), 70),
                ]
                for row in results
            ],
        )

    def terminate(self, field="login", match=None, router=None, method="auto",
                  force=False, dry_run=None, reason="diagnostics", **kwargs):
        from .compare import Action

        if not match:
            raise ValueError("brak kryterium (match)")
        method = self._method(method)
        router_resolved = self.router_name(router) or router
        notes = []
        targets = self._match(field, match, router_resolved)

        if field == "router" and not bool(
                (getattr(self.ctx, "cfg", {}) or {})
                .get("safety", {}).get("allow_router_cut", False)
        ):
            return {
                "status": "blocked",
                "count": 0,
                "method": method,
                "results": [],
                "error": "masowe rozlaczenie calego routera jest wylaczone",
                "tables": [self._result_table([])],
            }

        if not targets and router_resolved and field != "router":
            targets = self._match(field, match, None)
            notes.append(
                "filtr routera %s nie dal trafien - szukano globalnie"
                % router_resolved
            )
        if not targets:
            return {
                "status": "not_found",
                "count": 0,
                "method": method,
                "results": [],
                "notes": notes,
                "show_count": True,
                "tables": [self._result_table([])],
                "error": "brak sesji dla %s=%s%s" % (
                    field,
                    match,
                    " (router %s)" % router_resolved if router_resolved else "",
                ),
            }
        if len(targets) > self.max_targets and not force:
            return {
                "status": "blocked",
                "count": len(targets),
                "method": method,
                "results": [],
                "notes": notes,
                "tables": [],
                "error": "%s sesji > limit %s - uzyj force"
                         % (len(targets), self.max_targets),
            }

        dry = (
            (getattr(self.ctx, "cfg", {}) or {}).get("dry_run")
            if dry_run is None else bool(dry_run)
        )
        actions = []
        for session in targets:
            client = self._to_client(session)
            actions.append(
                Action(
                    "disconnect",
                    client.username,
                    client.pppoe_ip,
                    client.router,
                    reason,
                )
            )

        executor = getattr(self.ctx, "executor", None)
        if dry or executor is None:
            results = [
                {
                    "login": action.username,
                    "username": action.username,
                    "ip": action.ip,
                    "router": action.router,
                    "method": method,
                    "status": "skipped",
                    "reason": "dry_run" if dry else "brak executor",
                }
                for action in actions
            ]
        else:
            results = executor.execute_all(actions, method=method, force=True) or []

        router_names = sorted({action.router for action in actions if action.router})
        if router_names:
            notes.append(
                "routery: %s (jedno logowanie na router)" % ", ".join(router_names)
            )

        for record in results:
            level = (
                "p2" if record.get("status") == "ok"
                else "e3" if record.get("status") in ("reported", "skipped")
                else "e2"
            )
            if self.logger is not None:
                self.logger.display(
                    level,
                    "terminate %s@%s via %s: %s%s" % (
                        record.get("login") or record.get("username"),
                        record.get("ip"),
                        record.get("method") or method,
                        record.get("status"),
                        " [%s]" % _action_error(record)
                        if _action_error(record) else "",
                    ),
                    "DIAG",
                )
        return {
            "status": "ok",
            "count": len(results),
            "method": method,
            "dry_run": dry,
            "results": results,
            "notes": notes,
            "show_count": True,
            "tables": [self._result_table(results)],
        }