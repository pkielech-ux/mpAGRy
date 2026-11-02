"""Metryki Prometheus dla MPAGR - bez zewnetrznych zaleznosci.

Endpoint: GET /metrics (format text 0.0.4).
Kazda sesja PPPoE daje serii z etykieta {login, router, router_kind, ip}:
  mpagr_session_download_kbps      aktualne uzycie download
  mpagr_session_band_down_kbps     limit (threshold) z band
  ... i analogicznie upload.
"""
from __future__ import annotations

import time

TYPES = {
    "up": "gauge", "cache_sessions": "gauge", "cache_age_seconds": "gauge",
    "jobs_queued": "gauge", "blocked": "gauge", "router_up": "gauge",
    "session_info": "gauge", "session_download_kbps": "gauge",
    "session_upload_kbps": "gauge", "session_band_down_kbps": "gauge",
    "session_band_up_kbps": "gauge", "session_uptime_seconds": "gauge",
    "session_rx_bytes": "counter", "session_tx_bytes": "counter",
    "session_started": "gauge",
}

HELP = {
    "up": "MPAGR alive",
    "cache_sessions": "Sesje PPPoE w cache",
    "cache_age_seconds": "Wiek cache [s]",
    "jobs_queued": "Zadania w kolejce",
    "router_up": "Router osiagalny 0/1",
    "session_download_kbps": "Download realtime [kbps]",
    "session_upload_kbps": "Upload realtime [kbps]",
    "session_band_down_kbps": "Limit download z band [kbps] (threshold)",
    "session_band_up_kbps": "Limit upload z band [kbps] (threshold)",
    "session_uptime_seconds": "Czas sesji [s]",
    "session_rx_bytes": "Licznik RX [B]",
    "session_tx_bytes": "Licznik TX [B]",
    "session_started": "Umowa aktywna 1/0",
}


def _esc(value):
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def _labels(pairs):
    items = [(k, v) for k, v in (pairs or []) if v not in (None, "")]
    if not items:
        return ""
    return "{" + ",".join('%s="%s"' % (k, _esc(v)) for k, v in items) + "}"


def _num(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return None if number != number else number


def _fmt(value):
    number = _num(value)
    if number is None:
        return None
    return str(int(number)) if number == int(number) and abs(number) < 1e15 else "%.4f" % number


def _band(client):
    raw = client.get("band")
    if not raw:
        return None, None
    try:
        down, up = str(raw).split("/")[:2]
        return _num(down), _num(up)
    except (ValueError, AttributeError):
        return None, None


def _rate(client, family, direction):
    return _num((client.get("rates") or {}).get("%s_%s" % (family, direction)))


def collect(ctx, config=None):
    config = config or getattr(ctx, "cfg", {}) or {}
    mcfg = config.get("metrics") or {}
    prefix = str(mcfg.get("prefix") or "mpagr")
    per_login = bool(mcfg.get("per_login", True))

    out = []

    def add(name, samples):
        if samples:
            out.append((name, samples))

    add(prefix + "_up", [([], 1)])

    try:
        sessions = ctx.cache.all() or {}
    except Exception:
        sessions = {}
    add(prefix + "_cache_sessions", [([], len(sessions))])

    try:
        age = ctx.cache.age()
    except Exception:
        age = None
    if _fmt(age) is not None:
        add(prefix + "_cache_age_seconds", [([], age)])

    try:
        add(prefix + "_jobs_queued", [([], ctx.jobs.size())])
    except Exception:
        pass

    try:
        from .mem import Mem
        add(prefix + "_blocked", [([], 1 if Mem.blocked() else 0)])
    except Exception:
        add(prefix + "_blocked", [([], 0)])

    try:
        samples = [([("router", i.get("name")), ("kind", i.get("kind")),
                     ("group", i.get("group")), ("mode", i.get("mode"))],
                    1 if i.get("alive") else 0) for i in ctx.routers.status()]
    except Exception:
        samples = []
    add(prefix + "_router_up", samples)

    if not per_login:
        return out

    info, down, up, bdown, bup, uptime, rx, tx, started = ([] for _ in range(9))
    for key, client in sessions.items():
        if not isinstance(client, dict):
            continue
        labels = [("login", client.get("username") or key),
                  ("router", client.get("router")),
                  ("router_kind", client.get("router_kind")),
                  ("ip", client.get("pppoe_ip") or key)]
        info.append((labels, 1))

        limit_down, limit_up = _band(client)
        if limit_down is not None:
            bdown.append((labels, limit_down))
        if limit_up is not None:
            bup.append((labels, limit_up))

        rd = (_rate(client, "ipv4", "inbound") or 0) + (_rate(client, "ipv6", "inbound") or 0)
        ru = (_rate(client, "ipv4", "outbound") or 0) + (_rate(client, "ipv6", "outbound") or 0)
        has_rates = bool(client.get("rates"))
        down.append((labels, rd if has_rates else (limit_down or 0)))
        up.append((labels, ru if has_rates else (limit_up or 0)))

        v = _num(client.get("uptime"))
        if v is not None:
            uptime.append((labels, v))
        for source, bucket in ((client.get("rx_bytes"), rx), (client.get("tx_bytes"), tx)):
            n = _num(source)
            if n is not None:
                bucket.append((labels, n))
        if client.get("started") is not None:
            started.append((labels, 1 if client.get("started") else 0))

    add(prefix + "_session_info", info)
    add(prefix + "_session_download_kbps", down)
    add(prefix + "_session_upload_kbps", up)
    add(prefix + "_session_band_down_kbps", bdown)
    add(prefix + "_session_band_up_kbps", bup)
    add(prefix + "_session_uptime_seconds", uptime)
    add(prefix + "_session_rx_bytes", rx)
    add(prefix + "_session_tx_bytes", tx)
    add(prefix + "_session_started", started)
    return out


def render_metrics(ctx, config=None) -> str:
    config = config or getattr(ctx, "cfg", {}) or {}
    prefix = str((config.get("metrics") or {}).get("prefix") or "mpagr")
    lines = []
    for name, samples in collect(ctx, config):
        short = name[len(prefix) + 1:] if name.startswith(prefix + "_") else name
        if short in HELP:
            lines.append("# HELP %s %s" % (name, HELP[short]))
        if short in TYPES:
            lines.append("# TYPE %s %s" % (name, TYPES[short]))
        for labels, value in samples:
            text = _fmt(value)
            if text is not None:
                lines.append("%s%s %s" % (name, _labels(labels), text))
    lines.append("# generated %d" % int(time.time() * 1000))
    return "\n".join(lines) + "\n"


def metrics_enabled(config=None):
    return bool(((config or {}).get("metrics") or {}).get("enabled", True))


def metrics_open(config=None):
    return bool(((config or {}).get("metrics") or {}).get("open", True))