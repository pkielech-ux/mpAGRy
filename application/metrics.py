"""Lean metryki Prometheus (v26) - zredukowana kardynalnosc.

Poprzednia wersja: 9 metryk x 4 etykiety (login,router,router_kind,ip)
przy 25 tys. sesji dawala ~28 MB na scrape.
Ta wersja: 6 metryk x 2 etykiety => ~13 MB, plus GZipMiddleware => ~2 MB.

CO SIE ZMIENILO:
  * domyslnie BEZ etykiet `ip` i `router_kind` (wlacz przez include_ip/include_kind)
  * domyslnie BEZ `session_rx_bytes` / `session_tx_bytes` (countery per-sesja
    i tak resetuja sie, wiec w Prometheusie sa bezuzyteczne dla rate();
    wlacz przez include_counters)
  * `session_info` usuniete - `session_started` (0/1) pelni te sama role
  * download/upload: priorytet realtime z routera (Huawei), fallback na delty
    `tx_bytes`/`rx_bytes` miedzy scrape-ami (dziala tez dla accel-ppp),
    ostateczny fallback to band - zeby seria zawsze istniala

Konfiguracja:
  "metrics": {
    "enabled": true,
    "open": true,
    "prefix": "mpagr",
    "per_login": true,
    "include_ip": false,
    "include_kind": false,
    "include_counters": false
  }
"""
from __future__ import annotations

import time

# ---------------------------------------------------------------- typy / help
TYPES = {
    "up": "gauge", "cache_sessions": "gauge", "cache_age_seconds": "gauge",
    "jobs_queued": "gauge", "blocked": "gauge", "router_up": "gauge",
    "session_download_kbps": "gauge", "session_upload_kbps": "gauge",
    "session_band_down_kbps": "gauge", "session_band_up_kbps": "gauge",
    "session_uptime_seconds": "gauge", "session_started": "gauge",
    "session_rx_bytes": "counter", "session_tx_bytes": "counter",
}

HELP = {
    "up": "MPAGR alive",
    "cache_sessions": "Sesje PPPoE w cache",
    "cache_age_seconds": "Wiek cache [s]",
    "jobs_queued": "Zadania w kolejce",
    "blocked": "System zablokowany 0/1",
    "router_up": "Router osiagalny 0/1",
    "session_download_kbps": "Download realtime [kbps]",
    "session_upload_kbps": "Upload realtime [kbps]",
    "session_band_down_kbps": "Limit download z band [kbps] (threshold)",
    "session_band_up_kbps": "Limit upload z band [kbps] (threshold)",
    "session_uptime_seconds": "Czas sesji [s]",
    "session_started": "Sesja istnieje + umowa 1/0",
    "session_rx_bytes": "Licznik RX [B] (opcjonalne)",
    "session_tx_bytes": "Licznik TX [B] (opcjonalne)",
}

# ---------------------------------------------------------------- etykiety
def _esc(v):
    s = "" if v is None else str(v)
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def _labels(pairs):
    kept = [(k, v) for k, v in (pairs or []) if v not in (None, "")]
    if not kept:
        return ""
    return "{" + ",".join('%s="%s"' % (k, _esc(v)) for k, v in kept) + "}"


def _num(v):
    try:
        n = float(v)
    except (TypeError, ValueError):
        return None
    return None if n != n else n


def _fmt(v):
    n = _num(v)
    if n is None:
        return None
    return str(int(n)) if n == int(n) and abs(n) < 1e15 else "%.4f" % n


def _band(client):
    raw = client.get("band")
    if not raw:
        return None, None
    try:
        d, u = str(raw).split("/")[:2]
        return _num(d), _num(u)
    except (ValueError, AttributeError):
        return None, None


# ---------------------------------------------------------------- delty (accel)
# module-level; trzyma ostatnia probke per sesja zeby policzyc rate
_LAST = {}


def _delta_rate(key, rx, tx):
    """(download_kbps, upload_kbps) z delty licznikow; None gdy brak bazy."""
    now = time.monotonic()
    prev = _LAST.get(key)
    _LAST[key] = (now, rx, tx)

    if len(_LAST) > 60000:
        stale = [k for k, v in _LAST.items() if now - v[0] > 3600]
        for k in stale:
            _LAST.pop(k, None)

    if prev is None:
        return None, None
    prev_ts, prev_rx, prev_tx = prev
    dt = now - prev_ts
    if dt < 2 or dt > 3600:
        return None, None

    # rx = od klienta = upload; tx = do klienta = download
    up = (rx - prev_rx) * 8 / dt / 1000 if rx >= prev_rx else 0.0
    dl = (tx - prev_tx) * 8 / dt / 1000 if tx >= prev_tx else 0.0
    return max(0.0, dl), max(0.0, up)


# ---------------------------------------------------------------- collect
def collect(ctx, config=None):
    config = config or getattr(ctx, "cfg", {}) or {}
    mcfg = config.get("metrics") or {}
    prefix = str(mcfg.get("prefix") or "mpagr")
    per_login = bool(mcfg.get("per_login", True))
    include_ip = bool(mcfg.get("include_ip", False))
    include_kind = bool(mcfg.get("include_kind", False))
    include_counters = bool(mcfg.get("include_counters", False))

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
        routers = [([("router", i.get("name")), ("kind", i.get("kind")),
                     ("group", i.get("group")), ("mode", i.get("mode"))],
                    1 if i.get("alive") else 0)
                   for i in ctx.routers.status()]
    except Exception:
        routers = []
    add(prefix + "_router_up", routers)

    if not per_login:
        return out

    dl_b, ul_b, bd_b, bu_b, up_b, st_b = ([] for _ in range(6))
    rx_b, tx_b = [], []

    for key, client in sessions.items():
        if not isinstance(client, dict):
            continue

        pairs = [("login", client.get("username") or key),
                 ("router", client.get("router"))]
        if include_ip:
            pairs.append(("ip", client.get("pppoe_ip") or key))
        if include_kind:
            pairs.append(("router_kind", client.get("router_kind")))

        limit_d, limit_u = _band(client)
        if limit_d is not None:
            bd_b.append((pairs, limit_d))
        if limit_u is not None:
            bu_b.append((pairs, limit_u))

        rates = client.get("rates") or {}
        if rates:
            # v27: NE8000 inbound=upload (od klienta), outbound=download (do klienta)
            dl = sum(_num(rates.get("%s_outbound" % f)) or 0
                     for f in ("ipv4", "ipv6"))
            ul = sum(_num(rates.get("%s_inbound" % f)) or 0
                     for f in ("ipv4", "ipv6"))
        else:
            dl, ul = _delta_rate(
                key,
                _num(client.get("rx_bytes")) or 0,
                _num(client.get("tx_bytes")) or 0)
            if dl is None:
                dl, ul = 0.0, 0.0          # pierwszy scrape po restarcie

        dl_b.append((pairs, dl))
        ul_b.append((pairs, ul))

        v = _num(client.get("uptime"))
        if v is not None:
            up_b.append((pairs, v))

        st_b.append((pairs, 1 if client.get("started") else 0))

        if include_counters:
            for src, bucket in ((client.get("rx_bytes"), rx_b),
                                (client.get("tx_bytes"), tx_b)):
                n = _num(src)
                if n is not None:
                    bucket.append((pairs, n))

    add(prefix + "_session_download_kbps", dl_b)
    add(prefix + "_session_upload_kbps", ul_b)
    add(prefix + "_session_band_down_kbps", bd_b)
    add(prefix + "_session_band_up_kbps", bu_b)
    add(prefix + "_session_uptime_seconds", up_b)
    add(prefix + "_session_started", st_b)
    if include_counters:
        add(prefix + "_session_rx_bytes", rx_b)
        add(prefix + "_session_tx_bytes", tx_b)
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
