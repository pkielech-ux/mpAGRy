"""API + konsola web MPAGR: multi-API-key, sesje cookie, TACACS, logi, bulk terminate."""
from __future__ import annotations

import io
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Optional
import json

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .auth import AuthManager
from .mem import Mem
from .paths import resolve
from .web import create_web_router
from .metrics import metrics_enabled, metrics_open, render_metrics

from redis.exceptions import RedisError
from .grafana_proxy import create_grafana_router



# ------------------------------------------------------------------ modele
class LoginRequest(BaseModel):
    user: str
    password: str


class CoaRequest(BaseModel):
    login: Optional[str] = None
    ip: Optional[str] = None
    down: Optional[int] = None
    up: Optional[int] = None
    wait: bool = False


class DisconnectRequest(BaseModel):
    login: Optional[str] = None
    ip: Optional[str] = None
    reason: Optional[str] = "api"
    wait: bool = False


class RefreshRequest(BaseModel):
    routers: Optional[list[str]] = None
    wait: bool = False


class TerminateRequest(BaseModel):
    field: str = "login"
    match: str
    router: Optional[str] = None
    method: str = "auto"
    force: bool = False
    dry_run: Optional[bool] = None
    queue: bool = False


class BulkTerminateRequest(BaseModel):
    logins: list[str] = Field(default_factory=list)
    method: str = "auto"
    router: Optional[str] = None
    dry_run: Optional[bool] = None

def _log_files(limit_files=10):
    cfg_dir = resolve("log")
    files = []
    try:
        for path in sorted(Path(cfg_dir).glob("mpagr.log*"), key=lambda p: p.stat().st_mtime,
                           reverse=True)[:limit_files]:
            files.append(path)
    except OSError:
        pass
    return files


def _parse_time(value):
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    try:
        return float(text)
    except ValueError:
        return None


def _read_logs(start=None, end=None, limit=200000, pattern=None):
    lines = []
    start = _parse_time(start)
    end = _parse_time(end)
    for path in _log_files():
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    if start or end:
                        try:
                            stamp = datetime.strptime(line[:19], "%Y-%m-%d %H:%M:%S").timestamp()
                        except ValueError:
                            stamp = None
                        if stamp is not None:
                            if start and stamp < start:
                                continue
                            if end and stamp > end:
                                continue
                    if pattern and pattern.lower() not in line.lower():
                        continue
                    lines.append(line.rstrip("\n"))
                    if len(lines) >= limit:
                        return lines
        except OSError:
            continue
    return lines


# ------------------------------------------------------------------ app
def create_app(app_ctx) -> FastAPI:
    api = FastAPI(title="MPAGR API", version=app_ctx.status()["version"],
                  description="Sesje PPPoE + diagnostyka + konsola web (MULTIPLAY)")
    logger = app_ctx.logger
    cache = app_ctx.cache
    diag = app_ctx.diag
    auth = getattr(app_ctx, "auth", None) or AuthManager(app_ctx.cfg, logger)
    app_ctx.auth = auth
    cfg = app_ctx.cfg or {}
    api_cfg = cfg.get("api", {}) or {}

    # v26: gzip (28 MB -> ~2 MB)
    try:
        from starlette.middleware.gzip import GZipMiddleware
        api.add_middleware(GZipMiddleware, minimum_size=2048)
    except Exception as _exc:
        logger.display("e3", "gzip middleware: %s" % _exc, "API")
    

    # -------------------------------------------------------------- auth
    def principal_of(request: Request, x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
                     authorization: Optional[str] = Header(None)) -> Optional:
        key = x_api_key
        if not key and authorization and authorization.lower().startswith("bearer "):
            key = authorization[7:].strip()
        if key:
            found = auth.identify_api_key(key)
            if found is None:
                raise HTTPException(status_code=401, detail="invalid API key")
            return found
        token = request.cookies.get(auth.sessions.cookie)
        if token:
            found = auth.sessions.verify(token)
            if found is not None:
                return found
        if not auth.enabled:
            return None
        raise HTTPException(status_code=401, detail="wymagane logowanie lub klucz API")

    def require(scope):
        def dependency(principal=Depends(principal_of)):
            if principal is not None and not principal.allows(scope):
                raise HTTPException(status_code=403,
                                    detail="brak uprawnien (%s) dla %s" % (scope, principal.label()))
            return principal
        return dependency

    read = Depends(require("read"))
    write = Depends(require("terminate"))

    # -------------------------------------------------------------- logowanie web
    @api.post("/ui/login")
    def ui_login(body: LoginRequest, request: Request, response: Response):
        remote = request.client.host if request.client else ""
        principal = auth.authenticate(body.user, body.password, rem_addr=remote, port="web")
        if principal is None:
            raise HTTPException(status_code=401, detail="nieprawidlowy login lub haslo")
        token = auth.sessions.create(principal)
        response.set_cookie(auth.sessions.cookie, token, httponly=True, samesite="lax",
                            secure=auth.sessions.secure, max_age=auth.sessions.ttl,
                            path="/")
        auth.account_login(principal, "start", rem_addr=remote)
        logger.display("p1", "web login %s (%s) z %s" % (principal.label(),
                                                         principal.method, remote), "AUTH")
        return {"status": "ok", "principal": principal.to_dict(), "token": token}

    @api.post("/ui/logout")
    def ui_logout(response: Response, principal=Depends(principal_of)):
        response.delete_cookie(auth.sessions.cookie, path="/")
        if principal is not None:
            auth.account_login(principal, "stop")
        return {"status": "ok"}

    @api.get("/me", dependencies=[read])
    def me(principal=Depends(principal_of)):
        return {"principal": principal.to_dict() if principal else None,
                "auth": auth.health()}

    @api.get("/ui/status", dependencies=[read])
    def ui_status():
        """Lekki status dla paska konsoli web (bez dotykania baz danych)."""
        try:
            jobs = app_ctx.jobs.size()
        except Exception:
            jobs = 0
        return {"sessions": cache.count(), "cache_age": cache.age(), "jobs": jobs,
                "blocked": Mem.blocked(),
                "ppp": getattr(app_ctx.ppp, "last_summary", None)}

    # -------------------------------------------------------------- status
    @api.get("/health", dependencies=[read])
    def health():
        data = app_ctx.status()
        data["auth"] = auth.health()
        return data

    @api.get("/routers", dependencies=[read])
    def routers():
        return app_ctx.routers.status()

    @api.get("/config/routers", dependencies=[read])
    def config_routers():
        return {"routers": diag.routers()}

    # -------------------------------------------------------------- sesje
    @api.get("/sessions", dependencies=[read])
    def sessions(router: Optional[str] = None, login: Optional[str] = None,
                 ip: Optional[str] = None, include_raw: bool = False,
                 limit: int = Query(100, le=5000)):
        if ip:
            session = cache.get(ip)
            if session and not include_raw:
                session = {**session, "raw": {}}
            return {"count": 1 if session else 0, "sessions": [session] if session else []}
        if login:
            found = [{**s, "raw": {}} for s in cache.by_login(login)]
            return {"count": len(found), "sessions": found[:limit]}
        items = list(cache.all().values())
        if router:
            items = [s for s in items if str(s.get("router")) == router]
        items.sort(key=lambda s: s.get("pppoe_ip") or "")
        if not include_raw:
            items = [{**s, "raw": {}} for s in items]
        return {"count": len(items), "age": cache.age(), "meta": cache.meta(),
                "sessions": items[:limit]}

    @api.get("/sessions/{ip}", dependencies=[read])
    def session(ip: str, include_raw: bool = True):
        result = cache.get(ip)
        if result is None:
            raise HTTPException(status_code=404, detail="brak sesji w cache")
        if not include_raw:
            result = {**result, "raw": {}}
        return result

    @api.get("/diff", dependencies=[read])
    def last_diff():
        data = app_ctx.state.get_json("last_diff")
        if data is None:
            raise HTTPException(status_code=404, detail="brak wyniku porownania")
        return data

    @api.get("/actions", dependencies=[read])
    def actions(limit: int = 50):
        return {"count": limit, "actions": app_ctx.action_log.last(limit)}

    @api.get("/actions/{action_id}", dependencies=[read])
    def action_detail(action_id: str):
        return diag.action(action_id)

    @api.get("/diag/action/{action_id}", dependencies=[read])
    def diag_action(action_id: str):
        return diag.action(action_id)

    # -------------------------------------------------------------- diagnostyka
    @api.get("/diag/stats", dependencies=[read])
    def diag_stats():
        return diag.stats()

    @api.get("/diag/sessions", dependencies=[read])
    def diag_sessions(
        field: str = "login",
        match: str = "",
        router: Optional[str] = None,
        limit: int = Query(500, ge=1, le=5000),
        sort: str = "uptime",
        direction: str = "desc",
    ):
        if 0 < len(match.strip()) < 2:
            raise HTTPException(
                status_code=422,
                detail="fraza za krotka (min. 2 znaki albo puste = wszystkie)",
            )
        try:
            return diag.show(
                field,
                match,
                router,
                limit=limit,
                sort=sort,
                direction=direction,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    @api.get("/diag/client/{ident}", dependencies=[read])
    def diag_client(ident: str, days: Optional[int] = None, include_raw: bool = False,
                    history: Optional[int] = None):
        return diag.client(ident, days=days, include_raw=include_raw, history=history)

    @api.get("/diag/history/{ident}", dependencies=[read])
    def diag_history(ident: str, limit: int = 25):
        return diag.history(ident, limit=limit)

    @api.get("/diag/timeline/{ident}", dependencies=[read])
    def diag_timeline(ident: str, days: Optional[int] = None):
        return diag.timeline(ident, days=days)

    # -------------------------------------------------------------- terminate
    @api.post("/diag/terminate", dependencies=[write])
    def diag_terminate(body: TerminateRequest, principal=Depends(principal_of)):
        if body.field == "router" and not bool(
                (app_ctx.cfg.get("safety") or {}).get("allow_router_cut", False)
        ):
            raise HTTPException(
                status_code=403,
                detail="masowe rozłączenie całego routera jest wyłączone",
            )

        payload = {"field": body.field, "match": body.match, "router": body.router,
                   "method": body.method, "force": body.force,
                   "dry_run": body.dry_run, "reason": "api"}
        if body.queue:
            return _job_response(app_ctx.jobs.submit("terminate", payload))
        result = diag.terminate(body.field, body.match, body.router, method=body.method,
                                force=body.force, dry_run=body.dry_run, reason="api")
        if principal is not None:
            auth.account_command(principal, "terminate",
                                 "%s=%s %s" % (body.field, body.match, body.method),
                                 status=result.get("status", "?"))
        return result
    @api.post("/diag/terminate/bulk", dependencies=[write])
    def diag_terminate_bulk(body: BulkTerminateRequest,
                            principal=Depends(principal_of)):
        logins = [
            str(value).strip()
            for value in (body.logins or [])
            if str(value).strip()
        ]
        logins = list(dict.fromkeys(logins))

        if not logins:
            raise HTTPException(status_code=422, detail="brak loginow")
        if len(logins) > 500:
            raise HTTPException(
                status_code=422,
                detail="maksymalnie 500 sesji na raz",
            )

        job = app_ctx.jobs.submit("bulk_terminate", {
            "logins": logins,
            "method": body.method or "auto",
            "router": body.router,
            "dry_run": body.dry_run,
            "reason": "bulk-web",
            "_bulk": {},
        })

        if not job:
            raise HTTPException(
                status_code=500,
                detail="nie udalo sie utworzyc zadania bulk",
            )

        progress = {
            "job_id": job.get("id"),
            "current": logins[0],
            "current_index": 0,
        }

        payload = job.get("payload") or {}
        payload["_bulk"] = progress

        if principal is not None:
            auth.account_command(
                principal,
                "terminate-bulk",
                "%s sesji" % len(logins),
            )

        return {
            "status": "queued",
            "count": len(logins),
            "job_id": job.get("id"),
            "jobs": [job.get("id")],
            "poll": "/jobs/%s" % job.get("id"),
        }

    # -------------------------------------------------------------- NAT444
    @api.post("/diag/refresh", dependencies=[write])
    def diag_refresh(router: Optional[str] = None):
        """Wymuszone odswiezenie cache sesji (wszystkie routery albo jeden)."""
        try:
            return app_ctx.diag_refresh(router)
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))

    @api.get("/nat444", dependencies=[read])
    def nat444(ip: str, days: Optional[int] = None, limit: int = Query(200, le=1000),
               active_only: bool = False):
        return diag.nat444(ip, days=days, limit=limit, active_only=active_only)

    @api.get("/nat444/find", dependencies=[read])
    def nat444_find_api(
        public_ip: str,
        port: int,
        when: Optional[str] = None,
        limit: int = Query(500, ge=1, le=2000),
    ):
        try:
            return diag.nat444_find(
                public_ip, port, when=when, limit=limit
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))


    @api.get("/nat444/lookup", dependencies=[read])
    def nat444_lookup_api(
        public_ip: str,
        port: int,
        when: Optional[str] = None,
        limit: int = Query(500, ge=1, le=2000),
    ):
        try:
            return diag.nat444_lookup(
                public_ip, port, when=when, limit=limit
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))


    @api.get("/nat444/session/{session_id}", dependencies=[read])
    def nat444_session_api(session_id: str, limit: int = Query(500, ge=1, le=2000)):
        return app_ctx.db.nat444_session(session_id, limit=limit)


    # -------------------------------------------------------------- logi
    @api.get("/log", dependencies=[read])
    def log(limit: int = 200):
        return {"lines": logger.recent(limit)}

    @api.get("/logs/meta", dependencies=[read])
    def logs_meta():
        files = []
        for path in _log_files(20):
            try:
                stat = path.stat()
            except OSError:
                continue
            files.append({"name": path.name, "size": stat.st_size,
                          "modified": time.strftime("%Y-%m-%d %H:%M:%S",
                                                    time.localtime(stat.st_mtime))})
        return {"files": files, "dir": str(resolve("log"))}

    @api.get("/logs/search", dependencies=[read])
    def logs_search(start: Optional[str] = None, end: Optional[str] = None,
                    pattern: Optional[str] = None,
                    limit: int = Query(20000, le=200000)):
        lines = _read_logs(start, end, limit=limit, pattern=pattern)
        return {"count": len(lines), "lines": lines, "truncated": len(lines) >= limit}

    @api.get("/logs/download", dependencies=[read])
    def logs_download(start: Optional[str] = None, end: Optional[str] = None,
                      pattern: Optional[str] = None, fmt: str = "log",
                      limit: int = Query(200000, le=1000000)):
        lines = _read_logs(start, end, limit=limit, pattern=pattern)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        ext = "txt" if str(fmt).lower() in ("txt", "text") else "log"
        name = "mpagr-%s.%s" % (stamp, ext)
        header = ["# MPAGR log: %s .. %s (%d linii)%s"
                  % (start or "-", end or "-", len(lines),
                     "" if not pattern else " filtr=%s" % pattern)]
        payload = ("\n".join(header + lines) + "\n").encode("utf-8")
        return StreamingResponse(io.BytesIO(payload), media_type="text/plain",
                                 headers={"Content-Disposition":
                                          'attachment; filename="%s"' % name})

    # -------------------------------------------------------------- zadania
    @api.post("/coa", dependencies=[write])
    def coa(body: CoaRequest):
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        return _job_response(app_ctx.jobs.submit("coa", body.model_dump(), wait=body.wait))

    @api.post("/disconnect", dependencies=[write])
    def disconnect(body: DisconnectRequest):
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        return _job_response(app_ctx.jobs.submit("disconnect", body.model_dump(),
                                                 wait=body.wait))

    @api.post("/poll", dependencies=[write])
    def poll(wait: bool = True):
        return _job_response(app_ctx.jobs.submit("poll", {}, wait=wait))

    @api.post("/refresh", dependencies=[write])
    def refresh(body: RefreshRequest):
        return _job_response(app_ctx.jobs.submit("refresh", body.model_dump(),
                                                 wait=body.wait))

    @api.get("/jobs", dependencies=[read])
    def jobs(limit: int = 25):
        return {"jobs": app_ctx.jobs.recent(limit)}

    @api.get("/jobs/{job_id}", dependencies=[read])
    def job(job_id: str):
        found = app_ctx.jobs.get(job_id)
        if found is None:
            raise HTTPException(status_code=404, detail="nieznany job_id")

        if found.get("kind") == "bulk_terminate":
            try:
                prefix = app_ctx.cfg.get("redis", {}).get("prefix", "mpagr")
                progress = app_ctx.r.hgetall("%s:bulk:%s" % (prefix, job_id)) or {}
            except Exception:
                progress = {}

            # Progres jest nadpisywany przez worker, więc bierzemy go z Redisa,
            # a nie z niezmiennego rekordu joba.
            found.update(progress)

            # Na wypadek braku zapisu postępu nie tracimy wyniku końcowego.
            result = found.get("result") or {}
            if result:
                found.setdefault("count", result.get("count"))
                found.setdefault("ok", result.get("ok"))
                found.setdefault("failed", result.get("failed"))

            if found.get("status") in ("done", "done_with_errors", "error"):
                result = found.get("result") or {}
                found["bulk_total"] = int(
                    progress.get("bulk_total")
                    or found.get("bulk_total")
                    or result.get("count")
                    or 0
                )
                found["bulk_done"] = int(
                    progress.get("bulk_done")
                    or found.get("bulk_done")
                    or result.get("count")
                    or 0
                )
                found["bulk_ok"] = int(
                    progress.get("bulk_ok")
                    if "bulk_ok" in progress
                    else result.get("ok", 0)
                )
                found["bulk_failed"] = int(
                    progress.get("bulk_failed")
                    if "bulk_failed" in progress
                    else result.get("failed", 0)
                )
                found["bulk_remaining"] = max(
                    0,
                    found["bulk_total"] - found["bulk_done"],
                )

        return found


    # -------------------------------------------------------------- grafana
    @api.get("/grafana/config", dependencies=[read])
    def grafana_config():
        g = cfg.get("grafana") or {}
        return {"enabled": bool(g.get("enabled", False)),
                "url": g.get("url"),
                "dashboard_uid": g.get("dashboard_uid"),
                "dashboard_slug": g.get("dashboard_slug"),
                "datasource_uid": g.get("datasource_uid"),
                "org_id": g.get("org_id", 1),
                "ranges": g.get("ranges") or ["1h", "6h", "12h", "1d", "2d", "7d"],
                "default_range": g.get("default_range") or "1d",
                "refresh": g.get("refresh") or "30s",
                "panels": g.get("panels") or []}

    @api.get("/grafana/panels", dependencies=[read])
    def grafana_panels():
        import urllib.request
        g = cfg.get("grafana") or {}
        base = (g.get("url") or "").rstrip("/")
        token = g.get("api_key") or ""
        uid = g.get("dashboard_uid") or ""
        if not (base and token and uid):
            raise HTTPException(status_code=500,
                                detail="brak grafana.url/api_key/dashboard_uid")
        req = urllib.request.Request(
            "%s/api/dashboards/uid/%s" % (base, uid),
            headers={"Authorization": "Bearer " + token,
                     "Accept": "application/json"})
        try:
            payload = json.loads(urllib.request.urlopen(req, timeout=6).read())
        except Exception as exc:
            raise HTTPException(status_code=502,
                                detail="grafana: %s: %s"
                                % (type(exc).__name__, exc))
        panels = []

        def walk(items):
            for item in (items or []):
                if item.get("type") == "row":
                    walk(item.get("panels"))
                    continue
                if item.get("type") in ("timeseries", "graph", "stat", "table"):
                    panels.append({"id": str(item.get("id")),
                                   "title": item.get("title"),
                                   "type": item.get("type")})
        walk((payload.get("dashboard") or {}).get("panels"))
        return {"dashboard": (payload.get("dashboard") or {}).get("title"),
                "uid": uid, "count": len(panels), "panels": panels}

    @api.get("/grafana/embed/{login}", dependencies=[read])
    def grafana_embed(login: str, range: str = "1d"):
        import time as _t
        from urllib.parse import quote

        g = cfg.get("grafana") or {}
        if not g.get("enabled"):
            raise HTTPException(status_code=404, detail="Grafana wylaczona")
        if not g.get("url") or not g.get("dashboard_uid"):
            raise HTTPException(status_code=500,
                                detail="brak grafana.url/dashboard_uid w config")

        base = str(g["url"]).rstrip("/")
        uid = str(g["dashboard_uid"])
        slug = str(g.get("dashboard_slug") or uid)
        ds = str(g.get("datasource_uid") or "")
        org = int(g.get("org_id") or 1)
        refresh = str(g.get("refresh") or "30s")

        ranges_map = {"1h": 3600, "6h": 6 * 3600, "12h": 12 * 3600,
                      "1d": 86400, "2d": 2 * 86400, "7d": 7 * 86400}
        picked = str(range).lower()
        if picked not in ranges_map:
            picked = str(g.get("default_range") or "1d")
            if picked not in ranges_map:
                picked = "1d"
        seconds = ranges_map[picked]

        to_ms = int(_t.time() * 1000)
        from_ms = to_ms - seconds * 1000
        user_login = str(login).strip()

        panels = []
        for panel in (g.get("panels") or []):
            pid = str(panel.get("id") or "")
            if not pid:
                continue
            iframe = ("%s/d-solo/%s/%s?orgId=%d&from=%d&to=%d&timezone=browser"
                      "&refresh=%s&var-DS=%s&var-login=%s&panelId=%s"
                      % (base, uid, slug, org, from_ms, to_ms, refresh,
                         quote(ds, safe=""), quote(user_login, safe=""),
                         quote(pid, safe="")))
            panels.append({"id": pid,
                           "title": panel.get("title") or ("panel %s" % pid),
                           "width": int(panel.get("width") or 460),
                           "height": int(panel.get("height") or 210),
                           "iframe": iframe})
        return {"enabled": True, "url": base, "range": picked,
                "login": user_login, "from_ms": from_ms, "to_ms": to_ms,
                "ranges": list(ranges_map.keys()), "panels": panels}

    # -------------------------------------------------------------- mem
    @api.get("/mem", dependencies=[read])
    def mem():
        return {"mem": Mem.multi, "blocked": Mem.blocked(), "uptime": Mem.uptime()}

    @api.post("/mem/{key}", dependencies=[Depends(require("admin"))])
    def mem_set(key: str, value: str, principal=Depends(principal_of)):
        Mem.set(key, value)
        logger.display("p1", "mem set %s=%s przez %s"
                       % (key, value, principal.label() if principal else "?"), "API")
        return {"key": key, "value": Mem.get(key), "blocked": Mem.blocked()}

    @api.exception_handler(RedisError)
    async def redis_error_handler(request: Request, exc: RedisError):
        logger.log("exception", "Redis %s: %s" % (request.url.path, exc), "API")
        return JSONResponse(
            status_code=503,
            content={
                "error": "Redis chwilowo niedostępny lub ładuje dane",
                "path": request.url.path,
                "retry": True,
            },
        )
    from .docs_web import create_docs_router
    api.include_router(create_docs_router(app_ctx))

    # --------------------------------------------------------------- metryki
    @api.get("/metrics", include_in_schema=False)
    def metrics_endpoint(request: Request):
        if not metrics_enabled(cfg):
            raise HTTPException(status_code=404, detail="metryki wylaczone")
        if not metrics_open(cfg):
            principal_of(request)
        return Response(content=render_metrics(app_ctx, cfg),
                        media_type="text/plain; version=0.0.4; charset=utf-8")

    @api.post("/telemetry/ingest", dependencies=[write])
    async def telemetry_ingest(request: Request, router: Optional[str] = None):
        store = getattr(app_ctx, "telemetry_store", None)
        if store is None:
            raise HTTPException(status_code=501, detail="telemetria nie jest aktywna")
        body = await request.body()
        peer_ip = request.client.host if request.client else None
        count = store.ingest_json(body, router_hint=router, peer_ip=peer_ip)
        return {"status": "ok", "ingested": count, "router": router}

    @api.get("/telemetry/status", dependencies=[read])
    def telemetry_status():
        srv = getattr(app_ctx, "telemetry_server", None)
        return srv.status() if srv else {"enabled": False}

    api.include_router(create_web_router(app_ctx))
    api.include_router(create_grafana_router(app_ctx, read))

    return api

def _slim_nat444(payload):
    """Wersja bez warstwy prezentacji - dla automatow (skrypty, librenms itp.)."""
    return {"public_ip": payload.get("public_ip"), "port": payload.get("port"),
            "when": payload.get("when"), "session_id": payload.get("session_id"),
            "session": payload.get("session_id"),
            "found": payload.get("found"), "count": payload.get("count"),
            "source": payload.get("source"), "rows": payload.get("rows"),
            "notes": payload.get("notes"), "error": payload.get("error")}

def _job_response(job: dict):
    if job is None:
        raise HTTPException(status_code=500, detail="nie udalo sie utworzyc zadania")
    payload = {"job_id": job.get("id"), "kind": job.get("kind"), "status": job.get("status")}
    if job.get("status") in ("done", "error"):
        payload["result"] = job.get("result") or job.get("error")
    else:
        payload["poll"] = "/jobs/%s" % job.get("id")
        payload["info"] = "zadanie w kolejce - odpytaj o wynik po job_id"
    return payload