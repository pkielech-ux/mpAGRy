"""API HTTP MPAGR: cache sesji, diagnostyka (te same dane co shell), kolejka zadań."""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from .mem import Mem
from .web import create_web_router


class CoaRequest(BaseModel):
    login: Optional[str] = None
    ip: Optional[str] = None
    down: Optional[int] = Field(None, description="download [kbps]")
    up: Optional[int] = Field(None, description="upload [kbps]")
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
    queue: bool = False
    match: str
    router: Optional[str] = None
    method: str = "radius"          # radius | router
    force: bool = False
    dry_run: Optional[bool] = None


def create_app(app_ctx) -> FastAPI:
    api = FastAPI(title="MPAGR API", version=app_ctx.status()["version"],
                  description="Sesje PPPoE + diagnostyka AGR MULTIPLAY")
    logger = app_ctx.logger
    cache = app_ctx.cache
    diag = app_ctx.diag

    def auth(x_api_key: Optional[str] = Header(None, alias="X-API-Key")):
        token = (app_ctx.cfg.get("api", {}) or {}).get("token")
        if token and x_api_key != token:
            raise HTTPException(status_code=401, detail="invalid API key")

    # ------------------------------------------------------------------ status
    @api.get("/health", dependencies=[Depends(auth)])
    def health():
        return app_ctx.status()

    @api.get("/routers", dependencies=[Depends(auth)])
    def routers():
        return app_ctx.routers.status()

    # ------------------------------------------------------------------ sesje
    @api.get("/sessions", dependencies=[Depends(auth)])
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

    @api.get("/sessions/{ip}", dependencies=[Depends(auth)])
    def session(ip: str, include_raw: bool = True):
        result = cache.get(ip)
        if result is None:
            raise HTTPException(status_code=404, detail="brak sesji w cache")
        if not include_raw:
            result = {**result, "raw": {}}
        return result

    @api.get("/diff", dependencies=[Depends(auth)])
    def last_diff():
        data = app_ctx.state.get_json("last_diff")
        if data is None:
            raise HTTPException(status_code=404, detail="brak wyniku porównania")
        return data

    @api.get("/actions/{action_id}", dependencies=[Depends(auth)])
    def action_detail(action_id: str):
        found = app_ctx.action_log.get(action_id)
        if found is None:
            raise HTTPException(status_code=404, detail=f"nie znaleziono akcji {action_id}")
        found["time"] = __import__("time").strftime("%Y-%m-%d %H:%M:%S",
                                                    __import__("time").localtime(found.get("ts") or 0))
        return found

    @api.get("/config/routers", dependencies=[Depends(auth)])
    def config_routers():
        return {"routers": diag.routers()}

    @api.get("/actions", dependencies=[Depends(auth)])
    def actions(limit: int = 50):
        return {"count": limit, "actions": app_ctx.action_log.last(limit)}

    # ------------------------------------------------------------------ diagnostyka (shell == web == api)
    @api.get("/diag/stats", dependencies=[Depends(auth)])
    def diag_stats():
        return diag.stats()

    @api.get("/diag/sessions", dependencies=[Depends(auth)])
    def diag_sessions(field: str = "login", match: str = "", router: Optional[str] = None,
                      limit: int = Query(200, le=5000)):
        if len(match) < 2 and not match.isdigit():
            raise HTTPException(status_code=422, detail="fraza za krótka (min. 2 znaki)")
        return diag.show(field, match, router, limit=limit)

    @api.get("/diag/client/{ident}", dependencies=[Depends(auth)])
    def diag_client(ident: str, days: Optional[int] = None, include_raw: bool = False,
                    history: Optional[int] = None):
        return diag.client(ident, days=days, include_raw=include_raw, history=history)

    @api.get("/diag/history/{ident}", dependencies=[Depends(auth)])
    def diag_history(ident: str, limit: int = 25):
        return diag.history(ident, limit=limit)

    @api.post("/diag/terminate", dependencies=[Depends(auth)])
    def diag_terminate(body: TerminateRequest):
        if body.queue:
            return _job_response(app_ctx.jobs.submit("terminate", {
                "field": body.field, "match": body.match, "router": body.router,
                "method": body.method, "force": body.force,
                "dry_run": body.dry_run, "reason": "api"}))
        try:
            return diag.terminate(body.field, body.match, body.router, method=body.method,
                                  force=body.force, dry_run=body.dry_run, reason="api")
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))

    # ------------------------------------------------------------------ NAT444
    @api.get("/nat444", dependencies=[Depends(auth)])
    def nat444(ip: str, days: Optional[int] = None, limit: int = Query(200, le=1000),
               active_only: bool = False):
        return diag.nat444(ip, days=days, limit=limit, active_only=active_only)

    # ------------------------------------------------------------------ zadania
    @api.post("/coa", dependencies=[Depends(auth)])
    def coa(body: CoaRequest):
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        return _job_response(app_ctx.jobs.submit("coa", body.model_dump(), wait=body.wait))

    @api.post("/disconnect", dependencies=[Depends(auth)])
    def disconnect(body: DisconnectRequest):
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        return _job_response(app_ctx.jobs.submit("disconnect", body.model_dump(), wait=body.wait))

    @api.post("/poll", dependencies=[Depends(auth)])
    def poll(wait: bool = True):
        return _job_response(app_ctx.jobs.submit("poll", {}, wait=wait))

    @api.post("/refresh", dependencies=[Depends(auth)])
    def refresh(body: RefreshRequest):
        return _job_response(app_ctx.jobs.submit("refresh", body.model_dump(), wait=body.wait))

    @api.get("/jobs", dependencies=[Depends(auth)])
    def jobs(limit: int = 25):
        return {"jobs": app_ctx.jobs.recent(limit)}

    @api.get("/jobs/{job_id}", dependencies=[Depends(auth)])
    def job(job_id: str):
        found = app_ctx.jobs.get(job_id)
        if found is None:
            raise HTTPException(status_code=404, detail="nieznany job_id")
        return found

    # ------------------------------------------------------------------ mem / log
    @api.get("/mem", dependencies=[Depends(auth)])
    def mem():
        return {"mem": Mem.multi, "blocked": Mem.blocked(), "uptime": Mem.uptime()}

    @api.post("/mem/{key}", dependencies=[Depends(auth)])
    def mem_set(key: str, value: str):
        Mem.set(key, value)
        logger.display("p1", f"mem set {key}={value}", "API")
        return {"key": key, "value": Mem.get(key), "blocked": Mem.blocked()}

    @api.get("/log", dependencies=[Depends(auth)])
    def log(limit: int = 200):
        return {"lines": logger.recent(limit)}

    @api.get("/diag/action/{action_id}", dependencies=[Depends(auth)])
    def diag_action(action_id: str):
        return diag.action(action_id)

    # ------------------------------------------------------------------ web console
    @api.get("/diag/timeline/{ident}", dependencies=[Depends(auth)])
    def diag_timeline(ident: str, days: Optional[int] = None):
        return diag.timeline(ident, days=days)

    api.include_router(create_web_router(app_ctx))
    return api


def _job_response(job: dict):
    if job is None:
        raise HTTPException(status_code=500, detail="nie udało się utworzyć zadania")
    payload = {"job_id": job.get("id"), "kind": job.get("kind"), "status": job.get("status")}
    if job.get("status") in ("done", "error"):
        payload["result"] = job.get("result") or job.get("error")
    else:
        payload["poll"] = f"/jobs/{job.get('id')}"
        payload["info"] = "zadanie w kolejce - odpytaj o wynik po job_id"
    return payload