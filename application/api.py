"""API HTTP (FastAPI): cache sesji + kolejka zadań (COA/Disconnect/poll)."""
from __future__ import annotations

from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from .mem import Mem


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


def create_app(app_ctx) -> FastAPI:
    api = FastAPI(title="MPAGR API", version=app_ctx.status()["version"],
                  description="Zarzadzanie sesjami PPPoE na AGR MULTIPLAY")
    logger = app_ctx.logger
    cache = app_ctx.cache

    def auth(x_api_key: Optional[str] = Header(None, alias="X-API-Key")):
        token = (app_ctx.cfg.get("api", {}) or {}).get("token")
        if token and x_api_key != token:
            raise HTTPException(status_code=401, detail="invalid API key")

    # ------------------------------------------------------------------ odczyt
    @api.get("/health", dependencies=[Depends(auth)])
    def health():
        return app_ctx.status()

    @api.get("/routers", dependencies=[Depends(auth)])
    def routers():
        return app_ctx.routers.status()

    @api.get("/sessions", dependencies=[Depends(auth)])
    def sessions(router: Optional[str] = None, login: Optional[str] = None,
                 ip: Optional[str] = None, limit: int = Query(100, le=5000)):
        if ip:
            session = cache.get(ip)
            return {"count": 1 if session else 0, "sessions": [session] if session else []}
        if login:
            found = cache.by_login(login)
            return {"count": len(found), "sessions": found}
        items = list(cache.all().values())
        if router:
            items = [s for s in items if str(s.get("router")) == router]
        items.sort(key=lambda s: s.get("pppoe_ip") or "")
        return {"count": len(items), "age": cache.age(),
                "meta": cache.meta(), "sessions": items[:limit]}

    @api.get("/sessions/{ip}", dependencies=[Depends(auth)])
    def session(ip: str):
        result = cache.get(ip)
        if result is None:
            raise HTTPException(status_code=404, detail="brak sesji w cache")
        return result

    @api.get("/diff", dependencies=[Depends(auth)])
    def last_diff():
        data = app_ctx.state.get_json("last_diff")
        if data is None:
            raise HTTPException(status_code=404, detail="brak wyniku porównania")
        return data

    @api.get("/actions", dependencies=[Depends(auth)])
    def actions(limit: int = 50):
        return {"count": limit, "actions": app_ctx.action_log.last(limit)}

    # ------------------------------------------------------------------ zadania
    @api.post("/coa", dependencies=[Depends(auth)])
    def coa(body: CoaRequest):
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        job = app_ctx.jobs.submit("coa", body.model_dump(), wait=body.wait)
        return _job_response(job)

    @api.post("/disconnect", dependencies=[Depends(auth)])
    def disconnect(body: DisconnectRequest):
        if not body.login and not body.ip:
            raise HTTPException(status_code=422, detail="podaj login albo ip")
        job = app_ctx.jobs.submit("disconnect", body.model_dump(), wait=body.wait)
        return _job_response(job)

    @api.post("/poll", dependencies=[Depends(auth)])
    def poll(wait: bool = True):
        job = app_ctx.jobs.submit("poll", {}, wait=wait)
        return _job_response(job)

    @api.post("/refresh", dependencies=[Depends(auth)])
    def refresh(body: RefreshRequest):
        job = app_ctx.jobs.submit("refresh", body.model_dump(), wait=body.wait)
        return _job_response(job)

    @api.get("/jobs", dependencies=[Depends(auth)])
    def jobs(limit: int = 25):
        return {"jobs": app_ctx.jobs.recent(limit)}

    @api.get("/jobs/{job_id}", dependencies=[Depends(auth)])
    def job(job_id: str):
        found = app_ctx.jobs.get(job_id)
        if found is None:
            raise HTTPException(status_code=404, detail="nieznany job_id")
        return found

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

    @api.get("/", include_in_schema=False)
    def root():
        return {"service": "mpagr", "version": api.version, "docs": "/docs"}

    return api


def _job_response(job: dict):
    if job is None:
        raise HTTPException(status_code=500, detail="nie udało się utworzyć zadania")
    payload = {
        "job_id": job.get("id"),
        "kind": job.get("kind"),
        "status": job.get("status"),
    }
    if job.get("status") in ("done", "error"):
        payload["result"] = job.get("result") or job.get("error")
    else:
        payload["poll"] = f"/jobs/{job.get('id')}"
        payload["info"] = "zadanie w kolejce - odpytaj o wynik po job_id"
    return payload