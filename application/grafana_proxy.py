"""Proxy same-origin do Grafany (bez TLS przegladarki -> Grafana).

Przegladarka widzi tylko https://<konsola>:8088/grafana/... , a MPAGR
laczy sie do Grafany po HTTPS po stronie serwera (opcjonalnie bez weryfikacji
certu - wewnetrzny self-signed).
"""
from __future__ import annotations

import base64
import ssl
import urllib.error
import urllib.request

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailers", "transfer-encoding", "upgrade", "content-length",
       "content-encoding", "set-cookie", "host"}


def _config(ctx):
    return ((getattr(ctx, "cfg", {}) or {}).get("grafana") or {})


def create_grafana_router(ctx, read_dependency):
    cfg = _config(ctx)
    public = str(cfg.get("public_path") or "/grafana").rstrip("/")
    upstream = str(cfg.get("upstream") or "").rstrip("/")
    subpath = str(cfg.get("upstream_subpath", public)).rstrip("/")
    timeout = float(cfg.get("timeout", 15))
    verify = bool(cfg.get("tls_verify", False))
    ca_file = cfg.get("ca_file") or None
    auth_cfg = cfg.get("auth") or {}
    mode = str(auth_cfg.get("mode") or "none").lower()

    if verify:
        context = (ssl.create_default_context(cafile=ca_file) if ca_file
                   else ssl.create_default_context())
    else:
        context = ssl._create_unverified_context()

    router = APIRouter(prefix=public)

    def _auth_header():
        if mode == "basic" and auth_cfg.get("username"):
            raw = ("%s:%s" % (auth_cfg["username"], auth_cfg.get("password") or "")).encode()
            return "Basic " + base64.b64encode(raw).decode()
        if mode in ("bearer", "token") and auth_cfg.get("token"):
            return "Bearer " + str(auth_cfg["token"])
        return None

    async def _fetch(method, url, headers, body):
        def _run():
            request = urllib.request.Request(url, data=body, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=timeout, context=context) as resp:
                    return resp.status, dict(resp.headers), resp.read()
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers or {}), exc.read() or b""
            except Exception as exc:                       # noqa: BLE001
                return 599, {"Content-Type": "text/plain; charset=utf-8"}, str(exc).encode()

        return await run_in_threadpool(_run)

    async def _proxy(request: Request, path: str):
        if not cfg.get("enabled", False) or not upstream:
            return JSONResponse({"error": "grafana proxy wylaczony"}, status_code=503)
        if ".." in path:
            return JSONResponse({"error": "niedozwolona sciezka"}, status_code=400)

        url = upstream + subpath + ("/" + path if path else "/")
        if request.url.query:
            url += "?" + request.url.query

        headers = {}
        for key, value in request.headers.items():
            lowered = key.lower()
            if lowered in HOP or lowered in ("cookie", "authorization", "accept-encoding"):
                continue
            headers[key] = value
        headers["Accept-Encoding"] = "identity"
        auth = _auth_header()
        if auth:
            headers["Authorization"] = auth

        body = None
        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()

        status, up_headers, payload = await _fetch(request.method, url, headers, body)

        out = {}
        for key, value in up_headers.items():
            lowered = key.lower()
            if lowered in HOP:
                continue
            if lowered == "location" and value.startswith(upstream):
                value = public + value[len(upstream):]
            out[key] = value
        if "Content-Type" not in out and "content-type" not in out:
            out["Content-Type"] = "application/octet-stream"
        return Response(content=payload, status_code=status, headers=out)

    @router.api_route("/", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                      dependencies=[read_dependency], include_in_schema=False)
    async def _root(request: Request):
        return await _proxy(request, "")

    @router.api_route("/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                      dependencies=[read_dependency], include_in_schema=False)
    async def _any(request: Request, path: str):
        return await _proxy(request, path)

    return router