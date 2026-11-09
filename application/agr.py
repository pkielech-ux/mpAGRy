"""MPAGR - spina wszystko: config, redis, cache, routery, DB, RADIUS, jobs, API."""
from __future__ import annotations

import os
import threading
import time

from .actions import ActionExecutor
from .api import create_app
from .client import ClientPPPoE
from .compare import Action, Comparator
from .config import ConfigLoader
from .db import DB
from .auth import AuthManager
from .diagnostics import Diagnostics
from .jobs import JobManager
from .logger import Logger
from .mem import Mem
from .paths import CACHE, ensure_dirs
from .pppoe import PPP
from .radius import RadiusControl
from .redis_server import RedisGuard
from .router import RouterPool
from .cache import ActionLog, HistoryStore, SessionCache, StateStore
import time

VERSION = "2.0.0"


class MPAGR:
    def __init__(self, config_path=None):
        ensure_dirs()
        self.loader = ConfigLoader(config_path)
        self.cfg = self.loader.getConfig()
        self.logger = Logger(self.cfg)
        self.auth = AuthManager(self.cfg, self.logger)   # fix_v9

        self.logger.display("p0", f"MPAGR {VERSION} start (pid {os.getpid()})", "MAIN")

        self.redis_guard = RedisGuard(self.cfg, self.logger)
        self.r = self.redis_guard.client()  # RedisProxy
        prefix = self.cfg.get("redis", {}).get("prefix", "mpagr")
        self.state = StateStore(self.r, prefix)
        self.cache = SessionCache(self.r, prefix)
        self.action_log = ActionLog(self.r, prefix)
        self.logger.attach_redis(self.r, f"{prefix}:log")

        Mem.bind(self.cfg, self.state)

        self.db = DB(self.cfg, self.logger)
        self.routers = RouterPool(self.cfg, self.logger)
        self.comparator = Comparator(self.cfg, self.logger)

        hist_cfg = ((self.cfg.get("pppoe") or {}).get("history") or {})
        self.history = HistoryStore(self.r, prefix=prefix,
                                    ttl_days=int(hist_cfg.get("days", 7)),
                                    max_samples=int(hist_cfg.get("max_samples", 5000)),
                                    heartbeat=int(hist_cfg.get("heartbeat", 300)),
                                    enabled=bool(hist_cfg.get("enabled", True)))

        self.radius = RadiusControl(self.cfg, self.logger, self.db, state=self.state,
                                    nas_resolver=self._nas_for_router)
        self.executor = ActionExecutor(
            config=self.cfg,
            logger=self.logger,
            radius=self.radius,
            state=self.state,
            action_log=self.action_log,
            routers=self.routers,
            cache=self.cache,
        )

        self.ppp = PPP(self.cfg, self.logger, self.routers, self.db, self.cache,
                       self.comparator, self.executor, self.state, history=self.history)

        self.jobs = JobManager(self.r, self.logger, prefix=prefix)
        self.jobs.register("coa", self._job_coa)
        self.jobs.register("disconnect", self._job_disconnect)
        self.jobs.register("poll", self._job_poll)
        self.jobs.register("refresh", self._job_refresh)



        self.diag = Diagnostics(self, self.logger)
        self.jobs.register("terminate", self._job_terminate)
        self.jobs.register("bulk_terminate", self._job_bulk_terminate)

        self._threads = {}
        self._lock_fh = None
        self._api_server = None

    def _nas_for_router(self, router_name):
        """Adres docelowy CoA/DM z config.json (nie używa adresu SSH router.host)."""
        router = self.routers.get(router_name)
        if router is not None:
            nas = getattr(router, "radius_nas", None)
            if nas not in (None, ""):
                return str(nas).strip()
        return None
    # ------------------------------------------------------------------ lock
    def acquire_lock(self, name="mpagr") -> bool:
        import fcntl
        path = CACHE / f"{name}.lock"
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_fh = open(path, "w")
        try:
            fcntl.flock(self._lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.logger.display("err", f"inny proces MPAGR już działa ({path})", "MAIN")
            return False
        self._lock_fh.write(str(os.getpid()))
        self._lock_fh.flush()
        self.state.set(f"{name}:pid", os.getpid(), ttl=int(self.cfg.get("sleep_time", 90)) * 4)
        return True

    def release_lock(self):
        try:
            if self._lock_fh:
                self._lock_fh.close()
        except Exception:
            pass
        self._lock_fh = None

    def check_redis_server(self):
        return self.redis_guard.check()

    # ------------------------------------------------------------------ job handlery
    def resolve_client(self, payload: dict):
        ip = payload.get("ip")
        login = payload.get("login") or payload.get("username")
        if ip:
            return self.cache.get(ip)
        if login:
            found = self.cache.by_login(login)
            if len(found) > 1:
                self.logger.display("e1", f"{login}: {len(found)} sesji - biorę pierwszą", "JOBS")
            return found[0] if found else None
        return None

    def _nas_for_router(self, router_name):
        """Adres docelowy CoA/DM z config.json (nie używa adresu SSH router.host)."""
        router = self.routers.get(router_name)
        if router is not None:
            nas = getattr(router, "radius_nas", None)
            if nas not in (None, ""):
                return str(nas).strip()
        return None

    def _job_coa(self, payload):
        client = self.resolve_client(payload)
        if client is None:
            raise ValueError("nie znaleziono sesji (cache) dla podanego ip/login")
        down = payload.get("down")
        up = payload.get("up")
        if down is None or up is None:
            try:
                band_down, band_up = (int(x) for x in str(client.get("band")).split("/")[:2])
            except (TypeError, ValueError):
                raise ValueError("brak prędkości w payloadzie i w cache")
            down = band_down if down is None else down
            up = band_up if up is None else up
        action = Action(
            "coa",
            client.get("username"),
            client.get("pppoe_ip"),
            client.get("router"),
            "api",
            down=int(down),
            up=int(up),
            session_id=client.get("session_id"),
        )
        return self.executor.execute(action, force=True)

    def _job_disconnect(self, payload):
        client = self.resolve_client(payload)
        if client is None:
            raise ValueError("nie znaleziono sesji (cache) dla podanego ip/login")
        action = Action(
            "disconnect",
            client.get("username"),
            client.get("pppoe_ip"),
            client.get("router"),
            payload.get("reason") or "api",
            session_id=client.get("session_id"),
        )
        return self.executor.execute(action, force=True)


    def _job_poll(self, payload):
        return self.ppp.poll_once()

    def _job_refresh(self, payload):
        only = payload.get("routers")
        actual, failed = self.routers.collect(ClientPPPoE, self.ppp.ip6_network, only=only)
        self.cache.put_many(actual, meta={"failed_routers": failed, "refresh": True})
        return {"status": "ok", "sessions": len(actual), "failed_routers": failed}

    def _job_terminate(self, payload):
        return self.diag.terminate(
            payload.get("field", "login"),
            payload.get("match"),
            payload.get("router"),
            method=payload.get("method", "auto"),
            force=bool(payload.get("force")),
            dry_run=payload.get("dry_run"),
            reason=payload.get("reason") or "api",
        )

    def _job_bulk_terminate(self, payload):
        """Jeden job = cała paczka. Wykonuje loginy sekwencyjnie."""
        logins = [
            str(value).strip()
            for value in (payload.get("logins") or [])
            if str(value).strip()
        ]
        if not logins:
            raise ValueError("brak loginów do rozłączenia")

        progress = payload.get("_bulk") or {}
        results = []

        for index, login in enumerate(logins, start=1):
            progress.update({
                "current": login,
                "current_index": index,
            })
            self._bulk_progress(progress, status="running", logins=logins,
                                results=results)

            try:
                result = self.diag.terminate(
                    "login",
                    login,
                    payload.get("router"),
                    method=payload.get("method", "auto"),
                    force=True,
                    dry_run=payload.get("dry_run"),
                    reason=payload.get("reason") or "bulk-web",
                )
            except Exception as exc:
                result = {
                    "status": "error",
                    "results": [{
                        "login": login,
                        "username": login,
                        "status": "error",
                        "error": "%s: %s" % (type(exc).__name__, exc),
                    }],
                }

            results.append({
                "login": login,
                "result": result,
            })
            self._bulk_progress(progress, status="running", logins=logins,
                                results=results)

        rows = [
            row
            for item in results
            for row in ((item.get("result") or {}).get("results") or [])
        ]
        failed = [
            row for row in rows
            if str(row.get("status") or "") not in ("ok", "reported")
        ]
        status = "error" if failed and len(failed) == len(logins) else "ok"

        progress["current"] = None
        self._bulk_progress(
            progress,
            status="done" if not failed else ("error" if status == "error" else "done_with_errors"),
            logins=logins,
            results=results,
            failed=len(failed),
        )

        return {
            "status": status,
            "count": len(results),
            "ok": len(results) - len(failed),
            "failed": len(failed),
            "method": payload.get("method", "auto"),
            "results": rows,
            "items": results,
        }

    def _bulk_progress(self, progress, status, logins, results,
                       failed=None):
        """Zapisuje postęp bulk w tym samym rekordzie joba w Redis."""
        job_id = progress.get("job_id")
        if not job_id:
            return

        total = len(logins)
        done = len(results)
        failed_count = failed if failed is not None else sum(
            1
            for item in results
            for row in ((item.get("result") or {}).get("results") or [])
            if str(row.get("status") or "") not in ("ok", "reported")
        )

        try:
            self.jobs._update(
                job_id,
                status=status,
                updated=time.time(),
                bulk_total=total,
                bulk_done=done,
                bulk_ok=done - failed_count,
                bulk_failed=failed_count,
                bulk_current=progress.get("current") or "",
                bulk_current_index=progress.get("current_index") or 0,
                bulk_remaining=max(0, total - done),
            )
        except Exception as exc:
            self.logger.display(
                "e3", "bulk progress %s: %s" % (job_id, exc), "JOBS"
            )

    def diag_refresh(self, router=None):
        """Synchroniczne odświeżenie cache (dla shell)."""
        only = [router] if router else None
        actual, failed = self.routers.collect(
            ClientPPPoE, self.ppp.ip6_network, only=only, force=True
        )
        self.cache.put_many(
            actual,
            include_raw=self.ppp.cache_raw,
            meta={"refresh": True, "failed_routers": failed},
        )

        return {"title": "refresh", "count": len(actual), "kv": [
            {"title": "refresh", "items": [["sesje", len(actual)],
                                           ["padłe routery", failed or "-"]]}],
                "tables": []}
    # ------------------------------------------------------------------ status
    def status(self):
        return {
            "version": VERSION,
            "pid": os.getpid(),
            "uptime": Mem.uptime(),
            "verbose": self.cfg.get("verbose"),
            "sleep_time": self.cfg.get("sleep_time"),
            "redis": {"available": self.redis_guard.is_available(),
                      "queue_jobs": self.jobs.size()},
            "cache": {"sessions": self.cache.count(), "age": self.cache.age(),
                      "meta": self.cache.meta()},
            "routers": self.routers.status(),
            "db": self.db.health(),
            "radius": self.radius.health(),
            "pppoe": {"last_poll": self.ppp.last_poll, "last_error": self.ppp.last_error,
                      "last_summary": self.ppp.last_summary,
                      "sources": self.ppp.sources, "interval": self.ppp.watch_interval},
            "threads": {name: th.is_alive() for name, th in self._threads.items()},
            "blocked": Mem.blocked(),
        }

    # ------------------------------------------------------------------ API
    def start_api(self):
        import uvicorn
        cfg = self.cfg.get("api", {}) or {}
        app = create_app(self)
        tls = (cfg.get("tls") or {})
        scheme = "https" if tls.get("enabled") else "http"
        config = uvicorn.Config(
            app, host=cfg.get("host", "127.0.0.1"), port=int(cfg.get("port", 8088)),
            log_level="warning",
            ssl_certfile=tls.get("certfile") if tls.get("enabled") else None,
            ssl_keyfile=tls.get("keyfile") if tls.get("enabled") else None,
        )
        self._api_server = uvicorn.Server(config)
        thread = threading.Thread(target=self._api_server.run, name="API", daemon=True)
        thread.start()
        self._threads["API"] = thread
        self.logger.display("1v", f"API {scheme}://{cfg.get('host')}:{cfg.get('port')} "
                                  f"(web: /ui, docs: /docs)", "API")
        return thread

    # ------------------------------------------------------------------ pętla główna
    def spawn(self, name, target):
        thread = threading.Thread(target=target, name=name, daemon=True)
        thread.start()
        self._threads[name] = thread
        self.logger.display("1v", f"thread {name} started", "MAIN")
        return thread

    def run(self, with_api=None):
        if not self.acquire_lock():
            return 1

        with_api = self.cfg.get("api", {}).get("enable", True) if with_api is None else with_api
        if with_api:
            self.start_api()

        self.spawn("PPPoE_WATCH", self.ppp.pppoe_watch)
        self.spawn("JOBS", self.jobs.worker)

        sleep_time = int(self.cfg.get("sleep_time", 90))
        self.logger.display("p1", f"main loop start (sleep_time={sleep_time}s)", "MAIN")

        try:
            while True:
                self.check_redis_server()
                Mem.refresh()
                try:
                    self.db.keepalive()
                except Exception:
                    pass
                self.state.set(f"{self.cfg.get('redis', {}).get('prefix', 'mpagr')}:pid",
                               os.getpid(), ttl=sleep_time * 4)

                if Mem.blocked():
                    self.logger.display("e1", "system LOCKED (mem.blocked) - czekam", "MAIN")
                elif not self._threads["PPPoE_WATCH"].is_alive():
                    self.logger.display("err", "PPPoE_WATCH nie żyje - restart", "MAIN")
                    self.ppp = self.ppp  # zachowaj referencje
                    self.spawn("PPPoE_WATCH", self.ppp.pppoe_watch)

                self.logger.display("p1", f"status: sessions={self.cache.count()} "
                                          f"age={self.cache.age()}s queue={self.jobs.size()} "
                                          f"last={self.ppp.last_summary}", "MAIN")
                self.logger.display("2v", f"mem={Mem.multi}", "MAIN")
                time.sleep(sleep_time)
        except KeyboardInterrupt:
            self.logger.display("p2", "stop (KeyboardInterrupt)", "MAIN")
        finally:
            self.shutdown()
        return 0

    def shutdown(self):
        self.ppp.stop()
        self.jobs.stop()
        self.routers.close()
        self.db.close()
        self.release_lock()
        self.logger.display("p2", "shutdown complete", "MAIN")