"""Kolejka zadań (redis) + hashid + wyniki do odpytania przez API."""
from __future__ import annotations

import json
import os
import secrets
import threading
import time


from .logger import Logger

STATUSES = ("queued", "running", "done", "error")


class JobManager:
    def __init__(self, client, logger=None, prefix="mpagr", ttl=3600):
        self.r = client
        self.logger = logger or Logger()
        self.prefix = prefix
        self.ttl = int(ttl)
        self.queue = f"{prefix}:queue:jobs"
        self.recent_key = f"{prefix}:jobs"
        self.handlers = {}
        self._stop = threading.Event()

    # ------------------------------------------------------------------ API
    def register(self, kind, handler):
        self.handlers[kind] = handler
        return self

    def _key(self, job_id):
        return f"{self.prefix}:job:{job_id}"

    @staticmethod
    def new_id(kind="job"):
        return f"{kind[:3]}{int(time.time()):x}{secrets.token_hex(3)}"

    def submit(self, kind: str, payload: dict | None = None, wait: bool = False):
        if kind not in self.handlers:
            raise ValueError(f"nieznany typ zadania: {kind}")
        job_id = self.new_id(kind)
        record = {
            "id": job_id,
            "kind": kind,
            "payload": json.dumps(payload or {}, default=str),
            "status": "queued",
            "created": time.time(),
            "updated": time.time(),
        }
        self.r.hset(self._key(job_id), mapping=record)
        self.r.expire(self._key(job_id), self.ttl)
        self.r.lpush(self.recent_key, job_id)
        self.r.ltrim(self.recent_key, 0, 199)
        if wait:
            self._run(job_id)
        else:
            self.r.rpush(self.queue, job_id)
            self.logger.display("2v", f"kolejka: {kind} {job_id}", "JOBS")
        return self.get(job_id)

    def get(self, job_id):
        raw = self.r.hgetall(self._key(job_id))
        if not raw:
            return None
        raw["payload"] = json.loads(raw.get("payload") or "{}")
        if raw.get("result"):
            try:
                raw["result"] = json.loads(raw["result"])
            except json.JSONDecodeError:
                pass
        if raw.get("created"):
            raw["created"] = float(raw["created"])
        if raw.get("updated"):
            raw["updated"] = float(raw["updated"])
        return raw

    def recent(self, limit=25):
        ids = self.r.lrange(self.recent_key, 0, int(limit) - 1) or []
        return [job for job in (self.get(i) for i in ids) if job]

    def size(self):
        return int(self.r.llen(self.queue))

    def stats(self):
        return {"queue": self.size(), "kinds": sorted(self.handlers)}

    # ------------------------------------------------------------------ wykonanie
    def _update(self, job_id, **fields):
        self.r.hset(self._key(job_id), mapping={k: str(v) for k, v in fields.items()})
        self.r.expire(self._key(job_id), self.ttl)

    def _run(self, job_id):
        job = self.get(job_id)
        if not job or job.get("status") not in ("queued",):
            return
        self._update(job_id, status="running", updated=time.time(), worker=os.getpid())
        started = time.time()
        try:
            handler = self.handlers.get(job["kind"])
            if handler is None:
                raise ValueError(f"brak handlera dla {job['kind']}")

            payload = dict(job.get("payload") or {})
            payload["_job_id"] = job_id
            result = handler(payload)

            status = "done"
            if isinstance(result, dict) and result.get("status") == "error":
                status = "error"
            elif isinstance(result, dict) and result.get("failed"):
                status = "done_with_errors"

            self._update(
                job_id,
                status=status,
                result=json.dumps(result, default=str),
                updated=time.time(),
                duration_ms=int((time.time() - started) * 1000),
            )
        except Exception as exc:
            self.logger.log("exception", f"job {job_id}: {exc}", "JOBS")
            self._update(job_id, status="error", error=str(exc), updated=time.time())

    def worker(self):
        self.logger.display("1v", f"worker start (queue={self.queue})", "JOBS")
        while not self._stop.is_set():
            try:
                item = self.r.blpop(self.queue, timeout=2)
            except Exception as exc:
                self.logger.log("exception", f"kolejka: {exc}", "JOBS")
                time.sleep(2)
                continue
            if not item:
                continue
            job_id = item[1]
            try:
                self._run(job_id)
            except Exception as exc:
                self.logger.log("exception", f"job {job_id}: {exc}", "JOBS")

    def stop(self):
        self._stop.set()