"""Klient Redis z odpornoscia na LOADING, restarty i zerwane polaczenia.

Problem, ktory to rozwiazuje:
  * BusyLoadingError ("Redis is loading the dataset in memory") - Redis po starcie
    wczytuje RDB/AOF i odrzuca komendy. Kod traktowal to jak blad trwaly.
  * "Bad file descriptor" - RedisGuard.reconnect() tworzyl NOWY obiekt klienta,
    ale StateStore/SessionCache/ActionLog/JobManager trzymaly STARY, zamkniety.
    Kazda operacja na nim konczyla sie OSError.

Rozwiazanie: RedisProxy. Jeden obiekt wspoldzielony przez wszystkie moduly,
ktory przy kazdym wywolaniu (a) upewnia sie, ze klient istnieje i zyje,
(b) ponawia operacje po bledzie przejsciowym, (c) w razie potrzeby odtwarza
polaczenie. Pipeline jest zapamietywany i odtwarzany od poczatku, gdy padnie.

Konfiguracja (data/config.json -> "redis"):
  retries         3      prob dla zwyklych bledow (ConnectionError/TimeoutError)
  retry_backoff   0.4    odstep miedzy probami [s] (rosnie liniowo)
  loading_retries 10     prob, gdy Redis jest w stanie LOADING
  loading_wait    2.0    odstep miedzy probami w LOADING [s]
  restart_cmd     null   komenda restartu (uzywana tylko, gdy Redis nie odpowiada)
"""
from __future__ import annotations

import time
from typing import Any, Callable

import redis


# Bledy, po ktorych warto ponowic operacje.
RETRYABLE = (
    redis.exceptions.ConnectionError,
    redis.exceptions.TimeoutError,
    redis.exceptions.BusyLoadingError,
    OSError,                       # w tym Errno 9: Bad file descriptor
)

# Komendy blokujace - nie ponawiamy ich, bo maja wlasny timeout.
BLOCKING = ("blpop", "brpop", "blmove", "brpoplpush", "blmpop")


def make_client(cfg: dict, logger=None):
    """Tworzy nowe polaczenie do Redisa. Rzuca, gdy sie nie da."""
    cfg = cfg or {}
    client = redis.Redis(
        host=cfg.get("host", "127.0.0.1"),
        port=int(cfg.get("port", 6379)),
        db=int(cfg.get("db", 0)),
        password=cfg.get("password") or None,
        socket_timeout=float(cfg.get("socket_timeout", 5)),
        socket_connect_timeout=float(cfg.get("socket_connect_timeout", 5)),
        socket_keepalive=True,
        health_check_interval=int(cfg.get("health_check_interval", 30)),
        retry_on_timeout=True,
        decode_responses=True,
    )
    client.ping()
    return client


# ------------------------------------------------------------------ pipeline
class _PipelineProxy:
    """Pipeline, ktory da sie odtworzyc od zera po bledzie przejsciowym."""

    def __init__(self, owner: "RedisProxy"):
        self._owner = owner
        self._ops: list[tuple[str, tuple, dict]] = []

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)

        def register(*args, **kwargs):
            self._ops.append((name, args, kwargs))
            return self

        return register

    def _run(self, client):
        pipe = client.pipeline()
        for name, args, kwargs in self._ops:
            getattr(pipe, name)(*args, **kwargs)
        return pipe.execute()

    def execute(self, *args, **kwargs):
        return self._owner._with_retry(lambda client: self._run(client), "pipeline")

    def reset(self):
        self._ops = []


# ------------------------------------------------------------------ proxy
class RedisProxy:
    """Udaje redis.Redis; podmienia polaczenie pod spodem i ponawia operacje."""

    def __init__(self, factory: Callable[[], Any], logger=None,
                 retries: int = 3, retry_backoff: float = 0.4,
                 loading_retries: int = 10, loading_wait: float = 2.0):
        self._factory = factory
        self._logger = logger
        self._client = None
        self.retries = max(1, int(retries))
        self.retry_backoff = max(0.0, float(retry_backoff))
        self.loading_retries = max(1, int(loading_retries))
        self.loading_wait = max(0.05, float(loading_wait))

    # -------------------------------------------------------------- klient
    def _log(self, level: str, text: str) -> None:
        if self._logger is not None:
            self._logger.display(level, text, "REDIS")

    def _drop(self) -> None:
        client, self._client = self._client, None
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    def _connect(self):
        self._drop()
        try:
            self._client = self._factory()
            return self._client
        except Exception as exc:
            self._client = None
            self._log("err", "brak polaczenia: %s" % exc)
            raise

    def ensure(self):
        if self._client is None:
            self._connect()
        return self._client

    def close(self):
        self._drop()

    def raw(self):
        """Bezposredni klient (np. do testow). Rzuca, gdy brak polaczenia."""
        return self.ensure()

    # -------------------------------------------------------------- retry
    def _with_retry(self, func: Callable[[Any], Any], label: str):
        attempt = 0
        while True:
            attempt += 1
            try:
                return func(self.ensure())
            except RETRYABLE as exc:
                loading = isinstance(exc, redis.exceptions.BusyLoadingError)
                limit = self.loading_retries if loading else self.retries
                if attempt >= limit:
                    self._log("err", "%s: %s (po %d probach)" % (label, exc, attempt))
                    raise
                wait = self.loading_wait if loading else self.retry_backoff * attempt
                self._log("e3", "%s: %s - ponawiam (%d/%d) za %.1fs"
                          % (label, exc, attempt, limit, wait))
                time.sleep(wait)
                # LOADING: serwer zyje, nie ma sensu zrywac polaczenia
                if not loading:
                    self._drop()

    # -------------------------------------------------------------- atrybuty
    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)

        if name in ("pipeline", "transaction"):
            def make_pipeline(*args, **kwargs):
                return _PipelineProxy(self)
            return make_pipeline

        value = getattr(self.ensure(), name)
        if not callable(value):
            return value

        if name in BLOCKING:
            def blocking(*args, **kwargs):
                return getattr(self.ensure(), name)(*args, **kwargs)
            return blocking

        def wrapper(*args, **kwargs):
            return self._with_retry(lambda client: getattr(client, name)(*args, **kwargs),
                                    name)

        return wrapper

    def __repr__(self) -> str:
        return "<RedisProxy %s>" % ("connected" if self._client is not None else "lazy")


# ------------------------------------------------------------------ guard
class RedisGuard:
    """Pilnuje zycia Redisa - odpowiednik starego agr.check_redis_server().

    client() zwraca JEDEN wspolny RedisProxy dla calego procesu; reconnect
    podmienia polaczenie takze we wszystkich modulach, ktore go uzywaja.
    """

    def __init__(self, config: dict, logger=None):
        self.cfg = (config or {}).get("redis", {}) or {}
        self.logger = logger
        self.failures = 0
        self._proxy: RedisProxy | None = None

    def _log(self, level: str, text: str) -> None:
        if self.logger is not None:
            self.logger.display(level, text, "REDIS MAIN")

    # -------------------------------------------------------------- proxy
    def client(self) -> RedisProxy:
        if self._proxy is None:
            self._proxy = RedisProxy(
                lambda: make_client(self.cfg, self.logger),
                self.logger,
                retries=int(self.cfg.get("retries", 3)),
                retry_backoff=float(self.cfg.get("retry_backoff", 0.4)),
                loading_retries=int(self.cfg.get("loading_retries", 10)),
                loading_wait=float(self.cfg.get("loading_wait", 2.0)),
            )
        return self._proxy

    def reconnect(self):
        """Wymusza nowe polaczenie (stare jest zamykane)."""
        proxy = self.client()
        proxy._connect()
        return proxy

    # -------------------------------------------------------------- zdrowie
    def is_available(self) -> bool:
        """True takze w stanie LOADING - serwer zyje, tylko jeszcze nie sluzy."""
        try:
            self.client()._with_retry(lambda client: client.ping(), "ping")
            return True
        except redis.exceptions.BusyLoadingError:
            return True
        except RETRYABLE:
            return False
        except Exception:
            return False

    def check(self, sleep_time: float = 2.0) -> bool:
        """Blokuje do skutku; restartuje Redis tylko, gdy ten nie odpowiada."""
        while not self.is_available():
            self.failures += 1
            self._log("err", "Redis connection problem (#%d)" % self.failures)
            if self.failures > 2 and self.cfg.get("restart_cmd"):
                self._log("1", str(self.cfg["restart_cmd"]))
                try:
                    import subprocess
                    subprocess.call(self.cfg["restart_cmd"], shell=True)
                except Exception as exc:
                    self._log("err", "restart: %s" % exc)
                self.failures = 0
                time.sleep(5)
            try:
                self.reconnect()
                return True
            except Exception:
                time.sleep(sleep_time)
        self.failures = 0
        return True

    def health(self) -> dict:
        return {"available": self.is_available(),
                "failures": self.failures,
                "loading_retries": self.cfg.get("loading_retries", 10)}