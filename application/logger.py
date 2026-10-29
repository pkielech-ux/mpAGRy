"""Logger MPAGR - zachowuje interfejs AGRy: display()/log(), plus przechwytywanie
strumienia dla konsoli SSH (_console / _write / attach_console).

    Log.display("p2", "OK compare LOW Level", None, "green")
    Log.display("p2", messages="ok...", color="red")
    Log.log("exception", "opis", "TARGET")
"""
from __future__ import annotations

import logging
import sys
import threading
import time
import traceback
from collections import deque
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .paths import resolve

RESET = "\033[0m"
COLORS = {
    "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m", "blue": "\033[94m",
    "magenta": "\033[95m", "cyan": "\033[96m", "white": "\033[97m", "grey": "\033[90m",
    "orange": "\033[38;5;208m",
}

LEVELS = {
    "0":  ("OK  ", "green",   False),
    "1":  ("->  ", "white",   False),
    "2":  ("-   ", "grey",    False),
    "i":  ("INF ", "blue",    False),
    "iv": ("INF ", "cyan",    True),
    "1v": ("..  ", "grey",    True),
    "2v": ("..  ", "grey",    True),
    "p0": ("### ", "magenta", False),
    "p1": ("### ", "magenta", False),
    "p2": ("### ", "green",   False),
    "p3": ("### ", "grey",    False),
    "e1": ("!!  ", "yellow",  False),
    "e2": ("!!  ", "red",     False),
    "e3": ("!!  ", "cyan",    True),
    "err": ("ERR ", "red",    False),
    "l1": (".   ", "white",   True),
    "l2": (".   ", "yellow",  True),
    "x1": ("XXX ", "red",     False),
}


class Logger:
    """Singleton - stary kod tworzy Logger() w kazdym module i oczekuje jednego."""

    _instance = None
    _instance_lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    obj = super().__new__(cls)
                    obj._initialized = False
                    cls._instance = obj
        return cls._instance

    def __init__(self, config=None):
        if getattr(self, "_initialized", False):
            if config:
                self.configure(config)
            return
        self._initialized = True
        self._lock = threading.RLock()
        self._recent = deque(maxlen=1000)
        self.verbose = False
        self.console = True
        self.colors = sys.stdout.isatty()
        self.target_width = 14
        self.redis = None
        self._redis_key = None
        self._file_logger = None
        self.log_file = None
        self._console = sys.stdout                      # v8: cel dla konsoli SSH
        self._setup_file(None)
        self.configure(config)

    # ------------------------------------------------------------------ strumien
    def attach_console(self, stream):
        """Przekierowanie konsoli (SSH) - pamietaj o detach_console()."""
        self._console = stream or sys.stdout
        return self._console

    def detach_console(self):
        self._console = sys.stdout
        return self._console

    def _write(self, text):
        stream = getattr(self, "_console", None) or sys.stdout
        try:
            stream.write(text)
            stream.flush()
        except (AttributeError, ValueError, OSError):
            try:
                sys.stdout.write(text)
                sys.stdout.flush()
            except (AttributeError, ValueError, OSError):
                pass

    # ------------------------------------------------------------------ setup
    def _setup_file(self, cfg):
        cfg = cfg or {}
        log_dir = resolve(cfg.get("dir", "log"))
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        log_file = Path(str(cfg.get("file", "mpagr.log")))
        if not log_file.is_absolute():
            log_file = log_dir / log_file

        logger = logging.getLogger("mpagr")
        logger.setLevel(getattr(logging, str(cfg.get("level", "INFO")).upper(), logging.INFO))
        logger.propagate = False
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
        try:
            handler = RotatingFileHandler(
                log_file, maxBytes=int(cfg.get("max_bytes", 10 * 1024 * 1024)),
                backupCount=int(cfg.get("backups", 5)), encoding="utf-8")
            handler.setFormatter(logging.Formatter(
                "%(asctime)s %(levelname)-7s %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
            logger.addHandler(handler)
            self._file_logger = logger
            self.log_file = log_file
        except OSError:
            self._file_logger = None
            self.log_file = None

    def configure(self, config):
        if isinstance(config, dict):
            cfg = config.get("log", {}) or {}
            self.verbose = bool(config.get("verbose", False))
        else:
            cfg = config or {}
        self.console = bool(cfg.get("console", True))
        self.colors = bool(cfg.get("colors", self.colors)) and sys.stdout.isatty()
        self.target_width = int(cfg.get("target_width", 14))
        self._recent = deque(self._recent, maxlen=int(cfg.get("keep_recent", 1000)))
        if cfg.get("dir") or cfg.get("file"):
            self._setup_file(cfg)
        return self

    def attach_redis(self, client, key="mpagr:log", limit=500):
        self.redis = client
        self._redis_key = key
        self._redis_limit = int(limit)
        return self

    # ------------------------------------------------------------------ logowanie
    def display(self, level="i", message=None, target=None, color=None, **kwargs):
        if message is None:
            message = kwargs.get("messages", kwargs.get("msg", ""))
        if target is None:
            target = kwargs.get("target")

        level = str(level).lower().strip() if level is not None else "i"
        prefix, default_color, only_verbose = LEVELS.get(level, ("[%s] " % level, None, False))
        if only_verbose and not self.verbose:
            return None

        text = str(message)
        head = "%s %s" % (time.strftime("%H:%M:%S"), prefix)
        if target:
            head += "%-*s " % (self.target_width, str(target)[:self.target_width])
        line = head + text

        with self._lock:
            self._recent.append(line)
            if self.console:
                if self.colors:
                    code = COLORS.get(color or default_color or "")
                    self._write("%s%s%s\n" % (code, line, RESET) if code else line + "\n")
                else:
                    self._write(line + "\n")
            if self._file_logger:
                self._file_logger.log(self._py_level(level),
                                      "[%s] %s" % (target, text) if target else text)
            if self.redis is not None and self._redis_key:
                try:
                    self.redis.lpush(self._redis_key, line)
                    self.redis.ltrim(self._redis_key, 0, self._redis_limit - 1)
                except Exception:
                    pass
        return line

    def log(self, kind, message, target=None, **kwargs):
        kind = str(kind).lower()
        if kind in ("exception", "error", "err"):
            tb = traceback.format_exc()
            if tb and "NoneType: None" not in tb:
                message = "%s | %s" % (message, tb.strip().splitlines()[-1])
                if self._file_logger:
                    self._file_logger.error("[%s] %s\n%s" % (target, message, tb))
            self.display("x1", message, target)
        elif kind in ("warn", "warning"):
            self.display("e1", message, target)
        elif kind in ("debug",):
            self.display("1v", message, target)
        else:
            self.display("i", message, target)

    def info(self, message, target=None):
        return self.display("i", message, target)

    def warn(self, message, target=None):
        return self.display("e1", message, target)

    def error(self, message, target=None):
        return self.display("err", message, target)

    def debug(self, message, target=None):
        return self.display("1v", message, target)

    def recent(self, limit=200):
        with self._lock:
            return list(self._recent)[-int(limit):]

    @staticmethod
    def _py_level(level: str) -> int:
        if level in ("x1", "err", "e2"):
            return logging.ERROR
        if level in ("e1", "e3"):
            return logging.WARNING
        if level.endswith("v"):
            return logging.DEBUG
        return logging.INFO

    @classmethod
    def _reset(cls):
        """Tylko do testow."""
        cls._instance = None


def get_logger(config=None) -> Logger:
    return Logger(config)