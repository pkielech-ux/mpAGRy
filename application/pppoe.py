"""PPPoE: pppoe_watch() - spojnosc sesji na AGRach.

 cl_actual = sesje z routerow (gNMI / SSH / telnet accel)
 cl_isas = oczekiwany stan z baz (sqlq_pppoe_*)
 diff = comparator (CoA / Disconnect / ignoruj)
"""
from __future__ import annotations

import os
import socket
import subprocess
import threading
import time
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Network
from time import strptime

from .client import ClientPPPoE
from .logger import Logger

SOURCE_METHODS = {
    "isas": "sqlq_pppoe_isas",
    "mms": "sqlq_pppoe_mms",
    "wwnet": "sqlq_pppoe_wwnet",
    "test": "sqlq_pppoe_test",
    "deny": "sqlq_pppoe_deny",
}


class PPP:
    def __init__(
        self,
        config,
        logger=None,
        routers=None,
        db=None,
        cache=None,
        comparator=None,
        executor=None,
        state=None,
        history=None,
    ):
        self.config = config or {}
        self.logger = logger or Logger()
        self.verbose = bool(self.config.get("verbose", False))
        self.routers = routers
        self.db = db
        self.cache = cache
        self.comparator = comparator
        self.executor = executor
        self.history = history
        self.state = state

        cfg = self.config.get("pppoe", {}) or {}
        self.source = cfg.get("source", "router")
        self.sources = list(cfg.get("sources", list(SOURCE_METHODS)))
        self.min_uptime = int(cfg.get("min_uptime", 300))
        self.accel = cfg.get("accel", {}) or {}

        interval = cfg.get("watch_interval") or max(
            10,
            int(self.config.get("sleep_time", 90)) / 4,
        )
        self.watch_interval = int(interval)
        self.last_poll = 0.0
        self.last_error = None
        self.last_summary = None
        self.cache_raw = bool(cfg.get("cache_raw", True))

        diag = cfg.get("diagnostics", {}) or {}
        self.offline_log = str(
            diag.get("offline_log", "debug")
        ).lower()

        self._stop = threading.Event()
        self._prev = {}

    def initialize(self):
        self.logger.display(
            "1v",
            "PPPoE thread initialize",
            "PPPoE",
        )

    @staticmethod
    def ip6_network(ip6net):
        from .client import norm_prefix
        return norm_prefix(ip6net)

    @staticmethod
    def date_string_to_seconds(data):
        parts = str(data).split(".")
        try:
            days, hours = parts[0], parts[1]
        except (IndexError, ValueError):
            days, hours = 0, parts[0]

        parsed = strptime(hours, "%H:%M:%S")
        return (
            int(timedelta(
                hours=parsed.tm_hour,
                minutes=parsed.tm_min,
                seconds=parsed.tm_sec,
            ).total_seconds())
            + int(days) * 86400
        )

    @staticmethod
    def is_open(ip, port, timeout=5):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            opened = sock.connect_ex((ip, int(port))) == 0
            if opened:
                sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            opened = False
        finally:
            sock.close()
        return opened

    def read_sessions(self, force=False):
        if self.routers is None:
            return {}, ["routers"]
        return self.routers.collect(
            ClientPPPoE,
            self.ip6_network,
            force=force,
        )

    def desired_sessions(self):
        cache = self.db.prepare_cache()
        clients = {}
        failed = []
        counts = {}

        for source in self.sources:
            method_name = SOURCE_METHODS.get(source)
            if method_name is None:
                self.logger.display(
                    "e1",
                    "nieznane zrodlo: %s" % source,
                    "PPPoE DB",
                )
                continue

            try:
                rows = getattr(self.db, method_name)()
            except Exception as exc:
                self.logger.display(
                    "err",
                    "%s: %s" % (source, exc),
                    "PPPoE DB",
                )
                failed.append(source)
                continue

            if rows is None:
                failed.append(source)
                continue

            part = self.db.complement_pppoe(
                rows,
                source=source,
                cache=cache,
            ) or {}
            counts[source] = len(part)

            for ip, client in part.items():
                if (
                    ip in clients
                    and clients[ip].username != client.username
                ):
                    self.logger.display(
                        "e1",
                        "konflikt %s: %s -> %s (%s wygrywa)"
                        % (
                            ip,
                            clients[ip].username,
                            client.username,
                            source,
                        ),
                        "PPPoE DB",
                    )
                clients[ip] = client

        self.logger.display(
            "2v",
            "zrodla: %s" % counts,
            "PPPoE DB",
        )
        return clients, failed

    def poll_once(self, force=False):
        started = time.time()
        if self.db is None or self.comparator is None:
            return {
                "status": "error",
                "error": "PPP nie jest skonfigurowany",
            }

        if self.executor is not None:
            resetter = getattr(
                self.executor,
                "reset_counters",
                None,
            )
            if callable(resetter):
                try:
                    resetter()
                except Exception as exc:
                    self.logger.display(
                        "e3",
                        "reset_counters: %s" % exc,
                        "PPPoE Watch",
                    )

        actual, failed_routers = self.read_sessions(force=force)
        if not actual and failed_routers:
            self.last_error = (
                "brak sesji, routery: %s" % failed_routers
            )
            self.logger.display(
                "err",
                self.last_error,
                "PPPoE Watch",
            )
            return {
                "status": "error",
                "error": self.last_error,
            }

        desired, failed_sources = self.desired_sessions()

        try:
            self.db.enrich(actual, desired)
        except Exception as exc:
            self.logger.log(
                "exception",
                "enrich: %s" % exc,
                "PPPoE Watch",
            )

        # Najpierw normalizacja licznikow, potem delty czasowe.
        self._apply_realtime(actual)

        if self.cache is not None:
            self.cache.put_many(
                actual,
                include_raw=self.cache_raw,
                meta={
                    "routers": {
                        router["name"]: router["alive"]
                        for router in (
                            self.routers.status()
                            if self.routers else []
                        )
                    },
                    "failed_routers": failed_routers,
                    "failed_sources": failed_sources,
                    "actual": len(actual),
                    "expected": len(desired),
                    "duration_ms": int(
                        (time.time() - started) * 1000
                    ),
                },
            )

        if self.history is not None:
            try:
                self.history.sample(actual)
            except Exception as exc:
                self.logger.log(
                    "exception",
                    "history: %s" % exc,
                    "PPPoE Watch",
                )

        try:
            from .history import record as history_record
            history_record(actual, self.config, self.logger)
        except Exception as exc:
            self.logger.log(
                "exception",
                "history_db: %s" % exc,
                "PPPoE Watch",
            )

        allow_missing = not failed_routers and not failed_sources
        if not allow_missing:
            self.logger.display(
                "e1",
                "niepelne dane (routers=%s, db=%s) - bez akcji dla sierot"
                % (failed_routers, failed_sources),
                "PPPoE Watch",
            )

        diff = self.comparator.compare(
            actual,
            desired,
            allow_missing=allow_missing,
        )

        results = []
        if self.executor is not None and diff.actions:
            try:
                results = self.executor.execute_all(diff.actions) or []
            except Exception as exc:
                self.logger.log(
                    "exception",
                    "execute_all: %s" % exc,
                    "PPPoE Watch",
                )
                results = [
                    {
                        "status": "error",
                        "error": "%s: %s" % (
                            type(exc).__name__,
                            exc,
                        ),
                    }
                    for _action in diff.actions
                ]

        if self.state is not None:
            self.state.set_json(
                "last_diff",
                diff.to_dict(),
                ttl=86400,
            )
            self.state.set("last_poll", time.time())

        self.last_poll = time.time()
        self.last_error = None
        self.last_summary = diff.summary()

        self.logger.display(
            "p2",
            "actual=%s expected=%s | %s"
            % (
                len(actual),
                len(desired),
                diff.summary(),
            ),
            "PPPoE Watch",
        )

        for index, action in enumerate(diff.actions):
            result = (
                results[index]
                if index < len(results)
                and isinstance(results[index], dict)
                else {
                    "status": "error",
                    "error": "brak wyniku akcji",
                }
            )
            status = result.get("status", "error")

            if status == "reported":
                continue

            level = (
                "p2"
                if status == "ok"
                else ("e3" if status == "skipped" else "e2")
            )
            self.logger.display(
                level,
                "AKCJA %s@%s ip=%s router=%s -> %s | powod: %s"
                % (
                    action.kind,
                    action.username,
                    action.ip,
                    action.router or "-",
                    status,
                    action.reason or "-",
                ),
                "PPPoE Watch",
            )

            if result.get("error") and status != "skipped":
                self.logger.display(
                    "e2",
                    " blad: %s" % result["error"],
                    "PPPoE Watch",
                )

        if self.verbose and diff.ignored:
            counts = {}
            for item in diff.ignored:
                key = item.get("reason") or "bez reguly"
                counts[key] = counts.get(key, 0) + 1

            self.logger.display(
                "2v",
                "bez akcji (%s sesji): %s"
                % (
                    len(diff.ignored),
                    ", ".join(
                        "%s=%s" % (key, value)
                        for key, value in sorted(counts.items())
                    ),
                ),
                "PPPoE Watch",
            )

        if self.verbose and diff.missing:
            self.logger.display(
                "2v",
                "nieaktywne w cache: %s" % len(diff.missing),
                "PPPoE Watch",
            )

        if diff.reported_orphans:
            self.logger.display(
                "2v" if self.verbose else "e3",
                "osierocone (raport, bez akcji): %s"
                % len(diff.reported_orphans),
                "PPPoE Watch",
            )

        counters = {}
        if self.executor is not None:
            counters = dict(
                getattr(self.executor, "counters", {}) or {}
            )

        return {
            "status": "ok",
            "summary": diff.summary(),
            "actions": results,
            "actual": len(actual),
            "expected": len(desired),
            "failed_routers": failed_routers,
            "failed_sources": failed_sources,
            "offline": len(diff.missing),
            "orphaned": len(diff.orphaned),
            "orphan_policy": diff.orphan_policy,
            "ignored": len(diff.ignored),
            "counters": counters,
            "duration_ms": int(
                (time.time() - started) * 1000
            ),
        }

    def _apply_realtime(self, clients):
        """Kbps z delty licznikow (dziala dla NE8000 i accela)."""
        now = time.time()

        for ip, client in clients.items():
            # RAW moze pochodzic z SSH, gNMI albo z cache.
            backfill = getattr(client, "backfill_from_raw", None)
            if callable(backfill):
                try:
                    backfill()
                except Exception as exc:
                    self.logger.display(
                        "e3",
                        "backfill %s: %s" % (ip, exc),
                        "REALTIME",
                    )

            previous = self._prev.get(ip)
            if previous:
                try:
                    client.apply_deltas(
                        {
                            "rx_bytes": previous[1],
                            "tx_bytes": previous[2],
                        },
                        now - previous[0],
                    )
                except Exception as exc:
                    self.logger.display(
                        "e3",
                        "delta %s: %s" % (ip, exc),
                        "REALTIME",
                    )

            self._prev[ip] = (
                now,
                int(client.rx_bytes or 0),
                int(client.tx_bytes or 0),
            )

        # Porzadki w cache delt dla sesji, ktore juz nie istnieja.
        for ip in [
            key for key in self._prev
            if key not in clients
        ]:
            self._prev.pop(ip, None)

    def pppoe_watch(self):
        self.initialize()
        self.logger.display(
            "1v",
            "PPPoE WATCH started",
            "PPPoE Watch",
        )
        self.logger.display(
            "iv",
            "sleep on %s s" % self.watch_interval,
            "PPPoE Watch",
        )
        time.sleep(min(self.watch_interval, 5))

        while not self._stop.is_set():
            from .mem import Mem

            load = os.getloadavg()
            if Mem.blocked():
                self.logger.display(
                    "e1",
                    "system LOCKED (mem.blocked)",
                    "PPPoE Watch",
                )
            elif load[1] > 12.0:
                self.logger.display(
                    "iv",
                    "TOO HIGH LOAD: %s" % load[1],
                    "PPPoE Watch",
                )
            else:
                try:
                    self.poll_once()
                except Exception as exc:
                    self.last_error = str(exc)
                    self.logger.log(
                        "exception",
                        "poll_once: %s" % exc,
                        "PPPoE Watch",
                    )

            self._stop.wait(self.watch_interval)

    def stop(self):
        self._stop.set()