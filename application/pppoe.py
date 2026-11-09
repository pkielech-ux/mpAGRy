"""PPPoE: pppoe_watch() - spójność sesji na AGRach.

 cl_actual  = sesje z routerów po SSH / Telnet
 cl_isas    = oczekiwany stan z baz (sqlq_pppoe_*)
 diff       = DeepDiff -> COA / Disconnect / monitor / ignoruj
"""
from __future__ import annotations

import socket
import subprocess
import threading
import time
from datetime import timedelta
from ipaddress import IPv6Network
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
    def __init__(self, config, logger=None, routers=None, db=None, cache=None,
                 comparator=None, executor=None, state=None, history=None):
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
        interval = cfg.get("watch_interval") or max(10, int(self.config.get("sleep_time", 90)) / 4)
        self.watch_interval = int(interval)
        self.last_poll = 0.0
        self.last_error = None
        self.last_summary = None
        self.cache_raw = bool(cfg.get("cache_raw", True))
        diag = cfg.get("diagnostics", {}) or {}
        self.offline_log = str(diag.get("offline_log", "debug")).lower()
        self._stop = threading.Event()

    def initialize(self):
        self.logger.display("1v", "PPPoE thread initialize", "PPPoE")

    @staticmethod
    def ip6_network(ip6net):
        return str(IPv6Network(str(ip6net), strict=False))

    @staticmethod
    def date_string_to_seconds(data):
        parts = str(data).split(".")
        try:
            days, hours = parts[0], parts[1]
        except (IndexError, ValueError):
            days, hours = 0, parts[0]
        parsed = strptime(hours, "%H:%M:%S")
        return int(timedelta(hours=parsed.tm_hour, minutes=parsed.tm_min,
                             seconds=parsed.tm_sec).total_seconds()) + int(days) * 86400

    @staticmethod
    def is_open(ip, port, timeout=5):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            is_open = sock.connect_ex((ip, int(port))) == 0
            if is_open:
                sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            is_open = False
        finally:
            sock.close()
        return is_open

    # ------------------------------------------------------------------ cl_actual
    def read_sessions(self, force=False):
        if self.source == "accel":
            rows = self.read_sessions_accel()
            if rows is None:
                return {}, ["accel"]
            return self.active_pppoe_sessions(rows), []
        return self.routers.collect(ClientPPPoE, self.ip6_network, force=force)

    def read_sessions_accel(self):
        host = self.accel.get("host", "localhost")
        port = int(self.accel.get("port", 2001))
        binary = self.accel.get("binary", "/usr/bin/accel-cmd")
        if not self.is_open(host, port):
            self.logger.display("i", "Accel PPPoE daemon nie działa", "PPPoE")
            return None
        cmd = (f"{binary} show sessions | sed 's/ //g' | "
               "egrep \"^ppp*|^pppoe*|^ipoe*\" | grep active | tr '[:upper:]' '[:lower:]'")
        output = subprocess.check_output(cmd, shell=True).decode("utf8")
        return output.replace("\r", "").split("\n")

    def active_pppoe_sessions(self, rows):
        clients = {}
        for line in rows or []:
            try:
                (ifname, username, calling_sid, ip, ip6, ip6_dp, rate_limit, state,
                 rx_bytes, tx_bytes, rx_pkts, tx_pkts, uptime) = line.split("|")
                tmp = ClientPPPoE()
                tmp.iface = ifname
                tmp.username = username
                tmp.pppoe_ip = ip
                tmp.src = "accel"
                tmp.router = "accel"
                tmp.pppoe_ip6 = self.ip6_network(ip6) if ip6 else None
                tmp.pppoe_ip6_dp = self.ip6_network(ip6_dp) if (ip6 and ip6_dp) else None
                tmp.mac = calling_sid
                tmp.band = rate_limit
                tmp.state = state
                tmp.started = rate_limit != "64/64"
                tmp.rx_bytes = int(rx_bytes or 0)
                tmp.tx_bytes = int(tx_bytes or 0)
                tmp.rx_pkts = int(rx_pkts or 0)
                tmp.tx_pkts = int(tx_pkts or 0)
                tmp.uptime = self.date_string_to_seconds(uptime)
                clients[tmp.pppoe_ip] = tmp
            except ValueError:
                continue
        return clients

    # ------------------------------------------------------------------ cl_isas
    def desired_sessions(self):
        cache = self.db.prepare_cache()
        clients = {}
        failed = []
        counts = {}

        for source in self.sources:
            method_name = SOURCE_METHODS.get(source)
            if method_name is None:
                self.logger.display("e1", f"nieznane źródło: {source}", "PPPoE DB")
                continue
            try:
                rows = getattr(self.db, method_name)()
            except Exception as exc:
                self.logger.display("err", f"{source}: {exc}", "PPPoE DB")
                failed.append(source)
                continue
            if rows is None:
                failed.append(source)
                continue

            part = self.db.complement_pppoe(rows, source=source, cache=cache) or {}
            counts[source] = len(part)
            for ip, client in part.items():
                if ip in clients and clients[ip].username != client.username:
                    self.logger.display(
                        "e1",
                        f"konflikt {ip}: {clients[ip].username} -> {client.username} ({source} wygrywa)",
                        "PPPoE DB",
                    )
                clients[ip] = client

        if self.verbose:
            self.logger.display("2v", f"źródła: {counts}", "PPPoE DB")
        return clients, failed

    # ------------------------------------------------------------------ pętla
    def poll_once(self, force=False):
        started = time.time()
        if self.db is None or self.comparator is None:
            return {"status": "error", "error": "PPP nie jest skonfigurowany"}

        actual, failed_routers = self.read_sessions(force=force)
        if not actual and failed_routers:
            self.last_error = "brak sesji, routery: %s" % failed_routers
            self.logger.display("err", self.last_error, "PPPoE Watch")
            return {"status": "error", "error": self.last_error}

        desired, failed_sources = self.desired_sessions()

        try:
            self.db.enrich(actual, desired)
        except Exception as exc:
            self.logger.log("exception", "enrich: %s" % exc, "PPPoE Watch")

        if self.cache is not None:
            self.cache.put_many(actual, include_raw=self.cache_raw, meta={
                "routers": {r["name"]: r["alive"]
                            for r in (self.routers.status() if self.routers else [])},
                "failed_routers": failed_routers,
                "failed_sources": failed_sources,
                "actual": len(actual),
                "expected": len(desired),
                "duration_ms": int((time.time() - started) * 1000),
            })

        if self.history is not None:
            try:
                self.history.sample(actual)
            except Exception as exc:
                self.logger.log("exception", "history: %s" % exc, "PPPoE Watch")

        try:
            from .history import record as _history_record
            _history_record(actual, self.config, self.logger)
        except Exception as exc:
            self.logger.log("exception", "history_db: %s" % exc, "PPPoE Watch")

        allow_missing = not failed_routers and not failed_sources
        if not allow_missing:
            self.logger.display(
                "e1",
                "niepełne dane (routers=%s, db=%s) - bez akcji dla sierot"
                % (failed_routers, failed_sources),
                "PPPoE Watch",
            )

        diff = self.comparator.compare(
            actual,
            desired,
            allow_missing=allow_missing,
        )

        # Log zmian z routerów w trybie monitor (bez tworzenia zadań/akcji)
        if diff.monitored:
            self.logger.display(
                "2v",
                "monitor (tylko raport, bez akcji): %d różnic na routerach monitor"
                % len(diff.monitored),
                "PPPoE Watch",
            )
            for item in diff.monitored[:20]:
                self.logger.display(
                    "2v",
                    "  MONITOR %s %s@%s (%s)"
                    % (item.get("router") or "-", item.get("username"),
                       item.get("ip"), item.get("reason")),
                    "PPPoE Watch",
                )

        results = []
        if self.executor is not None and diff.actions:
            try:
                results = self.executor.execute_all(diff.actions) or []
            except Exception as exc:
                self.logger.log("exception", "execute_all: %s" % exc, "PPPoE Watch")
                results = [
                    {
                        "status": "error",
                        "error": "%s: %s" % (type(exc).__name__, exc),
                    }
                    for _action in diff.actions
                ]

        if self.state is not None:
            self.state.set_json("last_diff", diff.to_dict(), ttl=86400)
            self.state.set("last_poll", time.time())

        self.last_poll = time.time()
        self.last_error = None
        self.last_summary = diff.summary()

        self.logger.display(
            "p2",
            "actual=%s expected=%s | %s"
            % (len(actual), len(desired), diff.summary()),
            "PPPoE Watch",
        )

        for index, action in enumerate(diff.actions):
            result = (
                results[index]
                if index < len(results) and isinstance(results[index], dict)
                else {
                    "status": "error",
                    "error": "brak wyniku akcji z executor.execute_all()",
                }
            )
            status = result.get("status", "error")
            if status == "reported":
                continue

            level = "p2" if status == "ok" else ("e3" if status == "skipped" else "e2")
            self.logger.display(
                level,
                "AKCJA %s %s@%s router=%s -> %s | powod: %s"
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
            if result.get("error"):
                self.logger.display("e2", "  blad: %s" % result["error"], "PPPoE Watch")

        if self.verbose and diff.ignored:
            counts = {}
            for item in diff.ignored:
                key = item.get("reason") or "bez reguly"
                counts[key] = counts.get(key, 0) + 1
            parts = ["%s=%s" % (k, v) for k, v in sorted(counts.items())]
            self.logger.display(
                "2v",
                "bez akcji (%s sesji): %s" % (len(diff.ignored), ", ".join(parts)),
                "PPPoE Watch",
            )

        if self.verbose and diff.missing:
            self.logger.display("2v", "nieaktywne w cache: %s" % len(diff.missing),
                                "PPPoE Watch")

        if diff.reported_orphans:
            self.logger.display(
                "2v" if self.verbose else "e3",
                "osierocone (raport, bez akcji): %s" % len(diff.reported_orphans),
                "PPPoE Watch",
            )

        return {
            "status": "ok",
            "summary": diff.summary(),
            "actions": results,
            "monitored": len(diff.monitored),
            "actual": len(actual),
            "expected": len(desired),
            "failed_routers": failed_routers,
            "failed_sources": failed_sources,
            "offline": len(diff.missing),
            "orphaned": len(diff.orphaned),
            "orphan_policy": diff.orphan_policy,
            "ignored": len(diff.ignored),
            "duration_ms": int((time.time() - started) * 1000),
        }

    def pppoe_watch(self):
        self.initialize()
        self.logger.display("1v", "PPPoE WATCH started", "PPPoE Watch")
        self.logger.display("iv", f"sleep on {self.watch_interval} s", "PPPoE Watch")
        time.sleep(min(self.watch_interval, 5))

        while not self._stop.is_set():
            from .mem import Mem

            load = __import__("os").getloadavg()
            if Mem.blocked():
                self.logger.display("e1", "system LOCKED (mem.blocked) - pomijam cykl", "PPPoE Watch")
            elif load[1] > 10.0:
                self.logger.display("iv", f"TOO HIGH LOAD: {load[1]}", "PPPoE Watch")
            else:
                try:
                    self.poll_once()
                except Exception as exc:
                    self.last_error = str(exc)
                    self.logger.log("exception", f"poll_once: {exc}", "PPPoE Watch")

            self._stop.wait(self.watch_interval)

    def stop(self):
        self._stop.set()