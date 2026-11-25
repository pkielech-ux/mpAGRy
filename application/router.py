"""Huawei NE8000 (SSH) + RouterPool (huawei + accel) + diagnostyka.

Ta wersja:
  * RouterPool przekazuje accel-routerom wspolna sekcje 'accel' (host_template),
  * accel z bledem konfiguracji -> config_error -> RouterPool traktuje jako
    'skipped', NIE 'failed' (nie blokuje akcji dla sierot),
  * RouterPool.collect loguje zrodlo danych: [.. -> gNMI] / [.. -> telnet],
  * collect_for_router() w huawei_access robi caly odczyt (gNMI -> SSH),
  * CLI:  python3 -m application.router --diag
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time

from .accel import AccelRouter
from .client import ClientPPPoE
from .logger import Logger

SAFE_USERNAME_RE = re.compile(r"^[\w.@\-+]+$")
SUFFIX_RE = re.compile(r"\(.*?\)\s*$")
DIGITS_RE = re.compile(r"^\d+")


def _clean(value):
    if value is None:
        return None
    text = SUFFIX_RE.sub("", str(value)).strip()
    return None if text in ("", "-") else text


def _int(value):
    match = DIGITS_RE.match(value or "")
    return int(match.group()) if match else None


def _default_ip6_network(value):
    return str(ipaddress.ip_network(value, strict=False))


class Router:
    """Huawei NE8000 po SSH (interfejs zgodny z AccelRouter)."""

    kind = "huawei"

    TERMINATE_DEFAULT = {
        "enter": ["system-view", "aaa"],
        "command": "cut access-user username {username} all",
        "leave": ["return"],
    }

    def __init__(self, name, host, port=22, username=None, password=None,
                 key_file=None, timeout=30, command_timeout=300, logger=None):
        self.name = name
        self.app_config = {}
        self.host = host
        self.port = int(port or 22)
        self.username = username
        self.password = password or None
        self.key_file = key_file or None
        self.timeout = int(timeout or 30)
        self.command_timeout = int(command_timeout or 300)
        self.logger = logger or Logger()

        self._client = None
        self._chan = None
        self._prompt_name = None
        self._lock = threading.RLock()

        self.group = "default"
        self.mode = "enforce"
        self.poll_interval = 0
        self.last_poll = 0.0
        self.last_error = None
        self.last_ok = None
        self.last_source = None
        self.config_error = None

        self.radius_nas = None
        self.terminate_command = None
        self.terminate_config = None
        self.raw_exclude = set()
        self.telemetry_store = None

        self.fetch_mode = "auto"
        self.ssh_fetch_mode = "interface"

    # ------------------------------------------------------------------ cfg
    @classmethod
    def from_config(cls, name, cfg, logger=None, raw_exclude=(),
                    telemetry_store=None, default_fetch_mode="auto"):
        cfg = cfg or {}
        router = cls(
            name=name,
            host=cfg.get("host"),
            port=cfg.get("port", 22),
            username=cfg.get("username"),
            password=cfg.get("password"),
            key_file=cfg.get("key_file"),
            timeout=cfg.get("timeout", 30),
            command_timeout=cfg.get("command_timeout", 300),
            logger=logger,
        )

        raw_nas = (cfg.get("radius_nas") or cfg.get("nas_ip")
                   or cfg.get("nas") or cfg.get("coa_nas")
                   or cfg.get("radius_host") or cfg.get("nasipaddress"))
        router.radius_nas = str(raw_nas).strip() if raw_nas not in (None, "") else None

        router.terminate_command = cfg.get("terminate_command")
        router.terminate_config = cfg.get("terminate") or (
            {"command": cfg["terminate_command"]}
            if cfg.get("terminate_command") else None)

        router.raw_exclude = set(raw_exclude or ())
        router.telemetry_store = telemetry_store

        router.fetch_mode = str(cfg.get("fetch_mode")
                                or default_fetch_mode or "auto").lower()
        router.ssh_fetch_mode = str(
            cfg.get("ssh_fetch_mode")
            or ("interface" if router.fetch_mode in ("auto", "telemetry")
                else router.fetch_mode)).lower()

        if not router.host:
            router.config_error = "brak host w konfiguracji"
            router.mode = "monitor"
            if router.logger is not None:
                router.logger.display("e1", "%s: %s" % (name, router.config_error),
                                      "ROUTER")
        return router

    # ------------------------------------------------------------------ ssh
    def connect(self):
        import paramiko

        if not self.host:
            raise RuntimeError("%s: %s" % (self.name, self.config_error
                                            or "brak host"))

        self._client = paramiko.SSHClient()
        self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self._client.connect(
            hostname=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            key_filename=self.key_file,
            timeout=self.timeout,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=self.timeout,
        )
        self._chan = self._client.invoke_shell(width=512, height=2000)

        from .huawei_access import PROMPT_NAME_RE, read_until_prompt
        banner = read_until_prompt(self._chan, self.timeout, self.logger, self.name)
        match = PROMPT_NAME_RE.search(banner or "")
        self._prompt_name = match.group(1) if match else None

        self.send_command("screen-length 0 temporary")
        self.logger.display("2v", "connected %s:%s" % (self.host, self.port),
                            self.name)
        return self

    def close(self):
        with self._lock:
            for obj in (self._chan, self._client):
                try:
                    if obj is not None:
                        obj.close()
                except Exception:
                    pass
            self._chan = self._client = None
            self._prompt_name = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def alive(self) -> bool:
        if not self._chan or not self._client:
            return False
        try:
            transport = self._client.get_transport()
            return bool(transport and transport.is_active())
        except Exception:
            return False

    def _ensure(self):
        if not self.alive():
            self.close()
            self.connect()

    def send_command(self, command, timeout=None):
        from .huawei_access import read_until_prompt

        with self._lock:
            self._ensure()
            try:
                self._chan.send(command + "\n")
            except Exception as exc:
                self.close()
                raise RuntimeError("%s: wysylka (%s)" % (self.name, exc))
            return read_until_prompt(self._chan, timeout or self.command_timeout,
                                     self.logger, self.name)

    # ------------------------------------------------------------------ odczyt
    def read_clients(self, client_cls=ClientPPPoE, ip6_network=None):
        from .huawei_access import collect_for_router

        if self.config_error:
            raise RuntimeError("%s: %s" % (self.name, self.config_error))

        clients = collect_for_router(self, None, client_cls, ip6_network)
        self.last_ok = time.time()
        self.last_error = None
        return clients

    def display_access_users(self, username=None):
        """Zgodnosc ze starym API (pojedynczy login albo bulk przez verbose)."""
        from .huawei_access import parse_access_users

        if username is not None:
            if not SAFE_USERNAME_RE.match(str(username)):
                raise ValueError("Niedozwolone znaki w loginie: %r" % username)
            command = ("display access-user user-type pppoe username %s "
                       "verbose nop" % username)
            sessions = parse_access_users(self.send_command(command))
            return sessions
        sessions = parse_access_users(
            self.send_command("display access-user user-type pppoe verbose nop"))
        return sessions

    # ------------------------------------------------------------------ terminate
    def cut_access_user(self, username, terminate=None):
        if not SAFE_USERNAME_RE.match(str(username)):
            raise ValueError("Niedozwolone znaki w loginie: %r" % username)

        cfg = terminate or self.terminate_config or self.TERMINATE_DEFAULT
        enter = cfg.get("enter") or self.TERMINATE_DEFAULT["enter"]
        template = cfg.get("command") or self.TERMINATE_DEFAULT["command"]
        leave = cfg.get("leave") or self.TERMINATE_DEFAULT["leave"]
        command = template.format(username=username)

        steps, raw = [], ""
        try:
            for step in enter:
                self.send_command(step)
                steps.append(step)
            raw = self.send_command(command)
            steps.append(command)
        finally:
            for step in leave:
                try:
                    self.send_command(step)
                except Exception:
                    pass

        match = re.search(r"Totally,\s*(\d+)\s+user", raw or "", re.IGNORECASE)
        count = int(match.group(1)) if match else None

        if count is None:
            status = "ok" if "Info:" in (raw or "") else "error"
        else:
            status = "ok" if count > 0 else "not_found"

        lines = [line.strip() for line in (raw or "").splitlines() if line.strip()]
        result = {"status": status, "cut": count, "steps": steps,
                  "output": lines[-6:]}
        if status == "error":
            result["error"] = " | ".join(lines[-2:]) or "brak odpowiedzi urzadzenia"
        return result

    def terminate_batch(self, sessions, reason=""):
        results = []
        if self.mode == "monitor":
            for session in (sessions or []):
                results.append(self._result(session, "reported", method="ssh",
                                            reason="monitor: bez cut access-user"))
            self.logger.display("e3", "tryb monitor - pomijam cut access-user (%d)"
                                % len(sessions or []), self.name)
            return results

        for session in (sessions or []):
            username = session.get("username")
            if not username:
                results.append(self._result(session, "error", method="ssh",
                                            error="brak username"))
                continue
            try:
                out = self.cut_access_user(username) or {}
                results.append(self._result(session, out.get("status", "ok"),
                                            method="ssh", output=out.get("output"),
                                            error=out.get("error"),
                                            cut=out.get("cut")))
            except Exception as exc:
                results.append(self._result(session, "error", method="ssh",
                                            error="%s: %s"
                                            % (type(exc).__name__, exc)))
        return results

    def _result(self, session, status, method="ssh", output=None, error=None,
                reason=None, cut=None):
        return {"login": session.get("username") or "",
                "username": session.get("username") or "",
                "ip": session.get("pppoe_ip") or "",
                "iface": session.get("iface") or "",
                "router": self.name, "router_kind": self.kind,
                "router_group": self.group, "method": method,
                "status": status, "output": output, "error": error,
                "reason": reason, "cut": cut}

    # ------------------------------------------------------------------ status
    def due(self, now=None):
        if self.poll_interval <= 0:
            return True
        now = time.time() if now is None else float(now)
        return (now - (self.last_poll or 0.0)) >= self.poll_interval

    def status(self):
        try:
            alive = bool(self.alive())
        except Exception:
            alive = False
        return {"name": self.name, "host": self.host, "port": self.port,
                "kind": self.kind, "group": self.group, "mode": self.mode,
                "enforce": self.mode != "monitor", "alive": alive,
                "fetch_mode": self.fetch_mode,
                "ssh_fetch_mode": self.ssh_fetch_mode,
                "radius_nas": self.radius_nas,
                "config_error": self.config_error,
                "last_source": self.last_source,
                "last_ok": self.last_ok, "last_error": self.last_error,
                "poll_interval": self.poll_interval,
                "last_poll": self.last_poll}

    def __repr__(self):
        return "<Router %s %s:%s>" % (self.name, self.host, self.port)


class RouterPool:
    """Pula routerow: huawei (SSH/gNMI) + soft accel-ppp (telnet)."""

    def __init__(self, config: dict, logger=None, telemetry_store=None):
        self.logger = logger or Logger()
        self.telemetry_store = telemetry_store
        self.routers = []
        self._last = {}

        cfg = config or {}
        raw_exclude = ((cfg.get("pppoe") or {}).get("raw_exclude") or [])
        default_fetch = ((cfg.get("pppoe") or {}).get("fetch_mode") or "auto")
        accel_cfg = cfg.get("accel") or {}
        accel_template = str(accel_cfg.get("host_template")
                             or accel_cfg.get("template")
                             or "172.31.8.%s").strip() or "172.31.8.%s"

        # ----- 1) routery z sekcji "router"
        for name, entry in (cfg.get("router") or {}).items():
            entry = dict(entry or {})
            kind = str(entry.get("type") or "huawei").lower()

            if kind == "accel":
                entry.setdefault("mode", accel_cfg.get("mode") or "monitor")
                entry.setdefault("host_template", accel_template)
                entry["_accel"] = accel_cfg
                entry.setdefault("raw_exclude", raw_exclude)
                router = AccelRouter(name, entry, self.logger)
                self.routers.append(router)
                continue

            router = Router.from_config(name, entry, self.logger, raw_exclude,
                                        telemetry_store=self.telemetry_store,
                                        default_fetch_mode=default_fetch)
            router.app_config = cfg
            router.kind = "huawei"
            router.group = str(entry.get("group") or "default").lower()
            router.mode = str(entry.get("mode") or "enforce").lower()
            router.poll_interval = int(entry.get("poll_interval") or 0)
            self.routers.append(router)

        # ----- 2) accel-routery z sekcji "accel.groups"
        if accel_cfg.get("enabled", False):
            alias = {"agr_knu_list": "knu", "agr_opo_list": "opo",
                     "agr_knu_opo": "opo", "agr_knu": "knu", "agr_opo": "opo"}
            known = {router.name for router in self.routers}
            known_lower = {name.lower() for name in known}

            for group_name, numbers in (accel_cfg.get("groups") or {}).items():
                group = alias.get(str(group_name).lower(),
                                  str(group_name).lower())

                for raw_number in (numbers or []):
                    try:
                        number = int(raw_number)
                    except (TypeError, ValueError):
                        self.logger.display("e1", "accel: zly numer %r w grupie %s"
                                            % (raw_number, group_name), "ROUTER")
                        continue

                    name = "agr%s" % number
                    if name in known:
                        self.logger.display("2v", "accel %s pominieta - juz jest "
                                                  "w sekcji router" % name, "ROUTER")
                        continue
                    if name.lower() in known_lower:
                        self.logger.display("e1",
                                            "accel %s koliduje z routerem %s "
                                            "(nazwy roznia sie tylko wielkoscia "
                                            "liter) - pominieta"
                                            % (name, name.upper()), "ROUTER")
                        continue

                    mode = str(accel_cfg.get("mode") or "monitor").lower()
                    monitor_interval = int(accel_cfg.get("monitor_interval") or 0)

                    entry = {
                        "number": number,
                        "host_template": accel_template,
                        "_accel": accel_cfg,
                        "port": int(accel_cfg.get("port", 55200)),
                        "ports": accel_cfg.get("ports"),
                        "username": accel_cfg.get("username"),
                        "password": accel_cfg.get("password"),
                        "timeout": accel_cfg.get("timeout", 10),
                        "command_timeout": accel_cfg.get("command_timeout", 60),
                        "terminate_prefer": accel_cfg.get("terminate_prefer",
                                                          "ifname"),
                        "raw_exclude": raw_exclude,
                        "group": group,
                        "mode": mode,
                        "poll_interval": (monitor_interval
                                          if mode == "monitor" else 0),
                    }
                    entry.update((accel_cfg.get("overrides") or {}).get(name) or {})
                    entry["_accel"] = accel_cfg

                    router = AccelRouter(name, entry, self.logger)
                    self.routers.append(router)
                    known.add(name)
                    known_lower.add(name.lower())

        if not self.routers:
            self.logger.display("e1", "brak routerow w konfiguracji", "ROUTER")

        broken = [r.name for r in self.routers
                  if getattr(r, "config_error", None)]
        if broken:
            self.logger.display("e1", "routery z bledem konfiguracji: %s"
                                % ", ".join(broken), "ROUTER")

    # -------------------------------------------------------------- dostep
    def get(self, name):
        if not name:
            return None
        target = str(name).strip()
        for router in self.routers:
            if router.name == target:
                return router
        for router in self.routers:
            if router.name.lower() == target.lower():
                return router
        return None

    def by_kind(self, kind):
        wanted = str(kind or "").lower()
        return [r for r in self.routers if getattr(r, "kind", "") == wanted]

    def by_group(self, group):
        wanted = str(group or "").lower()
        return [r for r in self.routers
                if str(getattr(r, "group", "")).lower() == wanted]

    def names(self):
        return [r.name for r in self.routers]

    # -------------------------------------------------------------- odczyt
    def collect(self, client_cls=ClientPPPoE, ip6_network=None, only=None,
                force=False):
        clients, failed, skipped = {}, [], []
        now = time.time()

        for router in self.routers:
            if only and router.name not in only:
                continue

            due = True
            if not force:
                checker = getattr(router, "due", None)
                if callable(checker):
                    due = checker(now)
            if not due:
                clients.update(self._last.get(router.name) or {})
                skipped.append(router.name)
                continue

            try:
                part = router.read_clients(client_cls, ip6_network)
                for client in part.values():
                    client.router = router.name
                    client.router_kind = getattr(router, "kind", "huawei")
                    client.router_group = getattr(router, "group", "default")
                    client.router_mode = getattr(router, "mode", "enforce")
                    client.src = getattr(router, "kind", "huawei")

                self._last[router.name] = part
                clients.update(part)
                self.logger.display(
                    "2v", "%s sesji PPPoE [%s/%s/%s -> %s]"
                    % (len(part), getattr(router, "group", "-"),
                       getattr(router, "mode", "-"),
                       getattr(router, "fetch_mode", "-"),
                       getattr(router, "last_source", None) or "-"),
                    router.name)
            except Exception as exc:
                router.last_error = str(exc)
                clients.update(self._last.get(router.name) or {})

                if getattr(router, "config_error", None):
                    skipped.append(router.name)
                    self.logger.display("e1", "konfiguracja: %s" % exc,
                                        router.name)
                else:
                    failed.append(router.name)
                    self.logger.display("err", "odczyt sesji: %s" % exc,
                                        router.name)
                    if getattr(router, "kind", "") == "huawei":
                        try:
                            router.close()
                        except Exception:
                            pass

        if skipped:
            self.logger.display("2v", "routery pominiete: %s"
                                % ", ".join(skipped), "ROUTER")
        return clients, failed

    def poll_all(self, client_cls=ClientPPPoE, ip6_network=None):
        return self.collect(client_cls, ip6_network, force=True)

    # -------------------------------------------------------------- diagnostyka
    def diagnose(self):
        rows = []
        for router in self.routers:
            info = {}
            getter = getattr(router, "status", None)
            if callable(getter):
                try:
                    info = getter() or {}
                except Exception as exc:
                    info = {"last_error": str(exc)}
            rows.append({
                "name": info.get("name", router.name),
                "kind": info.get("kind", getattr(router, "kind", "?")),
                "host": info.get("host", getattr(router, "host", "")) or "",
                "port": info.get("port", getattr(router, "port", "")),
                "group": info.get("group", getattr(router, "group", "-")),
                "mode": info.get("mode", getattr(router, "mode", "-")),
                "fetch": info.get("fetch_mode",
                                  getattr(router, "fetch_mode", "-")),
                "enforce": bool(info.get("enforce",
                                         getattr(router, "mode", "") != "monitor")),
                "alive": bool(info.get("alive", False)),
                "source": info.get("last_source"),
                "config_error": info.get("config_error"),
                "last_error": info.get("last_error"),
                "host_source": info.get("host_source"),
            })
        return rows

    def status(self):
        result = []
        for info in self.diagnose():
            result.append({
                "name": info["name"], "host": info["host"],
                "port": info["port"], "kind": info["kind"],
                "group": info["group"], "mode": info["mode"],
                "enforce": info["enforce"], "alive": info["alive"],
                "fetch_mode": info["fetch"], "last_source": info["source"],
                "config_error": info["config_error"],
                "last_error": info["last_error"],
            })
        return result

    def close(self):
        for router in self.routers:
            close = getattr(router, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


# ------------------------------------------------------------------ CLI
def _main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="RouterPool: diagnostyka")
    parser.add_argument("--config", default=None)
    parser.add_argument("--diag", action="store_true",
                        help="tabela routerow: host/port/group/mode/zrodlo")
    parser.add_argument("--probe", metavar="NAME",
                        help="jeden cykl odczytu dla routera")
    args = parser.parse_args(argv)

    from .config import ConfigLoader
    from .client import ClientPPPoE

    cfg = ConfigLoader(args.config).getConfig()

    try:
        from .gnmi_dialin import STORE
        store = STORE
    except Exception:
        store = None

    pool = RouterPool(cfg, Logger(cfg), telemetry_store=store)

    if args.probe:
        router = pool.get(args.probe)
        if router is None:
            print("nie znam routera %r (sa: %s)"
                  % (args.probe, ", ".join(pool.names())))
            return 2
        try:
            part = router.read_clients(ClientPPPoE, None)
            print("%s: ok, %d sesji, zrodlo=%s"
                  % (router.name, len(part),
                     getattr(router, "last_source", None) or "-"))
            return 0
        except Exception as exc:
            print("%s: ERR %s: %s" % (router.name, type(exc).__name__, exc))
            return 1

    print("%-8s %-7s %-16s %-6s %-8s %-8s %-9s %-8s %s"
          % ("name", "kind", "host", "port", "group", "mode", "fetch",
             "config", "error"))
    broken = 0
    for info in pool.diagnose():
        if info["config_error"]:
            broken += 1
        print("%-8s %-7s %-16s %-6s %-8s %-8s %-9s %-8s %s"
              % (info["name"], info["kind"], info["host"] or "BRAK",
                 info["port"], info["group"], info["mode"], info["fetch"],
                 "ERR" if info["config_error"] else "ok",
                 (info["config_error"] or info["last_error"] or "-")[:60]))
    print("\nrouterow: %d, z bledem konfiguracji: %d"
          % (len(pool.routers), broken))
    pool.close()
    return 0 if broken == 0 else 1


if __name__ == "__main__":
    import sys

    sys.exit(_main())