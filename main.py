#!/usr/bin/env python3
"""MPAGR - MULTIPLAY AGR manager.

Użycie:
  ./main.py run                 # proces główny: watch + jobs + API + pętla statusu
  ./main.py run --no-api        # bez API
  ./main.py api                 # tylko API (HTTP)
  ./main.py watch               # tylko wątek PPPoE_WATCH (debug)
  ./main.py worker              # tylko worker kolejki zadań
  ./main.py poll                # jednorazowy cykl porównania
  ./main.py status              # podsumowanie stanu
  ./main.py coa LOGIN [DOWN UP] # CoA przymusowo (jak stary coa.py)
  ./main.py dis LOGIN           # Disconnect-Request
  ./main.py version
"""
from __future__ import annotations

import argparse
import json
import sys

from application.agr import VERSION, MPAGR
from application.mem import Mem

def cmd_shell(args):
    from application.shell import Shell
    app = MPAGR(args.config)
    return Shell(app, plain=getattr(args, "plain", False)).run()


def cmd_web(args):
    app = MPAGR(args.config)
    if not app.acquire_lock():
        return 1
    try:
        app.start_api()
        print(f"web: {'https' if (app.cfg.get('api', {}).get('tls', {}) or {}).get('enabled') else 'http'}"
              f"://{app.cfg['api']['host']}:{app.cfg['api']['port']}/ui")
        for thread in list(app._threads.values()):
            thread.join()
    except KeyboardInterrupt:
        app.shutdown()
    return 0

def usage():
    print(f"MPAGR v{VERSION}")
    print("Copyright GRUPA MULTIPLAY")
    print()
    print(__doc__)


def cmd_run(args):
    app = MPAGR(args.config)
    return app.run(with_api=False if args.no_api else None)


def cmd_api(args):
    app = MPAGR(args.config)
    if not app.acquire_lock():
        return 1
    try:
        app.start_api()
        for thread in list(app._threads.values()):
            thread.join()
    except KeyboardInterrupt:
        app.shutdown()
    return 0


def cmd_watch(args):
    app = MPAGR(args.config)
    if not app.acquire_lock():
        return 1
    try:
        app.spawn("JOBS", app.jobs.worker)
        app.ppp.pppoe_watch()
    except KeyboardInterrupt:
        app.shutdown()
    return 0


def cmd_worker(args):
    app = MPAGR(args.config)
    try:
        app.jobs.worker()
    except KeyboardInterrupt:
        app.jobs.stop()
    return 0


def cmd_poll(args):
    app = MPAGR(args.config)
    result = app.ppp.poll_once()
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0 if result.get("status") == "ok" else 2


def cmd_status(args):
    app = MPAGR(args.config)
    print(json.dumps(app.status(), indent=2, ensure_ascii=False, default=str))
    return 0


def cmd_coa(args):
    app = MPAGR(args.config)
    payload = {"login": args.login, "wait": True}
    if args.down is not None and args.up is not None:
        payload["down"], payload["up"] = args.down, args.up
    elif args.down is not None:
        payload["down"] = payload["up"] = args.down
    job = app.jobs.submit("coa", payload, wait=True)
    print(json.dumps(job, indent=2, ensure_ascii=False, default=str))
    return 0 if (job or {}).get("status") == "done" else 2


def cmd_dis(args):
    app = MPAGR(args.config)
    job = app.jobs.submit("disconnect", {"login": args.login, "wait": True,
                                         "reason": "cli"}, wait=True)
    print(json.dumps(job, indent=2, ensure_ascii=False, default=str))
    return 0 if (job or {}).get("status") == "done" else 2


def main(argv=None):
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--config", default=None, help="ścieżka do config.json")
    sub = parser.add_subparsers(dest="command")

    run = sub.add_parser("run", help="proces główny")
    run.add_argument("--no-api", action="store_true")
    run.set_defaults(func=cmd_run)

    for name, func in (("api", cmd_api), ("watch", cmd_watch), ("worker", cmd_worker),
                       ("poll", cmd_poll), ("status", cmd_status)):
        sub.add_parser(name, help=name).set_defaults(func=func)

    coa = sub.add_parser("coa", help="CoA (zmiana prędkości)")
    coa.add_argument("login")
    coa.add_argument("down", nargs="?", type=int)
    coa.add_argument("up", nargs="?", type=int)
    coa.set_defaults(func=cmd_coa)

    dis = sub.add_parser("dis", help="Disconnect-Request")
    dis.add_argument("login")
    dis.set_defaults(func=cmd_dis)

    shell = sub.add_parser("shell", help="konsola shell")
    shell.add_argument("--plain", action="store_true", help="bez prompt_toolkit")
    shell.set_defaults(func=cmd_shell)
    sub.add_parser("web", help="konsola web (/ui, HTTPS)").set_defaults(func=cmd_web)

    sub.add_parser("version", help="wersja").set_defaults(
        func=lambda args: (print(f"MPAGR v{VERSION}"), 0)[1])

    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        usage()
        return 1
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())