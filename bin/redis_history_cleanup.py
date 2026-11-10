#!/usr/bin/env python3
"""Usuwa starą historię mpagr:hist:* z Redisa.

Domyślnie DRY-RUN:
  python3 bin/redis-history-cleanup.py

Usunięcie wszystkich starych ZSET-ów historii:
  python3 bin/redis-history-cleanup.py --apply

Pozostawienie ostatnich 10 próbek na login:
  python3 bin/redis-history-cleanup.py --keep 10 --apply

Nie usuwa cache sesji, kolejki jobs, akcji ani danych w SQL.
"""
import argparse
import json
import time

import redis


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="data/config.json")
    parser.add_argument("--keep", type=int, default=0,
                        help="0=usuń całość; N=zostaw N ostatnich próbek")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    with open(args.config, encoding="utf-8") as handle:
        cfg = json.load(handle)

    rc = cfg.get("redis", {})
    prefix = rc.get("prefix", "mpagr")

    r = redis.Redis(
        host=rc.get("host", "127.0.0.1"),
        port=int(rc.get("port", 6379)),
        db=int(rc.get("db", 0)),
        password=rc.get("password") or None,
        decode_responses=True,
        socket_timeout=30,
    )

    pattern = prefix + ":hist:*"
    keep = max(0, args.keep)
    found = 0
    changed = 0
    removed = 0
    bytes_before = 0

    print("Tryb:", "APPLY" if args.apply else "DRY-RUN")
    print("Wzorzec:", pattern, "| keep:", keep)

    cursor = 0
    while True:
        cursor, keys = r.scan(cursor=cursor, match=pattern, count=500)
        for key in keys:
            found += 1
            try:
                if r.type(key) != "zset":
                    continue

                size = r.zcard(key)
                bytes_before += size

                if keep == 0:
                    if args.apply:
                        r.unlink(key)
                    removed += 1
                else:
                    # ZSET jest rosnąco po score; usuwamy najstarsze elementy.
                    to_remove = max(0, size - keep)
                    if to_remove:
                        if args.apply:
                            r.zremrangebyrank(key, 0, to_remove - 1)
                        changed += 1
            except Exception as exc:
                print("BŁĄD", key, exc)

            if found % 1000 == 0:
                print("Przetworzono kluczy:", found, flush=True)

        if cursor == 0:
            break

    # To jest tylko cache fingerprintów starego mechanizmu, nie dane klientów.
    histlast = prefix + ":histlast"
    if args.apply and keep == 0:
        r.unlink(histlast)

    print("Kluczy historii:", found)
    print("ZSET-ów do usunięcia:", removed)
    print("ZSET-ów do przycięcia:", changed)
    print("Szacowana liczba próbek:", bytes_before)

    if not args.apply:
        print("DRY-RUN: nic nie zmieniono. Dodaj --apply.")


if __name__ == "__main__":
    main()