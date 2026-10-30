#!/usr/bin/env python3
"""mpkey.py - klucze API MPAGR (data/config.json -> api.keys).

  ./bin/mpkey.py list                        # tabela kluczy z configu
  ./bin/mpkey.py check                       # walidacja (duplikaty, puste, zle role)
  ./bin/mpkey.py gen --id noc-1 --team noc --role operator
  ./bin/mpkey.py hash 'moj-klucz'            # sha256 do pola "sha256"
  ./bin/mpkey.py test --key XXX              # test /me na lokalnym API
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request

ENV_RE = re.compile(r"\$\{([A-Z0-9_]+)(?::-([^}]*))?\}")
ROLES = {
    "admin": ["read", "coa", "terminate", "shell", "admin"],
    "operator": ["read", "coa", "terminate", "shell"],
    "noc": ["read", "coa", "terminate"],
    "readonly": ["read"],
}


def expand(value):
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v) for v in value]
    if isinstance(value, str):
        def repl(match):
            name, default = match.group(1), match.group(2)
            return os.environ.get(name, default if default is not None else "")
        return ENV_RE.sub(repl, value)
    return value


def config_path(explicit=None):
    candidates = [explicit, os.environ.get("MPAGR_CONFIG"),
                  "data/config.json",
                  os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "..", "data", "config.json")]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return os.path.abspath(candidate)
    return None


def load(path=None):
    target = config_path(path)
    if not target:
        print("nie znalazlem data/config.json (uzyj --config)", file=sys.stderr)
        raise SystemExit(2)
    with open(target, encoding="utf-8") as handle:
        return target, expand(json.load(handle))


def key_kind(entry):
    sha = str(entry.get("sha256") or "").strip()
    raw = str(entry.get("key") or "").strip()
    if sha:
        return "sha256"
    if raw:
        return "plain"
    return "BRAK"


def cmd_list(args):
    target, cfg = load(args.config)
    keys = ((cfg.get("api") or {}).get("keys") or [])
    print("config: %s\nkluczy : %d\n" % (target, len(keys)))
    if not keys:
        print("brak api.keys — API bedzie zwracac 401 dla automatow")
        return 0
    fmt = "%-16s %-12s %-10s %-28s %-6s %-7s %s"
    print(fmt % ("id", "team", "role", "scopes", "typ", "enabled", "opis"))
    print("-" * 118)
    for entry in keys:
        role = str(entry.get("role", "readonly")).lower()
        scopes = entry.get("scopes") or ROLES.get(role, ["read"])
        print(fmt % (entry.get("id", "?"), entry.get("team", "-"), role,
                     ",".join(scopes), key_kind(entry),
                     "tak" if entry.get("enabled", True) else "NIE",
                     (entry.get("description") or "")[:34]))
    legacy = (cfg.get("api") or {}).get("token")
    if legacy:
        print("\nUWAGA: 'api.token' (%s...) nie jest juz uzywany — dodaj go jako wpis "
              "w api.keys" % str(legacy)[:6])
    return 0


def cmd_check(args):
    target, cfg = load(args.config)
    keys = ((cfg.get("api") or {}).get("keys") or [])
    problems = []
    seen = set()
    for entry in keys:
        name = entry.get("id") or "(bez id)"
        if not entry.get("id"):
            problems.append("%s: brak 'id'" % name)
        if name in seen:
            problems.append("%s: zduplikowane id" % name)
        seen.add(name)
        role = str(entry.get("role", "readonly")).lower()
        if role not in ROLES:
            problems.append("%s: nieznana rola '%s' (dozwolone: %s)"
                            % (name, role, ", ".join(ROLES)))
        if key_kind(entry) == "BRAK":
            problems.append("%s: brak 'key' i 'sha256' (klucz nie zadziala)" % name)
        sha = str(entry.get("sha256") or "").strip()
        if sha.startswith("sha256:"):
            sha = sha[7:]
        if sha and len(sha) != 64:
            problems.append("%s: sha256 ma %d znakow (oczekiwano 64)" % (name, len(sha)))
        if entry.get("enabled", True) is False:
            continue
    if not keys:
        problems.append("api.keys jest puste — kazde API-key dostanie 401")
    print("config: %s\nkluczy : %d\n" % (target, len(keys)))
    if not problems:
        print("OK — brak problemow")
        return 0
    for problem in problems:
        print("  ! %s" % problem)
    return 1


def cmd_gen(args):
    token = args.key or secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    entry_plain = {"id": args.id, "key": token, "description": args.description,
                   "team": args.team, "role": args.role, "enabled": True}
    entry_hash = {"id": args.id, "sha256": digest, "description": args.description,
                  "team": args.team, "role": args.role, "enabled": True}
    env_name = "MPAGR_KEY_" + re.sub(r"[^A-Z0-9]+", "_", args.id.upper()).strip("_")
    print("KLUCZ (pokaz tylko teraz):\n  %s\n" % token)
    print("sha256:\n  %s\n" % digest)
    print("wariant A) plaintext przez zmienna srodowiskowa (zalecane):")
    print('  export %s=%s' % (env_name, token))
    print("  wpis w data/config.json -> api.keys:")
    print(json.dumps({"id": args.id, "key": "${%s}" % env_name,
                      "description": args.description, "team": args.team,
                      "role": args.role, "enabled": True}, indent=2, ensure_ascii=False))
    print("\nwariant B) tylko hash w configu:")
    print(json.dumps(entry_hash, indent=2, ensure_ascii=False))
    print("\ntest:")
    print("  ./bin/mpkey.py test --key '%s'" % token)
    print("  curl -s -H 'X-API-Key: %s' %s/me"
          % (token, (args.url or "http://127.0.0.1:8088").rstrip("/")))
    return 0


def cmd_hash(args):
    print(hashlib.sha256(args.secret.encode()).hexdigest())
    return 0


def cmd_test(args):
    base = (args.url or "http://127.0.0.1:8088").rstrip("/")
    request = urllib.request.Request(base + "/me",
                                     headers={"X-API-Key": args.key})
    try:
        with urllib.request.urlopen(request, timeout=args.timeout) as response:
            payload = json.loads(response.read().decode())
        principal = payload.get("principal") or {}
        auth = payload.get("auth") or {}
        print("HTTP %s" % response.status)
        print("klucz  : %s" % (principal.get("key_id") or "-"))
        print("kto    : %s (%s, rola %s, team %s)"
              % (principal.get("name"), principal.get("method"),
                 principal.get("role"), principal.get("team")))
        print("scopes : %s" % ", ".join(principal.get("scopes") or []))
        print("auth   : mode=%s pam=%s kluczy=%s"
              % (auth.get("mode"), (auth.get("pam") or {}).get("available"),
                 auth.get("api_keys")))
        return 0
    except urllib.error.HTTPError as exc:
        print("HTTP %s: %s" % (exc.code, exc.read().decode(errors="replace")[:200]))
        return 1
    except Exception as exc:
        print("blad: %s" % exc)
        return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description="MPAGR - klucze API")
    parser.add_argument("--config", default=None)
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("list", help="lista kluczy").set_defaults(func=cmd_list)
    sub.add_parser("check", help="walidacja").set_defaults(func=cmd_check)

    gen = sub.add_parser("gen", help="wygeneruj klucz")
    gen.add_argument("--id", required=True)
    gen.add_argument("--team", default="default")
    gen.add_argument("--role", default="readonly", choices=sorted(ROLES))
    gen.add_argument("--description", default="")
    gen.add_argument("--key", default=None, help="uzyj wlasnego klucza")
    gen.add_argument("--url", default=None)
    gen.set_defaults(func=cmd_gen)

    hashed = sub.add_parser("hash", help="sha256 klucza")
    hashed.add_argument("secret")
    hashed.set_defaults(func=cmd_hash)

    test = sub.add_parser("test", help="test /me")
    test.add_argument("--key", required=True)
    test.add_argument("--url", default=None)
    test.add_argument("--timeout", type=float, default=5.0)
    test.set_defaults(func=cmd_test)

    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 1
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())