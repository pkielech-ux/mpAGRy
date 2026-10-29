"""Uwierzytelnianie i autoryzacja MPAGR: klucze API, sesje web, TACACS+ (RFC 8907).

Wersja 13 - kompletna (TacacsPacket w komplecie), naprawione:
  * TacacsPacket (byl usuniety w v12 -> NameError w _roundtrip)
  * authorize()/account(): arg_list zamiast args (UnboundLocalError)
  * account_login(): nigdy nie propaguje wyjatku (web login nie robi HTTP 500)
  * _roundtrip(): walidacja ciala po odszyfrowaniu (wykrywa ZLY KLUCZ) oraz tryb
    wyrozumialy dla serwerow, ktore zle oznaczaja typ odpowiedzi (lenient_type)

Tryby (auth.mode): tacacs | local | both | auto
Diagnostyka: python3 -m application.auth --probe HOST --key KLUCZ --user U --password P
"""
from __future__ import annotations

import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field

# ---------------------------------------------------------------- stale
TAC_PLUS_MAJOR = 0xC
TAC_PLUS_VERSION = (TAC_PLUS_MAJOR << 4) | 0x0
TAC_PLUS_AUTHEN, TAC_PLUS_AUTHOR, TAC_PLUS_ACCT = 0x01, 0x02, 0x03
TAC_PLUS_UNENCRYPTED = 0x01

AUTHEN_ACTION_LOGIN = 0x01
AUTHEN_TYPE_ASCII, AUTHEN_TYPE_PAP = 0x01, 0x02
AUTHEN_SERVICE_LOGIN = 0x01
AUTHEN_STATUS_PASS, AUTHEN_STATUS_FAIL = 0x01, 0x02
AUTHEN_STATUS_GETDATA, AUTHEN_STATUS_GETUSER, AUTHEN_STATUS_GETPASS = 0x03, 0x04, 0x05
AUTHEN_STATUS_ERROR = 0x07
AUTHOR_STATUS_PASS_ADD, AUTHOR_STATUS_PASS_REPL = 0x01, 0x02
AUTHOR_STATUS_FAIL, AUTHOR_STATUS_ERROR = 0x10, 0x11
ACCT_FLAG_START, ACCT_FLAG_STOP, ACCT_FLAG_UPDATE = 0x02, 0x04, 0x08

REPLY_NAMES = {1: "AUTHEN", 2: "AUTHEN_REPLY", 3: "AUTHOR", 4: "AUTHOR_REPLY",
               5: "ACCT", 6: "ACCT_REPLY"}
STATUS_NAMES = {1: "PASS", 2: "FAIL", 3: "GETDATA", 4: "GETUSER", 5: "GETPASS",
                6: "RESTART", 7: "ERROR", 0x21: "FOLLOW"}

ROLE_SCOPES = {
    "admin": ("read", "coa", "terminate", "shell", "admin"),
    "operator": ("read", "coa", "terminate", "shell"),
    "noc": ("read", "coa", "terminate"),
    "readonly": ("read",),
}


# ---------------------------------------------------------------- principal
@dataclass
class Principal:
    name: str
    method: str = "local"
    role: str = "readonly"
    team: str = "default"
    scopes: tuple = ()
    description: str = ""
    key_id: str | None = None
    login_time: float = field(default_factory=time.time)

    def allows(self, action: str) -> bool:
        if self.role == "admin":
            return True
        scopes = set(self.scopes or ROLE_SCOPES.get(self.role, ("read",)))
        return action in scopes

    def to_dict(self):
        return {"name": self.name, "method": self.method, "role": self.role,
                "team": self.team, "scopes": list(self.scopes or ()),
                "description": self.description, "key_id": self.key_id}

    def label(self):
        return self.name + (("@" + self.team) if self.team and self.team != "default" else "")


# ---------------------------------------------------------------- bledy
class TacacsError(Exception):
    """Blad transportu/protokolu - z surowym naglowkiem do diagnostyki."""

    def __init__(self, message, header=None, body=None):
        super().__init__(message)
        self.header = header
        self.body = body

    def hexdump(self):
        parts = []
        if self.header:
            parts.append("naglowek=%s" % binascii.hexlify(self.header).decode())
        if self.body:
            parts.append("body[0:32]=%s" % binascii.hexlify(self.body[:32]).decode())
        return " ".join(parts)


# ---------------------------------------------------------------- szyfrowanie
def tacacs_pad(session_id, key, version, seq_no, length):
    prev = hashlib.md5(struct.pack("!I", session_id) + key
                       + bytes([version, seq_no])).digest()
    pad = b""
    while len(pad) < length:
        pad += prev
        prev = hashlib.md5(prev).digest()
    return pad[:length]


def tacacs_xor(body, session_id, key, version, seq_no):
    if not body or not key:
        return body
    pad = tacacs_pad(session_id, key, version, seq_no, len(body))
    return bytes(a ^ b for a, b in zip(body, pad))


# ---------------------------------------------------------------- pakiet
class TacacsPacket:
    """Naglowek (12 B) + cialo; encode() szyfruje kluczem, from_header() odszyfrowuje."""

    __slots__ = ("type", "seq", "session", "body", "flags", "version")

    def __init__(self, type_, seq, session, body, flags=0, version=TAC_PLUS_VERSION):
        self.type = int(type_)
        self.seq = int(seq)
        self.session = int(session)
        self.body = body or b""
        self.flags = int(flags)
        self.version = int(version)

    def header(self):
        return struct.pack("!BBBBII", self.version, self.type, self.seq,
                           self.flags, self.session, len(self.body))

    def encode(self, key=b""):
        body = self.body
        if key and not (self.flags & TAC_PLUS_UNENCRYPTED):
            body = tacacs_xor(body, self.session, key, self.version, self.seq)
        return struct.pack("!BBBBII", self.version, self.type, self.seq,
                           self.flags, self.session, len(body)) + body

    @classmethod
    def from_header(cls, header, body=b"", key=b"", decrypt=True):
        if len(header) < 12:
            raise TacacsError("naglowek krotszy niz 12 B", header, body)
        version, type_, seq, flags, session, length = struct.unpack("!BBBBII", header[:12])
        plain = body or b""
        if decrypt and key and not (flags & TAC_PLUS_UNENCRYPTED):
            plain = tacacs_xor(plain, session, key, version, seq)
        return cls(type_, seq, session, plain, flags, version)

    @classmethod
    def decode(cls, header, body=b"", key=b""):
        return cls.from_header(header, body, key, decrypt=True)

    def __repr__(self):
        return "<TacacsPacket typ=%d(%s) seq=%d len=%d>" % (
            self.type, REPLY_NAMES.get(self.type, "?"), self.seq, len(self.body))


# ---------------------------------------------------------------- serwer
@dataclass
class TacacsServer:
    host: str
    port: int = 49
    key: bytes = b""
    timeout: float = 5.0
    secondary: bool = False

    def label(self):
        return "%s:%s" % (self.host, self.port)


# ---------------------------------------------------------------- klient
class TacacsClient:
    """Klient TACACS+: PAP/ASCII auth, authorization, accounting, tryb wyrozumialy."""

    def __init__(self, servers, logger=None, encrypt=True, timeout=5.0,
                 source="0.0.0.0", service="shell", authen_type=None,
                 lenient_type=True, version=TAC_PLUS_VERSION):
        self.servers = [s for s in (servers or []) if s]
        self.logger = logger
        self.encrypt = bool(encrypt)
        self.timeout = float(timeout)
        self.source = source
        self.service = service
        self.authen_type = str(authen_type).lower() if authen_type else None
        self.lenient_type = bool(lenient_type)
        self.version = int(version)

    # -------------------------------------------------- log / pomoc
    def _log(self, level, text):
        if self.logger:
            self.logger.display(level, text, "TACACS")

    @staticmethod
    def _session_id():
        return struct.unpack("!I", os.urandom(4))[0]

    @staticmethod
    def _looks_like_reply(type_, body):
        """Czy odszyfrowane cialo wyglada jak poprawna odpowiedz danego typu."""
        if not body:
            return False
        if type_ == TAC_PLUS_AUTHEN:
            return len(body) >= 6 and 1 <= body[0] <= 7
        if type_ == TAC_PLUS_AUTHOR:
            return len(body) >= 1 and body[0] in (AUTHOR_STATUS_PASS_ADD,
                                                 AUTHOR_STATUS_PASS_REPL,
                                                 AUTHOR_STATUS_FAIL, AUTHOR_STATUS_ERROR)
        if type_ == TAC_PLUS_ACCT:
            return len(body) >= 5
        return False

    # -------------------------------------------------- transport
    def _roundtrip(self, server, type_, seq, session, body, expect_type=None, lenient=None):
        flags = 0 if self.encrypt else TAC_PLUS_UNENCRYPTED
        expected = type_ + 1 if expect_type is None else expect_type
        lenient = self.lenient_type if lenient is None else lenient

        packet = TacacsPacket(type_, seq, session, body, flags, self.version)
        request = packet.encode(server.key)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(server.timeout or self.timeout)
        try:
            if self.source and self.source not in ("0.0.0.0", ""):
                sock.bind((self.source, 0))
            sock.connect((server.host, int(server.port)))
            sock.sendall(request)
            header = self._recv(sock, 12)
            version, rtype, rseq, rflags, rsession, length = struct.unpack("!BBBBII", header)
            raw = self._recv(sock, length) if length else b""
        except socket.timeout:
            raise TacacsError("%s: timeout (%ss) - brak odpowiedzi"
                              % (server.label(), server.timeout or self.timeout))
        except OSError as exc:
            raise TacacsError("%s: %s" % (server.label(), exc))
        finally:
            try:
                sock.close()
            except OSError:
                pass

        if (version >> 4) != TAC_PLUS_MAJOR:
            raise TacacsError("%s: nie-TACACS+ (wersja 0x%02x)" % (server.label(), version),
                              header, raw)

        reply_packet = TacacsPacket.from_header(header, raw, server.key, decrypt=True)
        plain = reply_packet.body

        # walidacja ciala: po odszyfrowaniu musi wygladac jak odpowiedz danego typu
        if server.key and not (rflags & TAC_PLUS_UNENCRYPTED) and not plain:
            raise TacacsError("%s: pusta odpowiedz (zly klucz?)" % server.label(),
                              header, raw)
        if server.key and not (rflags & TAC_PLUS_UNENCRYPTED) and \
                not self._looks_like_reply(type_, plain):
            raise TacacsError(
                "%s: cialo odpowiedzi nie wyglada jak %s po odszyfrowaniu "
                "(status=0x%02x) - ZLY KLUCZ wspoldzielony lub serwer nie jest TACACS+"
                % (server.label(), REPLY_NAMES.get(expected, str(expected)),
                   plain[0] if plain else 0), header, raw)

        if rtype != expected:
            sane = self._looks_like_reply(type_, plain)
            echo = (rtype == type_)
            if lenient and sane and rseq == seq + 1:
                self._log("e1", "%s: typ %d (%s) zamiast %d (%s), cialo poprawne "
                                "- akceptuje (lenient_type)" % (
                                    server.label(), rtype, REPLY_NAMES.get(rtype, "?"),
                                    expected, REPLY_NAMES.get(expected, "?")))
                reply_packet.type = expected
            else:
                hint = ("serwer odeslal nasz pakiet - zly klucz lub proxy" if echo
                        else "cialo nie deszyfruje sie kluczem - ZLY KLUCZ wspoldzielony")
                raise TacacsError("%s: typ %d (%s) zamiast %d (%s); %s"
                                  % (server.label(), rtype, REPLY_NAMES.get(rtype, "?"),
                                     expected, REPLY_NAMES.get(expected, "?"), hint),
                                  header, raw)

        if rseq != seq + 1:
            raise TacacsError("%s: seq_no %d, oczekiwano %d"
                              % (server.label(), rseq, seq + 1), header, raw)
        return reply_packet

    @staticmethod
    def _recv(sock, size):
        chunks, remaining = [], size
        while remaining > 0:
            chunk = sock.recv(remaining)
            if not chunk:
                raise TacacsError("polaczenie zamkniete przez serwer")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _try_all(self, func):
        errors = []
        for server in self.servers:
            try:
                return func(server)
            except TacacsError as exc:
                detail = str(exc)
                if exc.hexdump():
                    detail += " [" + exc.hexdump() + "]"
                errors.append(detail)
                self._log("e3", detail)
        raise TacacsError("; ".join(errors) or "brak serwerow TACACS")

    # -------------------------------------------------- AUTHEN
    @staticmethod
    def _authen_start(user, port, rem_addr, authen_type, data=b""):
        user_b, port_b, addr_b = user.encode(), port.encode(), rem_addr.encode()
        return (struct.pack("!BBBBBBBB", AUTHEN_ACTION_LOGIN, 0x01, authen_type,
                            AUTHEN_SERVICE_LOGIN, len(user_b), len(port_b),
                            len(addr_b), len(data))
                + user_b + port_b + addr_b + data)

    @staticmethod
    def _authen_continue(data):
        return struct.pack("!HHB", 0, len(data), 0) + data

    @staticmethod
    def _parse_authen_reply(body):
        if len(body) < 6:
            raise TacacsError("odpowiedz AUTHEN_REPLY krotsza niz 6 B", None, body)
        status, _flags, msg_len, data_len = struct.unpack("!BBHH", body[:6])
        msg = body[6:6 + msg_len].decode(errors="replace")
        data = body[6 + msg_len:6 + msg_len + data_len].decode(errors="replace")
        return status, msg, data

    def authenticate(self, user, password, port="shell", rem_addr="0.0.0.0",
                     authen_type=None):
        """(True/False, opis); TacacsError gdy serwery nie odpowiadaja/lamia protokol."""
        forced = authen_type or self.authen_type
        kinds = [str(forced).lower()] if forced else ["pap", "ascii"]
        last = None
        for kind in kinds:
            try:
                ok, msg = self._authenticate_kind(user, password, port, rem_addr, kind)
                self._log("2v", "authentication %s (%s) -> %s"
                          % (user, kind, "PASS" if ok else "FAIL"))
                return ok, msg
            except TacacsError as exc:
                last = exc
                self._log("e3", "authentication %s (%s): %s" % (user, kind, exc))
        raise last or TacacsError("authentication: brak odpowiedzi")

    def _authenticate_kind(self, user, password, port, rem_addr, kind):
        pap = kind == "pap"

        def attempt(server):
            session = self._session_id()
            body = self._authen_start(user, port, rem_addr,
                                      AUTHEN_TYPE_PAP if pap else AUTHEN_TYPE_ASCII,
                                      password.encode() if pap else b"")
            reply = self._roundtrip(server, TAC_PLUS_AUTHEN, 1, session, body)
            status, msg, _ = self._parse_authen_reply(reply.body)
            rounds = 0
            while status in (AUTHEN_STATUS_GETUSER, AUTHEN_STATUS_GETPASS,
                             AUTHEN_STATUS_GETDATA) and rounds < 4:
                rounds += 1
                answer = user if status == AUTHEN_STATUS_GETUSER else password
                reply = self._roundtrip(server, TAC_PLUS_AUTHEN, reply.seq + 1, session,
                                        self._authen_continue(str(answer).encode()))
                status, msg, _ = self._parse_authen_reply(reply.body)
            if status == AUTHEN_STATUS_ERROR:
                raise TacacsError("%s: serwer zwrocil ERROR (%s)" % (server.label(), msg))
            if status not in (AUTHEN_STATUS_PASS, AUTHEN_STATUS_FAIL):
                raise TacacsError("%s: status %d (%s)" % (server.label(), status,
                                                          STATUS_NAMES.get(status, "?")))
            return status == AUTHEN_STATUS_PASS, msg

        return self._try_all(attempt)

    # -------------------------------------------------- AUTHOR
    def authorize(self, user, args=(), port="shell", rem_addr="0.0.0.0"):
        def attempt(server):
            session = self._session_id()
            arg_list = [str(a) for a in (args or ())]
            arg_lens = bytes(len(a.encode()) for a in arg_list[:255])
            body = (struct.pack("!BBBBBBBB", 0x01, 0x01, AUTHEN_TYPE_PAP,
                                AUTHEN_SERVICE_LOGIN, len(user.encode()),
                                len(port.encode()), len(rem_addr.encode()), len(arg_list))
                    + arg_lens + user.encode() + port.encode() + rem_addr.encode()
                    + b"".join(a.encode() for a in arg_list))
            reply = self._roundtrip(server, TAC_PLUS_AUTHOR, 1, session, body)
            return reply.body[:1] in (bytes([AUTHOR_STATUS_PASS_ADD]),
                                      bytes([AUTHOR_STATUS_PASS_REPL]))

        try:
            return self._try_all(attempt)
        except TacacsError as exc:
            self._log("e3", "authorization: %s" % exc)
            raise

    # -------------------------------------------------- ACCT
    def account(self, user, flags, args=(), port="shell", rem_addr="0.0.0.0"):
        def attempt(server):
            session = self._session_id()
            arg_list = [str(a) for a in (args or ())]
            arg_lens = bytes(len(a.encode()) for a in arg_list[:255])
            body = (struct.pack("!BBBBBBBBB", flags, 0x01, 0x01, AUTHEN_TYPE_PAP,
                                AUTHEN_SERVICE_LOGIN, len(user.encode()),
                                len(port.encode()), len(rem_addr.encode()), len(arg_list))
                    + arg_lens + user.encode() + port.encode() + rem_addr.encode()
                    + b"".join(a.encode() for a in arg_list))
            reply = self._roundtrip(server, TAC_PLUS_ACCT, 1, session, body)
            return bool(reply.body)

        try:
            return self._try_all(attempt)
        except TacacsError as exc:
            self._log("e3", "accounting: %s" % exc)
            return False


# ---------------------------------------------------------------- sesje web
class SessionManager:
    """Bezstanowe sesje: base64(json).hmac_sha256 w cookie httponly."""

    def __init__(self, secret, ttl=43200, cookie="mpagr_sid", secure=False):
        self.secret = str(secret or "zmien-mnie").encode()
        self.ttl = int(ttl)
        self.cookie = cookie
        self.secure = bool(secure)

    def _sign(self, payload):
        return hmac.new(self.secret, payload, hashlib.sha256).hexdigest()

    def create(self, principal):
        data = principal.to_dict()
        data.update({"exp": time.time() + self.ttl})
        payload = base64.urlsafe_b64encode(
            json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")
        return "%s.%s" % (payload, self._sign(payload.encode()))

    def verify(self, token):
        if not token or "." not in token:
            return None
        payload, signature = token.rsplit(".", 1)
        if not hmac.compare_digest(self._sign(payload.encode()), signature):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (ValueError, TypeError):
            return None
        if data.get("exp", 0) < time.time():
            return None
        return Principal(name=data.get("name", "?"), method="session",
                         role=data.get("role", "readonly"), team=data.get("team", "default"),
                         scopes=tuple(data.get("scopes") or ()),
                         description=data.get("description", ""), key_id=data.get("key_id"))


# ---------------------------------------------------------------- fasada
class AuthManager:
    def __init__(self, config, logger=None):
        cfg = config or {}
        self.logger = logger
        self.cfg = cfg.get("auth", {}) or {}
        self.enabled = bool(self.cfg.get("enabled", True))
        self.mode = str(self.cfg.get("mode", "tacacs")).lower()
        self.fallback_local = bool(self.cfg.get("fallback_local", True))
        self.fallback_on_deny = bool(self.cfg.get("fallback_on_deny", False))
        self.group = self.cfg.get("group") or None
        self.local_users = {}
        for entry in (self.cfg.get("local_users") or []):
            name = entry.get("user") or entry.get("username")
            if name:
                self.local_users[str(name).lower()] = dict(entry)

        self.keys = [self._key_entry(k) for k in ((cfg.get("api") or {}).get("keys") or [])]
        self.sessions = SessionManager(
            secret=self.cfg.get("session_secret") or os.environ.get("MPAGR_SESSION_SECRET")
            or "mpagr-%s" % (cfg.get("_path") or "local"),
            ttl=int(self.cfg.get("session_ttl", 43200)),
            cookie=self.cfg.get("cookie", "mpagr_sid"),
            secure=bool(self.cfg.get("cookie_secure", False)))

        tac = cfg.get("tacacs", {}) or {}
        self.tacacs_enabled = bool(tac.get("enabled", False))
        servers = []
        for entry in (tac.get("servers") or []):
            if not entry.get("host"):
                continue
            servers.append(TacacsServer(
                host=entry["host"], port=int(entry.get("port", 49)),
                key=str(entry.get("key", "")).encode(),
                timeout=float(entry.get("timeout", tac.get("timeout", 5))),
                secondary=bool(entry.get("secondary"))))
        self.tacacs = (TacacsClient(
            servers, logger, encrypt=bool(tac.get("encrypt", True)),
            timeout=float(tac.get("timeout", 5)), source=tac.get("source", "0.0.0.0"),
            service=tac.get("service", "shell"), authen_type=tac.get("authen_type"),
            lenient_type=bool(tac.get("lenient_type", True)),
            version=int(tac.get("version", TAC_PLUS_VERSION)))
            if (servers and self.tacacs_enabled) else None)
        self.accounting = bool(tac.get("accounting", True))
        self.authorization = bool(tac.get("authorization", False))

    # -------------------------------------------------- klucze API
    def _key_entry(self, entry):
        entry = dict(entry or {})
        role = str(entry.get("role", "readonly")).lower()
        scopes = entry.get("scopes")
        entry["_role"] = role
        entry["_scopes"] = tuple(scopes if scopes is not None
                                 else ROLE_SCOPES.get(role, ("read",)))
        return entry

    @staticmethod
    def _hash(value):
        return hashlib.sha256(str(value).encode()).hexdigest()

    def identify_api_key(self, key):
        if not key:
            return None
        for entry in self.keys:
            if entry.get("enabled") is False:
                continue
            expected = entry.get("sha256") or entry.get("key")
            if not expected:
                continue
            expected = str(expected)
            if expected.startswith("sha256:"):
                expected = expected[7:]
            ok = (hmac.compare_digest(expected.lower(), self._hash(key))
                  if len(expected) == 64 else hmac.compare_digest(expected, str(key)))
            if ok:
                return Principal(name=entry.get("id") or entry.get("team") or "api-key",
                                 method="api-key", role=entry["_role"],
                                 team=entry.get("team", "default"),
                                 scopes=entry["_scopes"],
                                 description=entry.get("description", ""),
                                 key_id=entry.get("id"))
        return None

    def keys_public(self):
        return [{"id": e.get("id"), "team": e.get("team"), "role": e["_role"],
                 "scopes": list(e["_scopes"]), "description": e.get("description", ""),
                 "enabled": e.get("enabled", True),
                 "has_key": bool(e.get("key") or e.get("sha256"))} for e in self.keys]

    # -------------------------------------------------- logowanie
    def log(self, level, text):
        if getattr(self, "logger", None) is not None:
            self.logger.display(level, text, "AUTH")

    def _local_enabled(self):
        return self.mode in ("local", "both") or self.fallback_local or self.tacacs is None

    def _tacacs_enabled(self):
        return (self.tacacs is not None and self.enabled
                and self.mode in ("tacacs", "both", "auto"))

    def _local_principal(self, user, password):
        entry = self.local_users.get(str(user).lower())
        if not entry or entry.get("enabled") is False:
            return None
        role = str(entry.get("role", "operator")).lower()
        scopes = tuple(entry.get("scopes") or ROLE_SCOPES.get(role, ("read",)))
        stored = str(entry.get("password_sha256") or "")
        if stored.startswith("sha256:"):
            stored = stored[7:]
        stored = stored.strip().lower()
        if stored and len(stored) == 64 and hmac.compare_digest(stored, self._hash(password)):
            return Principal(name=user, method="local", role=role,
                             team=entry.get("team", "default"), scopes=scopes,
                             description=entry.get("description", "lokalny (sha256)"))
        plain = entry.get("password")
        if plain is not None and hmac.compare_digest(str(plain), str(password)):
            return Principal(name=user, method="local", role=role,
                             team=entry.get("team", "default"), scopes=scopes,
                             description=entry.get("description", "lokalny (plain)"))
        return None

    def _tacacs_principal(self, user, password, rem_addr, port):
        ok, _msg = self.tacacs.authenticate(user, password, port=port, rem_addr=rem_addr)
        if not ok:
            return None
        if self.authorization:
            args = ["service=" + self.tacacs.service]
            if self.group:
                args.append("group=" + self.group)
            if not self.tacacs.authorize(user, args, port=port, rem_addr=rem_addr):
                self.log("e1", "TACACS: brak autoryzacji dla %s" % user)
                return None
        role = "operator"
        return Principal(name=user, method="tacacs", role=role, team=self.group or "default",
                         scopes=ROLE_SCOPES[role], description="tacacs+")

    def authenticate(self, user, password, rem_addr="", port="web"):
        """Principal albo None. Kolejnosc wg auth.mode; fallback lokalny na bledach TACACS."""
        if not self.enabled:
            return Principal(name=user or "anonymous", method="disabled", role="admin",
                             scopes=ROLE_SCOPES["admin"], description="auth wylaczone")
        user = str(user or "").strip()
        if not user or password is None:
            self.log("e1", "login FAIL: brak uzytkownika/hasla")
            return None

        tacacs_error = None
        if self._tacacs_enabled():
            try:
                principal = self._tacacs_principal(user, password, rem_addr, port)
            except TacacsError as exc:
                tacacs_error = str(exc)
                self.log("e1", "TACACS: %s" % tacacs_error)
            else:
                if principal is not None:
                    self.log("i", "login OK (tacacs) %s z %s" % (user, rem_addr or "-"))
                    return principal
                self.log("e1", "login FAIL (tacacs) %s - serwer odmowil" % user)
                if not self.fallback_on_deny:
                    return None
        elif self.tacacs is None:
            self.log("2v", "TACACS nieaktywny - logowanie lokalne")

        if self._local_enabled():
            principal = self._local_principal(user, password)
            if principal is not None:
                self.log("i", "login OK (local) %s z %s" % (user, rem_addr or "-"))
                return principal
            self.log("e1", "login FAIL (local) %s z %s - zle haslo lub brak konta"
                     % (user, rem_addr or "-"))
        self.log("e1", "login FAIL %s z %s%s" % (user, rem_addr or "-",
                                                 " (TACACS blad)" if tacacs_error else ""))
        return None

    def local_principal(self, name=None, role="admin"):
        """Principal konsoli lokalnej (shell) - do audytu i TACACS accounting."""
        if name is None:
            try:
                name = getpass.getuser()
            except Exception:
                name = "local-console"
        return Principal(name=name, method="local", role=role,
                         scopes=ROLE_SCOPES.get(role, ("read",)),
                         description="konsola lokalna")

    # -------------------------------------------------- accounting
    def account_command(self, principal, command, args="", status="ok", **kwargs):
        """Raport komendy: log + TACACS accounting. Nigdy nie rzuca wyjatku."""
        who = principal.label() if principal else "anon"
        command = str(command or "")
        arguments = "" if args is None else str(args)
        status = str(status or "ok")
        message = "cmd [%s] %s %s (%s)" % (who, command, arguments, status)
        emit = getattr(self, "log", None)
        if callable(emit):
            emit("p1", message)
        tacacs = getattr(self, "tacacs", None)
        if not (getattr(self, "accounting", False) and tacacs is not None and principal):
            return False
        records = ["service=" + str(getattr(tacacs, "service", "shell")),
                   "cmd=" + command, "cmd-arg=" + arguments, "status=" + status]
        try:
            return bool(tacacs.account(principal.name, ACCT_FLAG_STOP, records,
                                       port=(principal.method or "web")))
        except Exception as exc:
            if callable(emit):
                emit("e3", "accounting: %s" % exc)
            return False

    def account_login(self, principal, action="start", rem_addr=""):
        """Accounting logowania: NIGDY nie wywala logowania (HTTP 200 gdy TACACS padnie)."""
        tacacs = getattr(self, "tacacs", None)
        if not (getattr(self, "accounting", False) and tacacs is not None
                and principal is not None):
            return False
        flags = ACCT_FLAG_START if action == "start" else ACCT_FLAG_STOP
        records = ["service=" + str(getattr(tacacs, "service", "shell")),
                   "reason=" + str(action)]
        try:
            return bool(tacacs.account(principal.name, flags, records,
                                       port=(principal.method or "web"),
                                       rem_addr=rem_addr))
        except Exception as exc:
            emit = getattr(self, "log", None)
            if callable(emit):
                emit("e3", "account_login: %s" % exc)
            return False

    def health(self):
        tacacs = getattr(self, "tacacs", None)
        return {"enabled": self.enabled, "mode": self.mode,
                "fallback_local": self.fallback_local,
                "tacacs": bool(tacacs),
                "tacacs_servers": [s.label() for s in (tacacs.servers if tacacs else [])],
                "lenient_type": bool(getattr(tacacs, "lenient_type", None)),
                "api_keys": len([k for k in self.keys if k.get("enabled", True)]),
                "local_users": sorted(self.local_users)}


# ---------------------------------------------------------------- probe CLI
def probe(host, key="", port=49, user="", password="", timeout=5.0,
          authen_type=None, version=TAC_PLUS_VERSION):
    """AUTHEN do serwera + pelna diagnostyka (hex zadania/odpowiedzi, deszyfrowanie)."""
    server = TacacsServer(host=host, port=int(port), key=str(key).encode(),
                          timeout=float(timeout))
    client = TacacsClient([server], None, encrypt=bool(key), authen_type=authen_type,
                          lenient_type=False, version=version)
    kind = (authen_type or "pap").lower()
    pap = kind == "pap"
    session = client._session_id()
    body = client._authen_start(user, "probe", "0.0.0.0",
                                AUTHEN_TYPE_PAP if pap else AUTHEN_TYPE_ASCII,
                                password.encode() if pap else b"")
    request = TacacsPacket(TAC_PLUS_AUTHEN, 1, session, body,
                           0 if key else TAC_PLUS_UNENCRYPTED, version)
    print("=> %s  user=%r  klucz=%s  authen=%s  wersja=0x%02x"
          % (server.label(), user, "ustawiony" if key else "brak", kind, version))
    print("   zadanie : naglowek=%s  body(len=%d)=%s"
          % (binascii.hexlify(request.header()).decode(), len(body),
             binascii.hexlify(body[:32]).decode()))
    try:
        reply = client._roundtrip(server, TAC_PLUS_AUTHEN, 1, session, body, lenient=False)
    except TacacsError as exc:
        print("<= BLAD: %s" % exc)
        if exc.header:
            version_r, rtype_r, seq_r, flags_r, sess_r, length_r = struct.unpack(
                "!BBBBII", exc.header)
            print("   odpowiedz: typ=%d (%s) seq=%d len=%d flags=0x%02x"
                  % (rtype_r, REPLY_NAMES.get(rtype_r, "?"), seq_r, length_r, flags_r))
            if key and exc.body:
                plain = tacacs_xor(exc.body, sess_r, server.key, version_r, seq_r)
                print("   po deszyfrowaniu: %s" % binascii.hexlify(plain[:16]).decode())
                print("   wniosek: %s" % ("cialo wyglada poprawnie - serwer mylnie "
                                          "oznacza typ (lenient_type to obsluzy)"
                                          if client._looks_like_reply(TAC_PLUS_AUTHEN, plain)
                                          else "cialo NIE deszyfruje sie - ZLY KLUCZ"))
        return 2
    status, msg, data = TacacsClient._parse_authen_reply(reply.body)
    print("<= typ=%d (%s) seq=%d len=%d"
          % (reply.type, REPLY_NAMES.get(reply.type, "?"), reply.seq, len(reply.body)))
    print("   status=%d (%s) msg=%r%s"
          % (status, STATUS_NAMES.get(status, "?"), msg,
             (" data=%r" % data) if data else ""))
    return 0 if status in (AUTHEN_STATUS_PASS, AUTHEN_STATUS_FAIL) else 1


def _main(argv):
    opts = {"host": None, "key": os.environ.get("MPAGR_TACACS_KEY", ""), "port": 49,
            "user": "", "password": "", "timeout": 5.0, "authen": None,
            "version": TAC_PLUS_VERSION}
    alias = {"username": "user", "pass": "password"}
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg in ("-h", "--help"):
            print(__doc__)
            return 0
        if arg == "--probe":
            opts["host"] = argv[index + 1] if index + 1 < len(argv) else None
            index += 2
            continue
        if arg.startswith("--") and index + 1 < len(argv):
            name, value = alias.get(arg[2:], arg[2:]), argv[index + 1]
            if name in ("key", "user", "password", "authen"):
                opts[name] = value
            elif name == "port":
                opts["port"] = int(value)
            elif name == "timeout":
                opts["timeout"] = float(value)
            elif name == "version":
                opts["version"] = int(value, 0)
            else:
                print("nieznany argument: %s" % arg)
                return 2
            index += 2
            continue
        index += 1
    if not opts["host"]:
        print(__doc__)
        print("\nprzyklad:")
        print("  python3 -m application.auth --probe 172.31.8.121 "
              "--key \"$MPAGR_TACACS_KEY\" --user admin --password HASLO")
        return 2
    return probe(opts["host"], opts["key"], opts["port"], opts["user"],
                 opts["password"], opts["timeout"], opts["authen"], opts["version"])


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
