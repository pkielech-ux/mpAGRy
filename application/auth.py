"""Uwierzytelnianie i autoryzacja MPAGR.

Tryby (auth.mode):
  "pam"     (DOMYSLNIE) - konta systemowe Linux (PAM) -> local_users
  "chain"               - PAM -> local_users -> TACACS+
  "local"               - tylko auth.local_users
  "tacacs"              - TACACS+ -> local_users

PAM (v17):
  * conversation alokuje odpowiedzi przez libc.malloc() - libpam robi na nich
    free(); alokacja pamiecia Pythona konczyla sie "free(): invalid pointer"
    i procesem ubicznym przez SIGABRT (exit 134)
  * kazdy wyjatek w callbacku -> PAM_CONV_ERR (nigdy PAM_SUCCESS)
  * domyslnie weryfikacja w SUBPROCESIE (auth.pam.isolated=true): nawet jesli
    modul PAM zawiedzie pamiec, ginie tylko helper, nie MPAGR
  * --pam-test pokazuje wynik per usluga (mpagr / login / common-auth)

TACACS+ (opcjonalny): dialog na jednym polaczeniu, odpowiedzi walidowane po
tresci (tac_plus wysyla AUTHEN jako type=1), sanityzacja pol.

CLI:
  python3 -m application.auth --hash HASLO
  python3 -m application.auth --check-local USER HASLO
  python3 -m application.auth --pam-test USER
  python3 -m application.auth --groups USER
  python3 -m application.auth --probe HOST --key K --user U --password P
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.util
import getpass
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass, field

# ---------------------------------------------------------------- TACACS+ stale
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

REPLY_NAMES = {1: "AUTHEN", 2: "AUTHEN_REPLY", 3: "AUTHOR/ACCT", 4: "AUTHOR_REPLY",
               5: "ACCT", 6: "ACCT_REPLY"}
STATUS_NAMES = {1: "PASS", 2: "FAIL", 3: "GETDATA", 4: "GETUSER", 5: "GETPASS",
                6: "RESTART", 7: "ERROR", 0x21: "FOLLOW"}

# ---------------------------------------------------------------- PAM stale
PAM_SUCCESS = 0
PAM_OPEN_ERR = 1
PAM_SYMBOL_ERR = 2
PAM_SERVICE_ERR = 3
PAM_SYSTEM_ERR = 4
PAM_BUF_ERR = 5
PAM_PERM_DENIED = 6
PAM_AUTH_ERR = 7
PAM_CRED_INSUFFICIENT = 8
PAM_AUTHINFO_UNAVAIL = 9
PAM_USER_UNKNOWN = 10
PAM_MAXTRIES = 11
PAM_NEW_AUTHTOK_REQD = 12
PAM_ACCT_EXPIRED = 13
PAM_SESSION_ERR = 14
PAM_CRED_UNAVAIL = 15
PAM_CRED_EXPIRED = 16
PAM_CRED_ERR = 17
PAM_NO_MODULE_DATA = 18
PAM_CONV_ERR = 19
PAM_AUTHTOK_ERR = 20

PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4

PAM_NAMES = {
    PAM_SUCCESS: "SUCCESS",
    PAM_OPEN_ERR: "OPEN_ERR (brak /etc/pam.d/<usluga>)",
    PAM_SYMBOL_ERR: "SYMBOL_ERR",
    PAM_SERVICE_ERR: "SERVICE_ERR",
    PAM_SYSTEM_ERR: "SYSTEM_ERR",
    PAM_BUF_ERR: "BUF_ERR",
    PAM_PERM_DENIED: "PERM_DENIED",
    PAM_AUTH_ERR: "AUTH_ERR (zle haslo)",
    PAM_CRED_INSUFFICIENT: "CRED_INSUFFICIENT",
    PAM_AUTHINFO_UNAVAIL: "AUTHINFO_UNAVAIL (brak dostepu do /etc/shadow?)",
    PAM_USER_UNKNOWN: "USER_UNKNOWN (brak konta w systemie)",
    PAM_MAXTRIES: "MAXTRIES",
    PAM_NEW_AUTHTOK_REQD: "NEW_AUTHTOK_REQD",
    PAM_ACCT_EXPIRED: "ACCT_EXPIRED",
    PAM_SESSION_ERR: "SESSION_ERR",
    PAM_CRED_UNAVAIL: "CRED_UNAVAIL",
    PAM_CRED_EXPIRED: "CRED_EXPIRED",
    PAM_CRED_ERR: "CRED_ERR",
    PAM_NO_MODULE_DATA: "NO_MODULE_DATA",
    PAM_CONV_ERR: "CONV_ERR (blad dialogu)",
    PAM_AUTHTOK_ERR: "AUTHTOK_ERR",
}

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
    method: str = "local"           # pam | local | tacacs | api-key | session | disabled
    role: str = "readonly"
    team: str = "default"
    scopes: tuple = ()
    description: str = ""
    key_id: str | None = None
    groups: tuple = ()
    login_time: float = field(default_factory=time.time)

    def allows(self, action: str) -> bool:
        if self.role == "admin":
            return True
        return action in set(self.scopes or ROLE_SCOPES.get(self.role, ("read",)))

    def to_dict(self):
        return {"name": self.name, "method": self.method, "role": self.role,
                "team": self.team, "scopes": list(self.scopes or ()),
                "description": self.description, "key_id": self.key_id,
                "groups": list(self.groups or ())}

    def label(self):
        return self.name + (("@" + self.team) if self.team and self.team != "default" else "")


# ---------------------------------------------------------------- pomoc
class TacacsError(Exception):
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


def sanitize(value, limit=254, default=""):
    """Tylko ASCII 32..126 - chroni pola TACACS+ przed smieciami binarnymi."""
    text = "" if value is None else str(value)
    text = "".join(ch for ch in text if 32 <= ord(ch) < 127).strip()
    return text[:limit] if text else default


def sha256_hex(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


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


# ---------------------------------------------------------------- libc (malloc)
_LIBC = None


def libc():
    """libc z malloc/free - TYLKO tak wolno alokowac pam_response (libpam zwalnia)."""
    global _LIBC
    if _LIBC is not None:
        return _LIBC
    for name in (ctypes.util.find_library("c"), "libc.so.6", "libc.so"):
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            continue
        lib.malloc.restype = ctypes.c_void_p
        lib.malloc.argtypes = [ctypes.c_size_t]
        lib.free.restype = None
        lib.free.argtypes = [ctypes.c_void_p]
        lib.memset.restype = ctypes.c_void_p
        lib.memset.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t]
        lib.memmove.restype = ctypes.c_void_p
        lib.memmove.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        _LIBC = lib
        return _LIBC
    raise RuntimeError("libc z malloc() niedostepna")


# ---------------------------------------------------------------- PAM (ctypes)
class _PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class _PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_void_p), ("resp_retcode", ctypes.c_int)]


_PAM_CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int,
                             ctypes.POINTER(ctypes.POINTER(_PamMessage)),
                             ctypes.POINTER(ctypes.POINTER(_PamResponse)),
                             ctypes.c_void_p)


class _PamConv(ctypes.Structure):
    _fields_ = [("conv", _PAM_CONV), ("appdata_ptr", ctypes.c_void_p)]


class PamAuthenticator:
    """Weryfikacja konta systemowego Linux przez libpam (ctypes).

    isolated=True (domyslnie): weryfikacja w subprocesie - awaria modulu PAM
    nie zabija procesu MPAGR.
    """

    def __init__(self, cfg=None, logger=None):
        cfg = cfg or {}
        self.cfg = cfg
        self.logger = logger
        self.enabled = bool(cfg.get("enabled", True))
        self.isolated = bool(cfg.get("isolated", True))
        self.isolated_timeout = float(cfg.get("isolated_timeout", 15))
        self.service = sanitize(cfg.get("service", "mpagr"), 64, "mpagr")
        services = cfg.get("services") or []
        self.services = [self.service] + [sanitize(s, 64) for s in services if s]
        for fallback in ("login", "common-auth", "system-auth"):
            if fallback not in self.services:
                self.services.append(fallback)
        self._lib = None
        self._libc = None
        self.load_error = None
        if self.enabled:
            self._lib = self._load()
            try:
                self._libc = libc()
            except RuntimeError as exc:
                self.load_error = str(exc)
                self._lib = None
        self.available = self._lib is not None

    # ---------------------------------------------- ladowanie libpam
    def _load(self):
        candidates = []
        found = ctypes.util.find_library("pam")
        if found:
            candidates.append(found)
        candidates += ["libpam.so.0", "libpam.so"]
        for name in candidates:
            try:
                lib = ctypes.CDLL(name)
            except OSError:
                continue
            try:
                lib.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                                          ctypes.POINTER(_PamConv),
                                          ctypes.POINTER(ctypes.c_void_p)]
                lib.pam_start.restype = ctypes.c_int
                lib.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.pam_authenticate.restype = ctypes.c_int
                lib.pam_acct_mgmt.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.pam_acct_mgmt.restype = ctypes.c_int
                lib.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.pam_end.restype = ctypes.c_int
                lib.pam_strerror.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.pam_strerror.restype = ctypes.c_char_p
            except AttributeError as exc:
                self.load_error = "%s: niekompletne API (%s)" % (name, exc)
                continue
            return lib
        self.load_error = self.load_error or "libpam nie znaleziona (apt install libpam0g)"
        return None

    def _strerror(self, handle, code):
        try:
            text = self._lib.pam_strerror(handle, code) if self._lib else None
            if text:
                return text.decode(errors="replace")
        except Exception:
            pass
        return PAM_NAMES.get(code, "kod %d" % code)

    # ---------------------------------------------- conversation (malloc!)
    def _build_conversation(self, user, password):
        """Callback PAM. Odpowiedzi MUSZA byc z malloc - libpam je zwalnia."""

        def conversation(num_msg, msg_array, resp_array, appdata):
            try:
                if not msg_array or not resp_array or num_msg <= 0:
                    return PAM_CONV_ERR
                messages = msg_array[0]
                if not messages:
                    return PAM_CONV_ERR

                size = ctypes.sizeof(_PamResponse) * num_msg
                raw = self._libc.malloc(size)
                if not raw:
                    return PAM_BUF_ERR
                self._libc.memset(raw, 0, size)
                responses = ctypes.cast(raw, ctypes.POINTER(_PamResponse))

                for index in range(num_msg):
                    style = messages[index].msg_style
                    if style == PAM_PROMPT_ECHO_OFF:
                        value = password
                    elif style == PAM_PROMPT_ECHO_ON:
                        value = user
                    else:                     # TEXT_INFO / ERROR_MSG -> resp = NULL
                        continue
                    data = ("" if value is None else str(value)).encode("utf-8", "replace")
                    buffer = self._libc.malloc(len(data) + 1)
                    if not buffer:
                        self._free_responses(responses, index)
                        self._libc.free(raw)
                        return PAM_BUF_ERR
                    self._libc.memmove(buffer, data + b"\x00", len(data) + 1)
                    responses[index].resp = buffer
                    responses[index].resp_retcode = 0

                resp_array[0] = responses
                return PAM_SUCCESS
            except BaseException:
                return PAM_CONV_ERR

        return _PAM_CONV(conversation)

    def _free_responses(self, responses, upto):
        for index in range(upto):
            pointer = responses[index].resp
            if pointer:
                self._libc.free(pointer)
                responses[index].resp = None

    # ---------------------------------------------- jedna proba uslugi (in-process)
    def _pam_check(self, user, password, service):
        if self._lib is None or self._libc is None:
            return PAM_SYSTEM_ERR, "libpam/libc niedostepne"

        callback = self._build_conversation(user, password)
        conv = _PamConv(callback, None)
        handle = ctypes.c_void_p()
        code = self._lib.pam_start(str(service).encode(), user.encode(),
                                   ctypes.byref(conv), ctypes.byref(handle))
        if code != PAM_SUCCESS:
            return code, "pam_start(%s): %s" % (service, self._strerror(handle, code))
        try:
            code = self._lib.pam_authenticate(handle, 0)
            if code != PAM_SUCCESS:
                return code, self._strerror(handle, code)
            code = self._lib.pam_acct_mgmt(handle, 0)
            if code not in (PAM_SUCCESS, PAM_NEW_AUTHTOK_REQD):
                return code, "acct_mgmt: %s" % self._strerror(handle, code)
            return PAM_SUCCESS, "ok"
        finally:
            try:
                self._lib.pam_end(handle, code)
            except Exception:
                pass

    # ---------------------------------------------- jedna proba uslugi (subproces)
    def _pam_check_isolated(self, user, password, service):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        command = [sys.executable, "-m", "application.auth", "--pam-verify", user,
                   "--service", str(service)]
        env = dict(os.environ)
        env["PYTHONPATH"] = root + ((os.pathsep + env["PYTHONPATH"])
                                    if env.get("PYTHONPATH") else "")
        try:
            proc = subprocess.run(command, input=str(password or "") + "\n",
                                  capture_output=True, text=True,
                                  timeout=self.isolated_timeout, cwd=root, env=env)
        except subprocess.TimeoutExpired:
            return PAM_SYSTEM_ERR, "PAM helper: timeout (%ss)" % self.isolated_timeout
        except OSError as exc:
            return PAM_SYSTEM_ERR, "PAM helper: %s" % exc

        payload = None
        for line in reversed((proc.stdout or "").strip().splitlines()):
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    payload = json.loads(stripped)
                    break
                except ValueError:
                    continue
        if payload is None:
            tail = (proc.stderr or "").strip().splitlines()
            return PAM_SYSTEM_ERR, ("PAM helper rc=%s %s"
                                    % (proc.returncode, tail[-1] if tail else ""))
        return int(payload.get("code", PAM_SYSTEM_ERR)), str(payload.get("detail", ""))

    def _check(self, user, password, service):
        if self.isolated:
            return self._pam_check_isolated(user, password, service)
        return self._pam_check(user, password, service)

    # ---------------------------------------------- publiczne
    def authenticate(self, user, password, services=None):
        """(True/False, opis, kod, usluga)."""
        user = sanitize(user, 254)
        if not user or password is None:
            return False, "brak uzytkownika/hasla", PAM_AUTH_ERR, None
        if not self.enabled:
            return False, "PAM wylaczony w konfiguracji", PAM_SERVICE_ERR, None
        if not self.available:
            return False, "PAM niedostepny: %s" % (self.load_error or "-"), \
                PAM_SYSTEM_ERR, None

        errors = []
        for service in (services or self.services):
            code, detail = self._check(user, password, service)
            if code == PAM_SUCCESS:
                return True, "ok", code, service
            if code in (PAM_OPEN_ERR, PAM_SERVICE_ERR, PAM_SYSTEM_ERR):
                errors.append("%s: %s" % (service, detail))
                continue
            hint = ""
            if code in (PAM_AUTHINFO_UNAVAIL, PAM_CRED_INSUFFICIENT):
                hint = (" | brak dostepu do /etc/shadow - uruchom jako root "
                        "lub dodaj uzytkownika do grupy 'shadow'")
            elif code == PAM_USER_UNKNOWN:
                hint = " | brak konta w systemie (getent passwd %s)" % user
            elif code == PAM_AUTH_ERR:
                hint = " | zle haslo"
            elif code == PAM_MAXTRIES:
                hint = " | zbyt wiele prob"
            elif code == PAM_CONV_ERR:
                hint = " | blad dialogu PAM (modul nie obsluguje conversation)"
            return False, "%s (%s, usluga %s)%s" % (
                detail, PAM_NAMES.get(code, code), service, hint), code, service
        return False, "; ".join(errors) or "zadna usluga PAM nie zadzialala", \
            PAM_OPEN_ERR, None

    def probe_services(self, user, password):
        results = []
        for service in self.services:
            code, detail = self._check(user, password, service)
            results.append((service, code, PAM_NAMES.get(code, str(code)), detail))
        return results

# ---------------------------------------------------------------- uzytkownicy Linux
def linux_groups(user):
    """Lista grup uzytkownika (nazwy)."""
    name = sanitize(user, 254)
    if not name:
        return []
    groups = []
    try:
        import pwd
        import grp
        entry = pwd.getpwnam(name)
        groups.append(grp.getgrgid(entry.pw_gid).gr_name)
        for group in grp.getgrall():
            if name in group.gr_mem and group.gr_name not in groups:
                groups.append(group.gr_name)
    except (KeyError, ImportError, OSError):
        return []
    return sorted(set(groups))


class PamUserDirectory:
    """Mapuje grupy Linux -> role MPAGR."""

    DEFAULT_MAP = {"mpagr-admin": "admin", "mpagr-operator": "operator",
                   "mpagr-noc": "noc", "mpagr-readonly": "readonly",
                   "wheel": "admin", "sudo": "operator", "adm": "operator"}

    def __init__(self, cfg=None):
        cfg = cfg or {}
        self.role_map = {str(k): str(v).lower()
                         for k, v in (cfg.get("role_map") or self.DEFAULT_MAP).items()}
        self.default_role = str(cfg.get("default_role", "readonly")).lower()
        self.deny_users = {str(u).lower() for u in (cfg.get("deny_users") or
                                                   ["nobody", "daemon", "bin", "sys"])}
        self.require_group = cfg.get("require_group") or None

    def groups(self, user):
        return linux_groups(user)

    def role_for(self, user, groups=None):
        groups = groups if groups is not None else self.groups(user)
        for group in groups:
            role = self.role_map.get(group)
            if role:
                return role, group
        return self.default_role, None

    def allowed(self, user, groups=None):
        if str(user).lower() in self.deny_users:
            return False, "uzytkownik na liscie deny_users"
        if self.require_group:
            groups = groups if groups is not None else self.groups(user)
            if self.require_group not in groups:
                return False, "brak wymaganej grupy '%s'" % self.require_group
        return True, "ok"


# ---------------------------------------------------------------- TACACS+ pakiet
class TacacsPacket:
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


@dataclass
class TacacsServer:
    host: str
    port: int = 49
    key: bytes = b""
    timeout: float = 5.0
    secondary: bool = False

    def label(self):
        return "%s:%s" % (self.host, self.port)


def _looks_like_reply(request_type, body):
    """Walidacja PO TRESCI (tac_plus: AUTHEN->1, AUTHOR->2, ACCT->3)."""
    if not body:
        return False
    if request_type == TAC_PLUS_AUTHEN:
        return len(body) >= 6 and 1 <= body[0] <= 7
    if request_type == TAC_PLUS_AUTHOR:
        return len(body) >= 6 and body[0] in (AUTHOR_STATUS_PASS_ADD,
                                             AUTHOR_STATUS_PASS_REPL,
                                             AUTHOR_STATUS_FAIL, AUTHOR_STATUS_ERROR)
    if request_type == TAC_PLUS_ACCT:
        return len(body) >= 5
    return False


class _Conn:
    """Jedno polaczenie TCP = jeden dialog TACACS+ (wymog tac_plus)."""

    def __init__(self, server, encrypt, version=TAC_PLUS_VERSION, timeout=5.0,
                 source="0.0.0.0", logger=None, debug=False):
        self.server = server
        self.encrypt = bool(encrypt)
        self.version = int(version)
        self.timeout = float(timeout)
        self.source = source
        self.logger = logger
        self.debug = bool(debug)
        self.sock = None

    def _debug(self, text):
        if self.logger and self.debug:
            self.logger.display("iv", text, "TACACS")

    def open(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            if self.source and self.source not in ("0.0.0.0", ""):
                sock.bind((self.source, 0))
            sock.connect((self.server.host, int(self.server.port)))
        except socket.timeout:
            sock.close()
            raise TacacsError("%s: timeout (%ss)" % (self.server.label(), self.timeout))
        except OSError as exc:
            sock.close()
            raise TacacsError("%s: %s" % (self.server.label(), exc))
        self.sock = sock
        return self

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def __enter__(self):
        return self.open()

    def __exit__(self, *exc):
        self.close()

    def _recv(self, size):
        chunks, remaining = [], size
        while remaining > 0:
            try:
                chunk = self.sock.recv(remaining)
            except socket.timeout:
                raise TacacsError("%s: timeout przy odbiorze" % self.server.label())
            except OSError as exc:
                raise TacacsError("%s: %s" % (self.server.label(), exc))
            if not chunk:
                raise TacacsError("%s: polaczenie zamkniete" % self.server.label())
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def exchange(self, type_, seq, session, body, expected, lenient=True):
        flags = 0 if self.encrypt else TAC_PLUS_UNENCRYPTED
        request = TacacsPacket(type_, seq, session, body, flags, self.version)
        raw_request = request.encode(self.server.key)
        self._debug("-> %s typ=%d seq=%d len=%d naglowek=%s body=%s"
                    % (self.server.label(), type_, seq, len(body),
                       binascii.hexlify(raw_request[:12]).decode(),
                       binascii.hexlify(body[:48]).decode()))
        try:
            self.sock.sendall(raw_request)
        except OSError as exc:
            raise TacacsError("%s: wysylka: %s" % (self.server.label(), exc))

        header = self._recv(12)
        version, rtype, rseq, rflags, rsession, length = struct.unpack("!BBBBII", header)
        raw = self._recv(length) if length else b""
        self._debug("<- %s typ=%d seq=%d len=%d naglowek=%s body=%s"
                    % (self.server.label(), rtype, rseq, length,
                       binascii.hexlify(header).decode(),
                       binascii.hexlify(raw[:48]).decode()))

        if (version >> 4) != TAC_PLUS_MAJOR:
            raise TacacsError("%s: nie-TACACS+ (wersja 0x%02x)"
                              % (self.server.label(), version), header, raw)
        reply = TacacsPacket.from_header(header, raw, self.server.key, decrypt=True)
        plain = reply.body
        if rseq != seq + 1:
            raise TacacsError("%s: seq_no %d, oczekiwano %d (dialog na jednym "
                              "polaczeniu)" % (self.server.label(), rseq, seq + 1),
                              header, raw)
        if rtype != expected:
            if lenient and _looks_like_reply(type_, plain):
                self._debug("%s: typ %d zamiast %d - akceptuje po tresci"
                            % (self.server.label(), rtype, expected))
                reply.type = expected
            else:
                raise TacacsError("%s: typ %d (%s) zamiast %d (%s)"
                                  % (self.server.label(), rtype,
                                     REPLY_NAMES.get(rtype, "?"), expected,
                                     REPLY_NAMES.get(expected, "?")), header, raw)
        return reply

class TacacsClient:
    """TACACS+ (opcjonalny): PAP/ASCII, dialog na jednym polaczeniu."""

    def __init__(self, servers, logger=None, encrypt=True, timeout=5.0,
                 source="0.0.0.0", service="shell", authen_type=None,
                 lenient_type=True, allow_unencrypted=True, version=TAC_PLUS_VERSION,
                 debug=False, port="shell"):
        self.servers = [s for s in (servers or []) if s]
        self.logger = logger
        self.encrypt = bool(encrypt)
        self.timeout = float(timeout)
        self.source = source
        self.service = service
        self.authen_type = str(authen_type).lower() if authen_type else None
        self.lenient_type = bool(lenient_type)
        self.allow_unencrypted = bool(allow_unencrypted)
        self.version = int(version)
        self.debug = bool(debug)
        self.port = port

    def _log(self, level, text):
        if self.logger:
            self.logger.display(level, text, "TACACS")

    @staticmethod
    def _session_id():
        return struct.unpack("!I", os.urandom(4))[0]

    def _encrypt_modes(self):
        if not self.encrypt:
            return [False]
        return [True, False] if self.allow_unencrypted else [True]

    def _with_server(self, func, encrypt):
        errors = []
        for server in self.servers:
            conn = _Conn(server, encrypt, self.version, server.timeout or self.timeout,
                         self.source, self.logger, self.debug)
            try:
                conn.open()
                return func(server, conn)
            except TacacsError as exc:
                detail = str(exc)
                if exc.hexdump():
                    detail += " [" + exc.hexdump() + "]"
                errors.append(detail)
                self._log("e3", detail)
            finally:
                conn.close()
        raise TacacsError("; ".join(errors) or "brak serwerow TACACS")

    @staticmethod
    def _authen_start(user, port, rem_addr, authen_type, data=b""):
        user_b, port_b, addr_b = user.encode(), port.encode(), rem_addr.encode()
        return (struct.pack("!BBBBBBBB", AUTHEN_ACTION_LOGIN, 0x01, authen_type,
                            AUTHEN_SERVICE_LOGIN, len(user_b), len(port_b),
                            len(addr_b), len(data))
                + user_b + port_b + addr_b + data)

    @staticmethod
    def _authen_continue(data):
        data = data or b""
        return struct.pack("!HHB", 0, len(data), 0) + data

    @staticmethod
    def _parse_authen_reply(body):
        if len(body) < 6:
            raise TacacsError("odpowiedz AUTHEN krotsza niz 6 B", None, body)
        status, _flags, msg_len, data_len = struct.unpack("!BBHH", body[:6])
        msg = body[6:6 + msg_len].decode(errors="replace")
        data = body[6 + msg_len:6 + msg_len + data_len].decode(errors="replace")
        return status, msg, data

    def authenticate(self, user, password, port=None, rem_addr="0.0.0.0",
                     authen_type=None):
        user = sanitize(user, 254, "unknown")
        password = "" if password is None else str(password)
        port = sanitize(port or self.port, 254, "shell")
        rem_addr = sanitize(rem_addr, 254, "0.0.0.0")
        forced = authen_type or self.authen_type
        kinds = [str(forced).lower()] if forced else ["pap", "ascii"]
        errors = []
        for encrypt in self._encrypt_modes():
            for kind in kinds:
                try:
                    return self._dialogue(user, password, port, rem_addr, kind, encrypt)
                except TacacsError as exc:
                    errors.append("%s: %s" % (kind, exc))
                    self._log("e3", "authentication %s (%s): %s" % (user, kind, exc))
        raise TacacsError("; ".join(errors[-3:]) or "authentication: brak odpowiedzi")

    def _dialogue(self, user, password, port, rem_addr, kind, encrypt):
        pap = kind == "pap"

        def run(server, conn):
            session = self._session_id()
            body = self._authen_start(user, port, rem_addr,
                                      AUTHEN_TYPE_PAP if pap else AUTHEN_TYPE_ASCII,
                                      password.encode() if pap else b"")
            reply = conn.exchange(TAC_PLUS_AUTHEN, 1, session, body,
                                  expected=TAC_PLUS_AUTHEN + 1,
                                  lenient=self.lenient_type)
            status, msg, _ = self._parse_authen_reply(reply.body)
            rounds = 0
            while status in (AUTHEN_STATUS_GETUSER, AUTHEN_STATUS_GETPASS,
                             AUTHEN_STATUS_GETDATA) and rounds < 6:
                rounds += 1
                answer = user if status == AUTHEN_STATUS_GETUSER else password
                reply = conn.exchange(TAC_PLUS_AUTHEN, reply.seq + 1, session,
                                      self._authen_continue(answer.encode()),
                                      expected=TAC_PLUS_AUTHEN + 1,
                                      lenient=self.lenient_type)
                status, msg, _ = self._parse_authen_reply(reply.body)
            if status == AUTHEN_STATUS_ERROR:
                raise TacacsError("%s: ERROR (%s)" % (server.label(), msg or "-"))
            return status == AUTHEN_STATUS_PASS, msg

        return self._with_server(run, encrypt)

    def authorize(self, user, args=(), port=None, rem_addr="0.0.0.0"):
        user = sanitize(user, 254, "unknown")
        port = sanitize(port or self.port, 254, "shell")
        rem_addr = sanitize(rem_addr, 254, "0.0.0.0")
        arg_list = [sanitize(a, 254) for a in (args or ()) if str(a).strip()]

        def run(server, conn):
            session = self._session_id()
            arg_lens = bytes(len(a.encode()) for a in arg_list[:255])
            body = (struct.pack("!BBBBBBBB", 0x01, 0x01, AUTHEN_TYPE_PAP,
                                AUTHEN_SERVICE_LOGIN, len(user.encode()),
                                len(port.encode()), len(rem_addr.encode()), len(arg_list))
                    + arg_lens + user.encode() + port.encode() + rem_addr.encode()
                    + b"".join(a.encode() for a in arg_list))
            reply = conn.exchange(TAC_PLUS_AUTHOR, 1, session, body,
                                  expected=TAC_PLUS_AUTHOR + 1,
                                  lenient=self.lenient_type)
            return reply.body[:1] in (bytes([AUTHOR_STATUS_PASS_ADD]),
                                      bytes([AUTHOR_STATUS_PASS_REPL]))

        return self._with_server(run, self._encrypt_modes()[0])

    def account(self, user, flags, args=(), port=None, rem_addr="0.0.0.0"):
        user = sanitize(user, 254, "unknown")
        port = sanitize(port or self.port, 254, "shell")
        rem_addr = sanitize(rem_addr, 254, "0.0.0.0")
        arg_list = [sanitize(a, 254) for a in (args or ()) if str(a).strip()]

        def run(server, conn):
            session = self._session_id()
            arg_lens = bytes(len(a.encode()) for a in arg_list[:255])
            body = (struct.pack("!BBBBBBBBB", int(flags), 0x01, 0x01, AUTHEN_TYPE_PAP,
                                AUTHEN_SERVICE_LOGIN, len(user.encode()),
                                len(port.encode()), len(rem_addr.encode()), len(arg_list))
                    + arg_lens + user.encode() + port.encode() + rem_addr.encode()
                    + b"".join(a.encode() for a in arg_list))
            reply = conn.exchange(TAC_PLUS_ACCT, 1, session, body,
                                  expected=TAC_PLUS_ACCT + 1,
                                  lenient=self.lenient_type)
            return bool(reply.body)

        try:
            return self._with_server(run, self._encrypt_modes()[0])
        except TacacsError as exc:
            self._log("e3", "accounting: %s" % exc)
            return False


# ---------------------------------------------------------------- sesje web
class SessionManager:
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
                         description=data.get("description", ""), key_id=data.get("key_id"),
                         groups=tuple(data.get("groups") or ()))


# ---------------------------------------------------------------- fasada
class AuthManager:
    def __init__(self, config, logger=None):
        cfg = config or {}
        self.config_path = cfg.get("_path")
        self.logger = logger
        self.cfg = cfg.get("auth", {}) or {}
        self.enabled = bool(self.cfg.get("enabled", True))
        self.mode = str(self.cfg.get("mode", "pam")).lower()
        self.fallback_local = bool(self.cfg.get("fallback_local", True))
        self.fallback_on_deny = bool(self.cfg.get("fallback_on_deny", False))
        self.group = self.cfg.get("group") or None

        self.local_users = {}
        for entry in (self.cfg.get("local_users") or []):
            name = entry.get("user") or entry.get("username")
            if name:
                self.local_users[str(name).lower()] = dict(entry)

        pam_cfg = self.cfg.get("pam") or {}
        self.pam = PamAuthenticator(pam_cfg, logger)
        self.directory = PamUserDirectory(pam_cfg)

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
            allow_unencrypted=bool(tac.get("allow_unencrypted", True)),
            version=int(tac.get("version", TAC_PLUS_VERSION)),
            debug=bool(tac.get("debug", False)))
            if (servers and self.tacacs_enabled) else None)
        self.accounting = bool(tac.get("accounting", True))
        self.authorization = bool(tac.get("authorization", False))

    # -------------------------------------------------- log
    def log(self, level, text):
        if getattr(self, "logger", None) is not None:
            self.logger.display(level, text, "AUTH")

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
        return sha256_hex(value)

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

    # -------------------------------------------------- local_users
    def local_user_check(self, user, password):
        entry = self.local_users.get(str(user).lower())
        if not entry:
            return None, "brak uzytkownika '%s' w auth.local_users (sa: %s)" % (
                user, ", ".join(sorted(self.local_users)) or "brak")
        if entry.get("enabled") is False:
            return None, "konto '%s' ma enabled=false" % user
        role = str(entry.get("role", "operator")).lower()
        scopes = tuple(entry.get("scopes") or ROLE_SCOPES.get(role, ("read",)))

        stored = str(entry.get("password_sha256") or "").strip()
        if stored.startswith("sha256:"):
            stored = stored[7:]
        stored = stored.lower()
        computed = self._hash(password)
        if stored:
            if len(stored) != 64:
                return None, "password_sha256 ma %d znakow (oczekiwano 64 hex)" % len(stored)
            if hmac.compare_digest(stored, computed):
                return Principal(name=user, method="local", role=role,
                                 team=entry.get("team", "default"), scopes=scopes,
                                 description=entry.get("description", "lokalny (sha256)")), "ok"
            return None, ("hash sie nie zgadza (config %s..., z hasla %s...)"
                          % (stored[:12], computed[:12]))
        plain = entry.get("password")
        if plain is not None and hmac.compare_digest(str(plain), str(password)):
            return Principal(name=user, method="local", role=role,
                             team=entry.get("team", "default"), scopes=scopes,
                             description=entry.get("description", "lokalny (plain)")), "ok"
        return None, ("brak password_sha256/password albo inne haslo "
                      "(hash z podanego: %s)" % computed[:12])

    def _local_principal(self, user, password):
        principal, detail = self.local_user_check(user, password)
        if principal is None:
            self.log("e1", "local '%s': %s" % (user, detail))
        return principal

    # -------------------------------------------------- PAM
    def pam_principal(self, user, password):
        ok, detail, code, service = self.pam.authenticate(user, password)
        if not ok:
            self.log("e1", "PAM '%s': %s" % (user, detail))
            return None
        groups = self.directory.groups(user)
        allowed, why = self.directory.allowed(user, groups)
        if not allowed:
            self.log("e1", "PAM '%s': %s" % (user, why))
            return None
        role, group = self.directory.role_for(user, groups)
        self.log("2v", "PAM '%s' (%s): rola=%s, grupy=%s"
                 % (user, service or "-", role, ",".join(groups) or "-"))
        return Principal(name=user, method="pam", role=role,
                         team=group or "default", scopes=ROLE_SCOPES.get(role, ("read",)),
                         description="PAM (%s)" % (service or "system"),
                         groups=tuple(groups))

    # -------------------------------------------------- TACACS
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

    # -------------------------------------------------- glowne logowanie
    def authenticate(self, user, password, rem_addr="", port="web"):
        """Principal albo None. Kolejnosc wg auth.mode (domyslnie PAM -> local)."""
        if not self.enabled:
            return Principal(name=user or "anonymous", method="disabled", role="admin",
                             scopes=ROLE_SCOPES["admin"], description="auth wylaczone")
        user = sanitize(user, 254)
        if not user or password is None:
            self.log("e1", "login FAIL: brak uzytkownika/hasla")
            return None

        chain = {
            "pam": ["pam", "local"],
            "chain": ["pam", "local", "tacacs"],
            "local": ["local"],
            "tacacs": ["tacacs", "local"],
            "both": ["pam", "local", "tacacs"],
            "auto": ["pam", "local", "tacacs"],
        }.get(self.mode, ["pam", "local"])
        if not self.fallback_local and self.mode in ("tacacs", "chain", "both", "auto"):
            chain = [step for step in chain if step != "local"]

        errors = []
        for step in chain:
            if step == "pam":
                if not self.pam.enabled:
                    continue
                if not self.pam.available:
                    errors.append("PAM: %s" % (self.pam.load_error or "niedostepny"))
                    continue
                principal = self.pam_principal(user, password)
                if principal is not None:
                    self.log("i", "login OK (pam) %s jako %s [%s] z %s"
                             % (user, principal.role, principal.team, rem_addr or "-"))
                    return principal
                errors.append("PAM: odmowa")
            elif step == "local":
                principal = self._local_principal(user, password)
                if principal is not None:
                    self.log("i", "login OK (local) %s jako %s z %s"
                             % (user, principal.role, rem_addr or "-"))
                    return principal
                errors.append("local: odmowa")
            elif step == "tacacs":
                if self.tacacs is None:
                    continue
                try:
                    principal = self._tacacs_principal(user, password, rem_addr, port)
                except TacacsError as exc:
                    errors.append("TACACS: %s" % exc)
                    self.log("e1", "TACACS: %s" % exc)
                    continue
                if principal is not None:
                    self.log("i", "login OK (tacacs) %s z %s" % (user, rem_addr or "-"))
                    return principal
                errors.append("TACACS: odmowa")

        self.log("e1", "login FAIL %s z %s (%s)"
                 % (user, rem_addr or "-", "; ".join(errors) or "brak metod"))
        return None

    def local_principal(self, name=None, role="admin"):
        if name is None:
            try:
                name = getpass.getuser()
            except Exception:
                name = "local-console"
        return Principal(name=name, method="local", role=role,
                         groups=tuple(linux_groups(name)),
                         scopes=ROLE_SCOPES.get(role, ("read",)),
                         description="konsola lokalna")

    # -------------------------------------------------- accounting
    def account_command(self, principal, command, args="", status="ok", **kwargs):
        who = principal.label() if principal else "anon"
        command = sanitize(command, 128, "?")
        arguments = sanitize("" if args is None else args, 512)
        status = sanitize(status, 32, "ok")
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
        tacacs = getattr(self, "tacacs", None)
        if not (getattr(self, "accounting", False) and tacacs is not None
                and principal is not None):
            return False
        flags = ACCT_FLAG_START if action == "start" else ACCT_FLAG_STOP
        records = ["service=" + str(getattr(tacacs, "service", "shell")),
                   "reason=" + sanitize(action, 32, "start")]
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
                "config": self.config_path,
                "pam": {"available": self.pam.available,
                        "isolated": self.pam.isolated,
                        "service": self.pam.service,
                        "services": self.pam.services,
                        "error": self.pam.load_error},
                "role_map": self.directory.role_map,
                "default_role": self.directory.default_role,
                "local_users": sorted(self.local_users),
                "tacacs": bool(tacacs),
                "tacacs_servers": [s.label() for s in (tacacs.servers if tacacs else [])],
                "api_keys": len([k for k in self.keys if k.get("enabled", True)])}

# ---------------------------------------------------------------- CLI
def _load_config(path=None):
    candidates = [path, os.environ.get("MPAGR_CONFIG"), "data/config.json",
                  os.path.join(os.path.dirname(__file__), "..", "data", "config.json")]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            with open(candidate, encoding="utf-8") as handle:
                data = json.load(handle)
            data["_path"] = os.path.abspath(candidate)
            return data
        except OSError:
            continue
    return {}


def _probe(host, key="", port=49, user="", password="", timeout=5.0,
           authen_type=None, version=TAC_PLUS_VERSION, encrypt=None,
           rem_addr="0.0.0.0"):
    server = TacacsServer(host=host, port=int(port), key=str(key).encode(),
                          timeout=float(timeout))
    use_encrypt = bool(key) if encrypt is None else bool(encrypt)
    client = TacacsClient([server], None, encrypt=use_encrypt, authen_type=authen_type,
                          lenient_type=True, version=version)
    kind = (authen_type or "ascii").lower()
    print("=> %s user=%r klucz=%s authen=%s encrypt=%s"
          % (server.label(), user, "ustawiony" if key else "brak", kind, use_encrypt))
    try:
        ok, msg = client.authenticate(user, password, port="probe",
                                      rem_addr=rem_addr, authen_type=kind)
    except TacacsError as exc:
        print("<= BLAD: %s" % exc)
        return 2
    print("<= %s (%s)" % ("PASS" if ok else "FAIL", (msg or "-").strip()))
    return 0 if ok else 1


def _main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    command, args = argv[0], argv[1:]
    config = _load_config()
    auth = AuthManager(config) if config else None

    if command == "--hash":
        if not args:
            print("uzycie: --hash HASLO")
            return 2
        print(sha256_hex(args[0]))
        return 0

    if command == "--pam-verify":
        # wywolywane przez PamAuthenticator w trybie isolated: haslo ze stdin
        user = args[0] if args else ""
        service = "mpagr"
        if "--service" in args:
            index = args.index("--service")
            if index + 1 < len(args):
                service = args[index + 1]
        try:
            password = sys.stdin.readline().rstrip("\n")
        except Exception:
            password = ""
        pam = PamAuthenticator({"enabled": True, "service": service}, None)
        if not pam.available:
            code, detail = PAM_SYSTEM_ERR, pam.load_error or "libpam brak"
        else:
            code, detail = pam._pam_check(user, password, service)
        print(json.dumps({"ok": code == PAM_SUCCESS, "code": code,
                          "detail": detail, "service": service}))
        return 0 if code == PAM_SUCCESS else 1

    if command == "--check-local":
        if len(args) < 2:
            print("uzycie: --check-local USER HASLO")
            return 2
        if auth is None:
            print("brak data/config.json")
            return 2
        print("config :", auth.config_path)
        print("mode   :", auth.mode, "| enabled:", auth.enabled)
        print("users  :", sorted(auth.local_users) or "brak")
        print("PAM    :", "dostepny" if auth.pam.available else
              "niedostepny (%s)" % (auth.pam.load_error or "-"),
              "| isolated:", auth.pam.isolated)
        principal, detail = auth.local_user_check(args[0], args[1])
        print("local  : %s -> %s" % (detail, principal.role if principal else "BRAK"))
        principal = auth.authenticate(args[0], args[1], rem_addr="127.0.0.1", port="cli")
        print("login  :", principal.to_dict() if principal else "ODMOWA")
        return 0 if principal else 1

    if command == "--pam-test":
        if not args:
            print("uzycie: --pam-test USER")
            return 2
        pam = PamAuthenticator((config.get("auth") or {}).get("pam") or {})
        print("libpam :", "ok" if pam.available else (pam.load_error or "brak"))
        print("tryb   :", "subproces (isolated)" if pam.isolated else "in-process")
        print("uslugi :", ", ".join(pam.services))
        if not pam.available:
            return 2
        password = getpass.getpass("haslo dla %s: " % args[0])
        print("\nper usluga:")
        for service, code, name, detail in pam.probe_services(args[0], password):
            print("  %-14s %-24s %s" % (service, name, detail))
        ok, detail, code, service = pam.authenticate(args[0], password)
        print("\nwynik  :", "PASS" if ok else "FAIL", "|", detail,
              "| usluga:", service)
        print("grupy  :", linux_groups(args[0]) or "brak")
        return 0 if ok else 1

    if command == "--groups":
        if not args:
            print("uzycie: --groups USER")
            return 2
        directory = PamUserDirectory((config.get("auth") or {}).get("pam") or {})
        groups = directory.groups(args[0])
        role, group = directory.role_for(args[0], groups)
        print("grupy  :", ", ".join(groups) or "brak")
        print("rola   :", role, "(grupa:", (group or "default"), ")")
        return 0

    if command == "--probe":
        opts = {"host": None, "key": os.environ.get("MPAGR_TACACS_KEY", ""), "port": 49,
                "user": "", "password": "", "timeout": 5.0, "authen": "ascii",
                "version": TAC_PLUS_VERSION, "encrypt": None, "rem_addr": "0.0.0.0"}
        alias = {"username": "user", "pass": "password", "rem-addr": "rem_addr",
                 "remaddr": "rem_addr", "addr": "rem_addr"}
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "--probe":
                opts["host"] = args[index + 1] if index + 1 < len(args) else None
                index += 2
                continue
            if arg.startswith("--") and index + 1 < len(args):
                name, value = alias.get(arg[2:], arg[2:]), args[index + 1]
                if name in ("key", "user", "password", "authen", "rem_addr"):
                    opts[name] = value
                elif name == "port":
                    opts["port"] = int(value)
                elif name == "timeout":
                    opts["timeout"] = float(value)
                elif name == "version":
                    opts["version"] = int(value, 0)
                elif name == "encrypt":
                    opts["encrypt"] = str(value).lower() in ("1", "true", "yes", "on")
                index += 2
                continue
            index += 1
        if not opts["host"]:
            print("uzycie: --probe HOST [--key K] [--user U] [--password P]")
            return 2
        return _probe(opts["host"], opts["key"], opts["port"], opts["user"],
                      opts["password"], opts["timeout"], opts["authen"],
                      opts["version"], opts["encrypt"], opts["rem_addr"])

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))