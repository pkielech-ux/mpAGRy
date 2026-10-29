"""Serwer SSH dla konsoli MPAGR (domyślnie port 55200).

  ssh -p 55200 -l pkielech mpagr-host          # tryb interaktywny (historia, edycja linii)
  ssh -p 55200 -l pkielech mpagr-host "pppoe stats"   # tryb exec (skrypty)

Uwierzytelnianie: TACACS+ / lokalni użytkownicy (auth.AuthManager).
Autoryzacja komend + accounting: TACACS+ (jeśli włączone) oraz log MPAGR z nazwą usera.
"""
from __future__ import annotations

import contextlib
import io
import os
import socket
import threading

from .logger import Logger
from .paths import resolve

try:
    import paramiko
except ImportError:                       # pragma: no cover
    paramiko = None

MAX_LINE = 4096
_CAPTURE_LOCK = threading.Lock()


class LineEditor:
    """Minimalny edytor linii dla kanału SSH: echo, backspace, ↑/↓, Ctrl-C/D."""

    def __init__(self, chan, history=None, prompt="mpagr> "):
        self.chan = chan
        self.history = history if history is not None else []
        self.prompt = prompt
        self._buf = b""
        self._pos = 0

    def _read_byte(self, timeout=None):
        while True:
            data = self.chan.recv(256)
            if not data:
                return b""
            return data

    def read(self):
        buf = []
        index = 0
        hist_pos = len(self.history)
        saved = ""
        self.chan.sendall(self.prompt.encode())

        def redraw(text, cursor):
            self.chan.sendall(b"\r\x1b[K" + self.prompt.encode() + text.encode())
            back = len(text) - cursor
            if back > 0:
                self.chan.sendall(b"\x1b[%dD" % back)

        while True:
            chunk = self._read_byte()
            if not chunk:
                return None
            for byte in chunk:
                char = bytes([byte])
                if char in (b"\r", b"\n"):
                    self.chan.sendall(b"\r\n")
                    line = "".join(buf)
                    if line.strip():
                        self.history.append(line)
                    return line
                if char == b"\x03":                       # Ctrl-C
                    self.chan.sendall(b"^C\r\n")
                    return "\x03"
                if char == b"\x04":                       # Ctrl-D
                    if not buf:
                        self.chan.sendall(b"\r\n")
                        return None
                    continue
                if char in (b"\x7f", b"\x08"):
                    if index > 0:
                        buf.pop(index - 1)
                        index -= 1
                        redraw("".join(buf), index)
                    continue
                if char == b"\x15":                       # Ctrl-U
                    buf, index = [], 0
                    redraw("", 0)
                    continue
                if char == b"\x0b":                       # Ctrl-K
                    del buf[index:]
                    redraw("".join(buf), index)
                    continue
                if char == b"\x1b":
                    seq = self.chan.recv(2)
                    if seq == b"[A":                      # ↑
                        if hist_pos > 0:
                            if hist_pos == len(self.history):
                                saved = "".join(buf)
                            hist_pos -= 1
                            buf = list(self.history[hist_pos])
                            index = len(buf)
                            redraw("".join(buf), index)
                    elif seq == b"[B":                    # ↓
                        if hist_pos < len(self.history) - 1:
                            hist_pos += 1
                            buf = list(self.history[hist_pos])
                        else:
                            hist_pos = len(self.history)
                            buf = list(saved)
                        index = len(buf)
                        redraw("".join(buf), index)
                    elif seq in (b"[C", b"[D"):           # ← →
                        if seq == b"[D" and index > 0:
                            index -= 1
                            self.chan.sendall(b"\x1b[D")
                        elif seq == b"[C" and index < len(buf):
                            index += 1
                            self.chan.sendall(b"\x1b[C")
                    continue
                if 32 <= byte < 127:
                    if len(buf) < MAX_LINE:
                        buf.insert(index, chr(byte))
                        index += 1
                        redraw("".join(buf), index)
        return None


class _Handler(paramiko.ServerInterface if paramiko else object):
    def __init__(self, ctx, auth, banner=""):
        self.ctx = ctx
        self.auth = auth
        self.banner = banner
        self.username = None
        self.principal = None
        self.command = None
        self.event = threading.Event()

    def get_banner(self):
        return (self.banner or "MPAGR", "pl")

    def check_auth_password(self, username, password):
        remote = ""
        try:
            remote = self.transport.getpeername()[0]
        except Exception:
            pass
        principal = self.auth.authenticate(username, password, rem_addr=remote, port="ssh")
        if principal is None:
            return paramiko.AUTH_FAILED
        self.username = username
        self.principal = principal
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *args, **kwargs):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode(errors="replace").strip()
        self.event.set()
        return True


class SSHConsoleServer:
    def __init__(self, ctx, auth, config, logger=None):
        self.ctx = ctx
        self.auth = auth
        self.logger = logger or Logger()
        cfg = (config or {}).get("ssh", {}) or {}
        self.host = cfg.get("host", "0.0.0.0")
        self.port = int(cfg.get("port", 55200))
        self.host_key_path = resolve(cfg.get("host_key", "data/ssh_host_rsa_key"))
        self.banner_text = cfg.get("banner", "MPAGR - MULTIPLAY AGR management")
        self.allow_exec = bool(cfg.get("allow_exec", True))
        self.max_sessions = int(cfg.get("max_sessions", 10))
        self._sock = None
        self._thread = None
        self._sessions = 0
        self._running = False

    # -------------------------------------------------------------- klucz hosta
    def _host_key(self):
        path = str(self.host_key_path)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if os.path.exists(path):
            try:
                return paramiko.RSAKey(filename=path)
            except Exception as exc:
                self.logger.display("e1", "host key: %s" % exc, "SSH")
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self.logger.display("i", "utworzono host key: %s" % path, "SSH")
        return key

    # -------------------------------------------------------------- start/stop
    def start(self):
        if paramiko is None:
            self.logger.display("err", "brak biblioteki paramiko - SSH wylaczony", "SSH")
            return False
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(16)
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, name="SSH", daemon=True)
        self._thread.start()
        self.logger.display("p2", "SSH konsola %s:%s" % (self.host, self.port), "SSH")
        return True

    def serve_forever(self):
        if self.start():
            self._thread.join()

    def stop(self):
        self._running = False
        try:
            if self._sock:
                self._sock.close()
        except OSError:
            pass

    def _accept_loop(self):
        while self._running:
            try:
                client, addr = self._sock.accept()
            except OSError:
                break
            if self._sessions >= self.max_sessions:
                try:
                    client.close()
                except OSError:
                    pass
                self.logger.display("e1", "limit sesji SSH (%s)" % addr[0], "SSH")
                continue
            threading.Thread(target=self._serve, args=(client, addr),
                             name="SSH-%s" % addr[0], daemon=True).start()

    # -------------------------------------------------------------- jedna sesja
    def _serve(self, client, addr):
        self._sessions += 1
        transport = None
        try:
            transport = paramiko.Transport(client)
            transport.local_version = "SSH-2.0-MPAGR_1.0"
            transport.add_server_key(self._host_key())
            handler = _Handler(self.ctx, self.auth, self.banner_text)
            try:
                transport.start_server(server=handler)
            except paramiko.SSHException as exc:
                self.logger.display("e1", "SSH handshake %s: %s" % (addr[0], exc), "SSH")
                return
            channel = transport.accept(20)
            if channel is None:
                return
            principal = handler.principal
            self.logger.display("i", "SSH sesja %s (%s)" % (addr[0], getattr(principal, "name", "?"))
                                if principal else "SSH sesja anonimowa", "SSH")
            if principal is not None:
                self.auth.account_login(principal, "start", rem_addr=addr[0])
            handler.event.wait(30)
            if handler.command:
                self._exec(channel, principal, handler.command)
            else:
                self._shell(channel, principal, addr[0])
        except Exception as exc:
            self.logger.display("e1", "SSH %s: %s" % (addr[0], exc), "SSH")
        finally:
            self._sessions -= 1
            try:
                if transport:
                    transport.close()
            except Exception:
                pass

    # -------------------------------------------------------------- wykonanie
    def _make_shell(self, principal):
        from .shell import Shell
        shell = Shell(self.ctx, plain=True)
        shell.principal = principal
        return shell

    def _run(self, shell, line):
        """Wykonuje komendę przez Shell, przechwytując stdout (lock = bezpieczny redirect)."""
        buffer = io.StringIO()
        with _CAPTURE_LOCK, contextlib.redirect_stdout(buffer):
            shell.execute(line)
        text = buffer.getvalue()
        return text.replace("\r\n", "\n").replace("\n", "\r\n")

    def _exec(self, channel, principal, command):
        if not self.allow_exec:
            channel.sendall("exec zabroniony w konfiguracji\r\n")
            channel.close()
            return
        shell = self._make_shell(principal)
        if principal is not None and principal.method == "tacacs" and \
                self.auth.authorization:
            try:
                if not self.auth.tacacs.authorize(principal.name, ["cmd=" + command]):
                    channel.sendall("brak autoryzacji dla komendy\r\n")
                    channel.close()
                    return
            except Exception:
                pass
        output = self._run(shell, command)
        channel.sendall(output.encode() if output else b"")
        if principal is not None:
            self.auth.account_command(principal, command.split(" ")[0],
                                      " ".join(command.split(" ")[1:]))
        channel.sendall(b"\r\n")
        channel.close()

    def _shell(self, channel, principal, addr):
        shell = self._make_shell(principal)
        who = principal.label() if principal else "anon"
        channel.sendall(("\r\n%s\r\nzalogowany jako: %s (%s)\r\n"
                         "wpisz help; exit konczy sesje\r\n\r\n"
                         % (self.banner_text, who,
                            principal.method if principal else "-")).encode())
        history = []
        while True:
            try:
                line = LineEditor(channel, history).read()
            except Exception:
                break
            if line is None:
                break
            if line == "\x03":
                continue
            line = line.strip()
            if not line:
                continue
            if line in ("exit", "quit"):
                channel.sendall(b"bye\r\n")
                break
            command = line.split(" ")[0]
            if principal is not None and principal.method == "tacacs" and self.auth.authorization:
                try:
                    allowed = self.auth.tacacs.authorize(principal.name, ["cmd=" + command])
                except Exception:
                    allowed = True
                if not allowed:
                    channel.sendall("brak autoryzacji dla '%s'\r\n" % command)
                    continue
            output = self._run(shell, line)
            if output:
                channel.sendall(output.encode())
            if principal is not None:
                self.auth.account_command(principal, command, line[len(command):].strip())
        if principal is not None:
            self.auth.account_login(principal, "stop", rem_addr=addr)
        try:
            channel.close()
        except Exception:
            pass