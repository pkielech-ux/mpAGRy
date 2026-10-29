"""Serwer SSH dla konsoli MPAGR - parytet z lokalnym shellem.

v20:
  * poprawne parsowanie sekwencji ESC WEWNATRZ bufora (strzalki, Home/End, Delete).
    Poprzednia wersja wolala chan.recv() w srodku bufora, wiec "[A" trafialo do
    linii jako tekst i historia nie dzialala.
  * pasek statusu na dole ekranu (scroll region + ostatnia linia), jak
    bottom_toolbar w prompt_toolkit; odswiezany po kazdej komendzie i resize.
  * Ctrl-L czysci ekran i odrysowuje pasek; szerokosc tabel z PTY klienta.

Uruchamiany jako watek: main.py run (start_ssh) - awaria SSH nie zabija procesu.
"""
from __future__ import annotations

import contextlib
import io
import os
import socket
import sys
import threading

from . import table
from .logger import Logger
from .paths import resolve

try:
    import paramiko
except ImportError:                       # pragma: no cover
    paramiko = None

MAX_LINE = 4096
_CAPTURE_LOCK = threading.Lock()

COMPLETIONS = ("help", "status", "whoami", "router", "refresh", "history", "clear",
               "log", "actions", "action", "pppoe", "client", "exit", "quit")


def _host_label():
    name = ""
    try:
        name = socket.gethostname().split(".")[0]
    except Exception:
        name = "mpagr"
    return (name or "mpagr")[:14]


def _version():
    try:
        from .agr import VERSION
        return VERSION
    except Exception:
        return "-"


# ------------------------------------------------------------------ edytor linii
class LineEditor:
    """Edytor linii: echo, backspace, Ctrl-U/K/W/L/C/D, historia, Tab."""

    def __init__(self, chan, history=None, prompt="mpagr> ", completions=None,
                 redraw_cb=None):
        self.chan = chan
        self.history = history if history is not None else []
        self.prompt = prompt
        self.completions = list(completions or ())
        self.redraw_cb = redraw_cb
        self._pending = b""

    # ------------------------------------------------ niskopoziomowe
    def _send(self, data):
        try:
            self.chan.sendall(data)
            return True
        except Exception:
            return False

    def _recv(self):
        try:
            return self.chan.recv(1024)
        except Exception:
            return b""

    @staticmethod
    def _escape(data, pos):
        """(sekwencja, zuzyte_bajty) albo (None, -1) gdy niepelna."""
        size = len(data)
        if pos + 1 >= size:
            return None, -1
        intro = data[pos + 1]
        if intro in (0x5B, 0x4F):                     # '[' lub 'O'
            index = pos + 2
            while index < size and not (0x40 <= data[index] <= 0x7E):
                index += 1
            if index >= size:
                return None, -1
            return data[pos:index + 1], index + 1 - pos
        return data[pos:pos + 2], 2

    # ------------------------------------------------ glowna petla
    def read(self):
        buf, index = [], 0
        hist_pos = len(self.history)
        saved = ""
        if not self._send(self.prompt.encode()):
            return None

        def redraw():
            self._send(b"\r\x1b[K" + self.prompt.encode() + "".join(buf).encode())
            back = len(buf) - index
            if back > 0:
                self._send(b"\x1b[%dD" % back)

        while True:
            chunk = self._pending + self._recv()
            self._pending = b""
            if not chunk:
                return None
            pos, size = 0, len(chunk)
            while pos < size:
                byte = chunk[pos]

                if byte == 0x1B:                      # ESC - sekwencja sterujaca
                    seq, used = self._escape(chunk, pos)
                    if used < 0:                      # niepelna - czekaj na reszte
                        self._pending = chunk[pos:]
                        pos = size
                        break
                    pos += used
                    if seq in (b"\x1b[A", b"\x1bOA"):                 # ↑
                        if hist_pos > 0:
                            if hist_pos == len(self.history):
                                saved = "".join(buf)
                            hist_pos -= 1
                            buf[:] = list(self.history[hist_pos])
                            index = len(buf)
                            redraw()
                    elif seq in (b"\x1b[B", b"\x1bOB"):               # ↓
                        if hist_pos < len(self.history) - 1:
                            hist_pos += 1
                            buf[:] = list(self.history[hist_pos])
                        else:
                            hist_pos = len(self.history)
                            buf[:] = list(saved)
                        index = len(buf)
                        redraw()
                    elif seq in (b"\x1b[C", b"\x1bOC"):               # →
                        if index < len(buf):
                            index += 1
                            self._send(b"\x1b[C")
                    elif seq in (b"\x1b[D", b"\x1bOD"):               # ←
                        if index > 0:
                            index -= 1
                            self._send(b"\x1b[D")
                    elif seq in (b"\x1b[H", b"\x1bOH", b"\x1b[1~", b"\x1b[7~"):
                        index = 0
                        redraw()
                    elif seq in (b"\x1b[F", b"\x1bOF", b"\x1b[4~", b"\x1b[8~"):
                        index = len(buf)
                        redraw()
                    elif seq == b"\x1b[3~":                           # Delete
                        if index < len(buf):
                            del buf[index]
                            redraw()
                    continue

                pos += 1
                if byte in (0x0D, 0x0A):              # Enter
                    self._send(b"\r\n")
                    line = "".join(buf)
                    if line.strip():
                        self.history.append(line)
                    return line
                if byte == 0x03:                      # Ctrl-C
                    self._send(b"^C\r\n")
                    return "\x03"
                if byte == 0x04:                      # Ctrl-D
                    if not buf:
                        self._send(b"\r\n")
                        return None
                    continue
                if byte == 0x0C:                      # Ctrl-L
                    self._send(b"\x1b[2J\x1b[H")
                    if callable(self.redraw_cb):
                        self.redraw_cb()
                    redraw()
                    continue
                if byte in (0x7F, 0x08):              # backspace
                    if index > 0:
                        buf.pop(index - 1)
                        index -= 1
                        redraw()
                    continue
                if byte == 0x15:                      # Ctrl-U
                    buf.clear()
                    index = 0
                    redraw()
                    continue
                if byte == 0x17:                      # Ctrl-W
                    text = "".join(buf)
                    cut = len(text.rstrip())
                    while cut > 0 and text[cut - 1] != " ":
                        cut -= 1
                    buf[:] = list(text[:cut])
                    index = len(buf)
                    redraw()
                    continue
                if byte == 0x0B:                      # Ctrl-K
                    del buf[index:]
                    redraw()
                    continue
                if byte == 0x09:                      # Tab
                    text = "".join(buf)
                    if " " not in text.strip():
                        prefix = text.strip()
                        matches = sorted(c for c in self.completions
                                         if c.startswith(prefix))
                        if len(matches) == 1:
                            buf[:] = list(matches[0] + " ")
                            index = len(buf)
                            redraw()
                        elif matches:
                            self._send(b"\r\n" + "  ".join(matches).encode() + b"\r\n")
                            redraw()
                    continue
                if 32 <= byte < 127 and len(buf) < MAX_LINE:
                    buf.insert(index, chr(byte))
                    index += 1
                    redraw()


# ------------------------------------------------------------------ pasek statusu
class StatusBar:
    """Dolna linia ekranu - odpowiednik bottom_toolbar z prompt_toolkit."""

    def __init__(self, channel, height=40, enabled=True):
        self.channel = channel
        self.height = max(0, int(height or 0))
        self.enabled = bool(enabled) and self.height >= 4
        self._lock = threading.RLock()
        self.text = ""

    def _send(self, data):
        try:
            self.channel.sendall(data)
            return True
        except Exception:
            self.enabled = False
            return False

    def setup(self):
        with self._lock:
            if not self.enabled:
                return
            if not self._send(("\x1b[1;%dr" % (self.height - 1)).encode()):
                return
            self._send(b"\x1b[%d;1H" % self.height)

    def resize(self, width=None, height=None):
        with self._lock:
            if height:
                self.height = max(0, int(height))
                self.enabled = self.height >= 4
            if self.enabled:
                self._send(("\x1b[1;%dr" % (self.height - 1)).encode())
        self.draw(self.text)

    def draw(self, text=None):
        if text is not None:
            self.text = text
        with self._lock:
            if not self.enabled:
                return
            payload = (b"\x1b7"
                       + ("\x1b[%d;1H" % self.height).encode()
                       + b"\x1b[2K\x1b[7m"
                       + self.text.encode("utf-8", "replace")
                       + b"\x1b[0m"
                       + b"\x1b8")
            self._send(payload)

    def teardown(self):
        with self._lock:
            if not self.enabled:
                return
            self._send(b"\x1b[r")


# ------------------------------------------------------------------ paramiko
class _Handler(paramiko.ServerInterface if paramiko else object):
    def __init__(self, ctx, auth, banner=""):
        self.ctx = ctx
        self.auth = auth
        self.banner = banner
        self.username = None
        self.principal = None
        self.command = None
        self.event = threading.Event()
        self.term_size = (120, 40)
        self.bar = None
        self.status_provider = None

    def get_banner(self):
        return (self.banner or "MPAGR", "pl")

    def check_auth_password(self, username, password):
        remote = ""
        try:
            remote = self.transport.getpeername()[0]
        except Exception:
            pass
        try:
            principal = self.auth.authenticate(username, password,
                                               rem_addr=remote, port="ssh")
        except Exception as exc:
            logger = getattr(self.ctx, "logger", None)
            if logger is not None:
                logger.log("exception", "SSH auth: %s" % exc, "SSH")
            return paramiko.AUTH_FAILED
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

    def _set_term(self, width, height):
        try:
            size = (int(width) or 120, int(height) or 40)
        except (TypeError, ValueError):
            size = (120, 40)
        self.term_size = size
        return size

    def check_channel_pty_request(self, channel=None, term="xterm", width=120,
                                  height=40, pixelwidth=0, pixelheight=0,
                                  modes=None, *_extra):
        """paramiko: (channel, term, width, height, pixelwidth, pixelheight, modes)."""
        self._set_term(width, height)
        return True

    def check_channel_window_change_request(self, channel=None, width=120,
                                            height=40, pixelwidth=0,
                                            pixelheight=0, *_extra):
        self._set_term(width, height)
        bar = getattr(self, "bar", None)
        if bar is not None:
            text = None
            provider = getattr(self, "status_provider", None)
            if callable(provider):
                try:
                    text = provider()
                except Exception:
                    text = None
            bar.resize(self.term_size[0], self.term_size[1])
            if text is not None:
                bar.draw(text)
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode(errors="replace").strip()
        self.event.set()
        return True


# ------------------------------------------------------------------ serwer
class SSHConsoleServer:
    """SSH na porcie z config (ssh.port, domyslnie 55200)."""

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
        self.status_bar = bool(cfg.get("status_bar", True))
        self._sock = None
        self._thread = None
        self._sessions = 0
        self._running = False
        self.last_error = None

    # -------------------------------------------------------------- host key
    def _host_key(self):
        path = str(self.host_key_path)
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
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
    def start(self) -> bool:
        if paramiko is None:
            self.last_error = "brak biblioteki paramiko"
            self.logger.display("e1", "SSH wylaczony: %s" % self.last_error, "SSH")
            return False
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(16)
        except OSError as exc:
            self.last_error = str(exc)
            self.logger.display("e1", "SSH: nie moge otworzyc %s:%s (%s)"
                                % (self.host, self.port, exc), "SSH")
            return False
        self._sock = sock
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, name="SSH", daemon=True)
        self._thread.start()
        self.logger.display("p2", "SSH konsola %s:%s" % (self.host, self.port), "SSH")
        return True

    start_background = start

    def serve_forever(self):
        if self.start():
            try:
                while self._running:
                    self._thread.join(1.0)
            except KeyboardInterrupt:
                self.stop()

    def stop(self):
        self._running = False
        try:
            if self._sock:
                self._sock.close()
        except OSError:
            pass
        self._sock = None

    def status(self):
        return {"running": self._running, "host": self.host, "port": self.port,
                "sessions": self._sessions, "last_error": self.last_error,
                "alive": bool(self._thread and self._thread.is_alive())}

    # -------------------------------------------------------------- accept
    def _accept_loop(self):
        while self._running:
            try:
                client, addr = self._sock.accept()
            except OSError:
                break
            except Exception as exc:
                self.logger.log("exception", "SSH accept: %s" % exc, "SSH")
                continue
            if self._sessions >= self.max_sessions:
                self.logger.display("e1", "limit sesji SSH (%s)" % addr[0], "SSH")
                try:
                    client.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=self._serve, args=(client, addr),
                             name="SSH-%s" % addr[0], daemon=True).start()

    # -------------------------------------------------------------- sesja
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
            self.logger.display("i", "SSH sesja %s (%s)"
                                % (addr[0], getattr(principal, "name", "?")), "SSH")
            if principal is not None:
                self.auth.account_login(principal, "start", rem_addr=addr[0])
            handler.event.wait(30)
            if handler.command:
                self._exec(channel, principal, handler.command, handler.term_size[0])
                return
            self._shell(channel, principal, addr[0], handler)
        except Exception as exc:
            self.logger.log("exception", "SSH %s: %s" % (addr[0], exc), "SSH")
        finally:
            self._sessions -= 1
            try:
                if transport:
                    transport.close()
            except Exception:
                pass

    # -------------------------------------------------------------- status
    def _status_text(self, principal, width):
        parts = [_host_label(), "MPAGR %s" % _version()]
        parts.append(principal.label() if principal else "anon")
        try:
            parts.append("sesje %s" % self.ctx.cache.count())
        except Exception:
            parts.append("sesje ?")
        try:
            age = self.ctx.cache.age()
            parts.append("cache %s" % ("-" if age is None else "%ss" % age))
        except Exception:
            parts.append("cache ?")
        try:
            parts.append("jobs %s" % self.ctx.jobs.size())
        except Exception:
            parts.append("jobs ?")
        try:
            summary = getattr(self.ctx.ppp, "last_summary", None)
            if summary:
                parts.append(str(summary))
        except Exception:
            pass
        text = " " + " | ".join(parts) + " "
        limit = int(width or 120)
        if len(text) > limit:
            text = text[: max(0, limit - 1)] + "…"
        return text.ljust(limit)

    # -------------------------------------------------------------- wykonanie
    def _make_shell(self, principal):
        from .shell import Shell
        shell = Shell(self.ctx, plain=True)
        shell.principal = principal
        return shell

    def _run(self, shell, line, width=None):
        """Wykonuje komende: print() + logger.display() w kolorach, szer. z PTY."""
        buffer = io.StringIO()
        logger = getattr(self.ctx, "logger", None)
        previous_console = getattr(logger, "_console", None) if logger else None
        previous_colors = getattr(logger, "colors", None) if logger else None
        attach = getattr(logger, "attach_console", None)
        with _CAPTURE_LOCK:
            table.set_color_override(True)
            table.set_width_override(width)
            if logger is not None:
                logger.colors = True
                if callable(attach):
                    attach(buffer)
            try:
                with contextlib.redirect_stdout(buffer):
                    shell.execute(line)
            finally:
                table.set_color_override(None)
                table.set_width_override(None)
                if logger is not None:
                    logger._console = previous_console or sys.stdout
                    if previous_colors is not None:
                        logger.colors = previous_colors
        return buffer.getvalue().replace("\r\n", "\n").replace("\n", "\r\n")

    def _exec(self, channel, principal, command, width):
        if not self.allow_exec:
            channel.sendall("exec zabroniony w konfiguracji\r\n")
            channel.close()
            return
        shell = self._make_shell(principal)
        if principal is not None and principal.method == "tacacs" and self.auth.authorization:
            try:
                if not self.auth.tacacs.authorize(principal.name, ["cmd=" + command]):
                    channel.sendall("brak autoryzacji dla komendy\r\n")
                    channel.close()
                    return
            except Exception:
                pass
        output = self._run(shell, command, width)
        if output:
            channel.sendall(output.encode())
        if principal is not None:
            parts = command.split(" ", 1)
            self.auth.account_command(principal, parts[0],
                                      parts[1] if len(parts) > 1 else "")
        channel.sendall(b"\r\n")
        channel.close()

    def _welcome(self, channel, principal, width):
        who = principal.label() if principal else "-"
        method = getattr(principal, "method", "-") if principal else "-"
        role = getattr(principal, "role", "-") if principal else "-"
        lines = [self.banner_text,
                 "uzytkownik : %s (%s, rola: %s)" % (who, method, role),
                 "help = komendy · Tab = dopelnianie · ↑↓ = historia · exit = wyjscie"]
        table.set_color_override(True)
        try:
            text = table.banner(lines, width=width)
        finally:
            table.set_color_override(None)
        channel.sendall(("\r\n" + text + "\r\n\r\n").encode())

    def _shell(self, channel, principal, addr, handler):
        shell = self._make_shell(principal)
        height = handler.term_size[1]
        bar = StatusBar(channel, height, enabled=self.status_bar)
        handler.bar = bar
        handler.status_provider = lambda: self._status_text(principal,
                                                            handler.term_size[0])
        bar.setup()
        self._welcome(channel, principal, handler.term_size[0])
        bar.draw(handler.status_provider())

        prompt = "%s@mpagr> " % (getattr(principal, "name", "mpagr")
                                 if principal else "mpagr")
        history = []
        while True:
            width = handler.term_size[0]
            editor = LineEditor(channel, history, prompt, COMPLETIONS,
                                redraw_cb=lambda: bar.draw(handler.status_provider()))
            try:
                line = editor.read()
            except Exception:
                break
            if line is None:
                break
            if line == "\x03":
                bar.draw(handler.status_provider())
                continue
            line = line.strip()
            if not line:
                bar.draw(handler.status_provider())
                continue
            if line in ("exit", "quit"):
                channel.sendall(b"bye\r\n")
                break
            parts = line.split(" ", 1)
            command = parts[0]
            if principal is not None and principal.method == "tacacs" and \
                    self.auth.authorization:
                try:
                    allowed = self.auth.tacacs.authorize(principal.name,
                                                         ["cmd=" + command])
                except Exception:
                    allowed = True
                if not allowed:
                    channel.sendall(("brak autoryzacji dla '%s'\r\n" % command).encode())
                    bar.draw(handler.status_provider())
                    continue
            output = self._run(shell, line, width)
            if output:
                channel.sendall(output.encode())
            if principal is not None:
                self.auth.account_command(principal, command,
                                          parts[1] if len(parts) > 1 else "")
            bar.draw(handler.status_provider())

        bar.teardown()
        if principal is not None:
            self.auth.account_login(principal, "stop", rem_addr=addr)
        try:
            channel.close()
        except Exception:
            pass