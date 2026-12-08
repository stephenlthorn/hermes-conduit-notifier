"""Ephemeral, owner-bound attachments to an existing local tmux server.

Never creates/kills a tmux session, pane or another client. Screen bytes stay
in bounded RAM in terminal_host.Terminal; only our own attach process ends.
No socket path, executable, command or tmux target comes from a request.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
import threading
import time

from . import terminal_host

TerminalError = terminal_host.TerminalError
MAX_CONNECTIONS = 32
MAX_INPUT_BYTES = 16 * 1024


class AttachHost:
    def __init__(self, argv=None):
        # argv is a host-side test seam for an isolated tmux -S socket only.
        executable = shutil.which("tmux")
        self.argv = argv if argv is not None else ([executable] if executable else None)
        self._secret = secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._connections = set()
        self._controllers = {}

    def _run(self, *args):
        if not self.argv:
            raise TerminalError(501, "Install tmux on this Hermes host to attach an existing session")
        try:
            result = subprocess.run([*self.argv, *args], capture_output=True, timeout=3,
                                    env={k: v for k, v in os.environ.items() if k != "TMUX"})
        except FileNotFoundError:
            raise TerminalError(501, "tmux isn't installed on this Hermes host") from None
        except (OSError, subprocess.TimeoutExpired):
            raise TerminalError(503, "tmux didn't answer on this Hermes host") from None
        if len(result.stdout) > 256 * 1024:
            raise TerminalError(503, "The tmux listing is too large")
        return result

    def _sessions(self):
        # Identity includes server PID and session creation time, not names.
        result = self._run("list-sessions", "-F",
                           "#{pid}\t#{session_id}\t#{session_created}\t#{session_windows}\t#{session_attached}\t#{session_name}")
        if result.returncode:
            # No running server/sessions is normal. Other failures stay visible.
            if b"no server running" in result.stderr or b"error connecting" in result.stderr or b"no sessions" in result.stderr:
                return []
            raise TerminalError(503, "Couldn't list this host's tmux sessions")
        rows = []
        for line in result.stdout.decode("utf-8", "replace").splitlines()[:128]:
            fields = line.split("\t", 5)
            if len(fields) != 6:
                continue
            pid, sid, created, windows, attached, name = fields
            if not (pid.isdigit() and sid.startswith("$") and sid[1:].isdigit() and created.isdigit()
                    and windows.isdigit() and attached.isdigit()):
                continue
            rows.append((f"{pid}:{sid}:{created}", sid,
                         {"name": name[:160], "windows": int(windows), "attached": int(attached)}))
        return rows

    def _id(self, owner, identity):
        payload = json.dumps([owner, self.argv, identity], separators=(",", ":")).encode()
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def list(self, owner):
        return [{"id": self._id(owner, identity), **row} for identity, _, row in self._sessions()]

    def resolve(self, owner, opaque):
        if isinstance(opaque, str) and len(opaque) == 64:
            for identity, sid, row in self._sessions():
                if hmac.compare_digest(self._id(owner, identity), opaque):
                    return identity, sid, {"id": opaque, **row}
        raise TerminalError(404, "That tmux session is no longer available; refresh the list")

    def attach(self, owner, opaque, cols=80, rows=24):
        with self._lock:
            if len(self._connections) >= MAX_CONNECTIONS:
                raise TerminalError(429, "Too many attached terminal connections")
            identity, sid, row = self.resolve(owner, opaque)
            if not self.argv:
                raise TerminalError(501, "tmux isn't installed on this Hermes host")
            cols, rows = terminal_host._size(cols, rows)
            terminal = terminal_host.Terminal(owner, os.path.expanduser("~"), row["name"], cols, rows,
                argv=["/usr/bin/env", "-u", "TMUX", *self.argv, "-u", "attach-session", "-E", "-f",
                      "ignore-size", "-t", sid], nonblocking=True)
            # The attach client must be registered before refresh-client can target it.
            deadline = time.monotonic() + 3
            target = None
            try:
                while time.monotonic() < deadline and terminal.exit_code is None:
                    result = self._run("list-clients", "-F", "#{client_pid}\t#{client_tty}")
                    for line in result.stdout.decode().splitlines():
                        pid, _, tty = line.partition("\t")
                        if pid == str(terminal.pid):
                            target = tty
                            break
                    if target:
                        break
                    time.sleep(0.02)
                if not target:
                    raise TerminalError(503, "Couldn't attach to this tmux session")
                self.resolve(owner, opaque)  # don't attach to a restarted server's reused $id
            except BaseException:
                terminal.close()
                raise
            connection = Attachment(self, identity, row, terminal, target)
            self._connections.add(connection)
            return connection

    def close_all(self):
        with self._lock:
            for connection in list(self._connections):
                connection.close()


class Attachment:
    def __init__(self, host, identity, row, terminal, target):
        self.host, self.identity, self.row = host, identity, row
        self.terminal, self.target = terminal, target
        self.mode = "view"
        self.changed = lambda mode: None

    def _flags(self, control):
        if self.terminal.exit_code is not None or self.terminal._process.poll() is not None:
            raise TerminalError(404, "This tmux attachment has ended")
        clients = self.host._run("list-clients", "-F", "#{client_pid}\t#{client_tty}")
        if f"{self.terminal.pid}\t{self.target}" not in clients.stdout.decode().splitlines():
            raise TerminalError(404, "This tmux attachment has ended")
        # tmux deliberately cannot remove read-only once set. Keyboard mode
        # is therefore enforced here, under the controller lock, not with -r.
        flags = "!ignore-size" if control else "ignore-size"
        result = self.host._run("refresh-client", "-t", self.target, "-f", flags)
        if result.returncode:
            raise TerminalError(404, "This tmux attachment has ended")

    def control(self, take=False, takeover=False):
        with self.host._lock:
            if self not in self.host._connections:
                raise TerminalError(404, "This tmux attachment has ended")
            previous = self.host._controllers.get(self.identity)
            if take:
                if previous is not None and previous is not self:
                    if not takeover:
                        raise TerminalError(409, "Another Conduit connection has keyboard control")
                    previous._flags(False)
                    previous.mode = "view"
                    previous.changed("view")
                    self.host._controllers.pop(self.identity, None)
                self._flags(True)
                self.host._controllers[self.identity] = self
                self.mode = "control"
            else:
                self._flags(False)
                if previous is self:
                    self.host._controllers.pop(self.identity, None)
                self.mode = "view"
            self.changed(self.mode)

    def write(self, data):
        with self.host._lock:
            if self.mode != "control" or self.host._controllers.get(self.identity) is not self:
                raise TerminalError(403, "Take keyboard control before typing")
            if len(data) > MAX_INPUT_BYTES:
                raise TerminalError(413, "That's too much to type at once")
            self.terminal.write(data)

    def resize(self, cols, rows):
        with self.host._lock:
            self.terminal.resize(cols, rows)

    def close(self):
        with self.host._lock:
            self.mode = "view"
            if self.host._controllers.get(self.identity) is self:
                self.host._controllers.pop(self.identity, None)
            self.host._connections.discard(self)
        # Only this tmux client process is signalled, never the server/session.
        self.terminal.close()


_host = None
_host_lock = threading.Lock()


def host():
    global _host
    with _host_lock:
        if _host is None:
            _host = AttachHost()
        return _host
