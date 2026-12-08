"""Real isolated tmux ↔ notifier contract/security tests. Never use a personal server."""
import base64
import importlib.util
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import time
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

ROOT = pathlib.Path(__file__).resolve().parents[1]
BASE = "/api/plugins/conduit_push"
pytestmark = pytest.mark.skipif(not shutil.which("tmux") or sys.platform == "win32", reason="tmux + POSIX required")
if "hermes_constants" not in sys.modules:
    hc = types.ModuleType("hermes_constants")
    hc.get_hermes_home = lambda: pathlib.Path(os.environ["CONDUIT_TESTS_NO_HOME"])
    sys.modules["hermes_constants"] = hc
spec = importlib.util.spec_from_file_location("conduit_plugin_api_attach_test", ROOT / "dashboard/plugin_api.py")
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
ta = api.core._plugin_package_module("tmux_attach")


def until(check, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("timed out waiting for disposable tmux")


@pytest.fixture
def isolated(tmp_path):
    # Short enough for macOS sockaddr_un, always in the managed scratch tree.
    socket = pathlib.Path(os.environ.get("TMPDIR", str(tmp_path))) / ("attach-" + secrets.token_hex(5))
    argv = [shutil.which("tmux"), "-S", str(socket), "-f", "/dev/null"]

    def run(*args):
        return subprocess.run([*argv, *args], check=True, capture_output=True, timeout=5).stdout.decode().strip()

    # A foreground literal echo program, not a production shell/agent.
    program = tmp_path / "echo.py"
    program.write_text("import sys\nprint('READY-DISPOSABLE', flush=True)\nfor line in sys.stdin:\n print('REPLY:' + line.rstrip(), flush=True)\n")
    import shlex
    run("new-session", "-d", "-s", "disposable", "-x", "80", "-y", "24",
        shlex.join([sys.executable, "-u", str(program)]))
    host = ta.AttachHost(argv)
    pid = run("display-message", "-p", "-t", "disposable", "#{pane_pid}")
    try:
        yield host, run, pid
    finally:
        host.close_all()
        subprocess.run([*argv, "kill-server"], capture_output=True, timeout=5)
        socket.unlink(missing_ok=True)


def screen(connection):
    return connection.terminal.since(0)[0]


def test_two_clients_view_control_literal_input_takeover_detach_and_original_survives(isolated):
    host, run, pid = isolated
    row = host.list("owner")[0]
    # Represents the user's original native tmux client, independent of Conduit.
    original = host.attach("owner", row["id"])
    first = host.attach("owner", row["id"])
    second = host.attach("owner", row["id"])
    try:
        until(lambda: b"READY-DISPOSABLE" in screen(first) and b"READY-DISPOSABLE" in screen(second))
        assert all(c.mode == "view" for c in (first, second))
        flags = run("list-clients", "-F", "#{client_flags}")
        assert "ignore-size" in flags
        with pytest.raises(ta.TerminalError, match="keyboard control"):
            second.write(b"NO-VIEWER-INPUT\n")
        first.control(True)
        first.write(b"literal ; $(not-a-shell)\r")
        until(lambda: b"REPLY:literal ; $(not-a-shell)" in screen(first)
              and b"REPLY:literal ; $(not-a-shell)" in screen(second))
        assert "NO-VIEWER-INPUT" not in run("capture-pane", "-p", "-t", "disposable")
        with pytest.raises(ta.TerminalError) as busy:
            second.control(True)
        assert busy.value.status == 409
        seen = []
        first.changed = seen.append
        second.control(True, takeover=True)
        assert seen == ["view"] and first.mode == "view" and second.mode == "control"
        with pytest.raises(ta.TerminalError):
            first.write(b"not-controller\r")
        second.resize(100, 30)
        assert second.terminal.cols == 100
        second.control(False)
        assert second.mode == "view"
        with pytest.raises(ta.TerminalError):
            second.write(b"released\r")
        first.close()
        second.close()
        again = host.attach("owner", row["id"])
        assert again.mode == "view"
        assert run("display-message", "-p", "-t", "disposable", "#{pane_pid}") == pid
        assert original.terminal.exit_code is None
        assert str(original.terminal.pid) in run("list-clients", "-F", "#{client_pid}")
    finally:
        original.close()


def test_ids_are_owner_host_incarnation_bound_and_rechecked(isolated):
    host, run, _ = isolated
    opaque = host.list("alice")[0]["id"]
    assert opaque != host.list("bob")[0]["id"]
    for owner, token in [("bob", opaque), ("alice", "$0"), ("alice", "x" * 64), ("alice", None)]:
        with pytest.raises(ta.TerminalError) as exc:
            host.attach(owner, token)
        assert exc.value.status == 404
    other = ta.AttachHost(host.argv)
    with pytest.raises(ta.TerminalError):
        other.resolve("alice", opaque)
    run("kill-session", "-t", "disposable")
    with pytest.raises(ta.TerminalError) as exc:
        host.attach("alice", opaque)
    assert exc.value.status == 404


@pytest.fixture
def client(isolated, monkeypatch, tmp_path):
    host, _, _ = isolated
    state = {"authorized": True}

    async def authorized(ws):
        return state["authorized"] and ws.headers.get("origin") != "https://evil.example"

    monkeypatch.setattr(ta, "_host", host)
    monkeypatch.setattr(api.grok_live, "_ws_authorized", authorized)
    monkeypatch.setattr(api.workspace, "_managed_boundary", lambda: None)
    monkeypatch.setattr(api.workspace, "_workspace", lambda profile: types.SimpleNamespace(_fs=None))
    monkeypatch.setattr(api.terminals, "_settings_path", lambda: str(tmp_path / "settings.json"))
    app = FastAPI()
    app.include_router(api.router, prefix=BASE)
    with TestClient(app) as test:
        yield test, state


def session(client):
    test, _ = client
    response = test.get(BASE + "/terminals/attach/sessions")
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["available"] is True
    return response.json()["sessions"][0]["id"]


def socket_url(opaque):
    return BASE + "/terminals/attach/socket?id=" + opaque


def receive_type(ws, kind):
    for _ in range(200):
        frame = ws.receive_json()
        if frame["type"] == kind:
            return frame
    raise AssertionError("expected frame type not received")


def test_real_notifier_socket_contract_and_disconnect_releases_control(client, isolated):
    test, _ = client
    opaque = session(client)
    with test.websocket_connect(socket_url(opaque)) as first, test.websocket_connect(socket_url(opaque)) as second:
        assert first.receive_json()["mode"] == "view"
        assert second.receive_json()["session"]["id"] == opaque
        second.send_json({"type": "input", "data": "refused\r"})
        assert receive_type(second, "error")["code"] == "read_only"
        first.send_json({"type": "control", "action": "take"})
        assert receive_type(first, "control")["mode"] == "control"
        second.send_json({"type": "control", "action": "take"})
        assert receive_type(second, "error")["code"] == "busy"
        second.send_json({"type": "control", "action": "take", "takeover": True})
        assert receive_type(second, "control")["mode"] == "control"
        assert receive_type(first, "control")["mode"] == "view"
        second.send_json({"type": "input", "data": "socket-smoke\r"})
        seen = b""
        while b"REPLY:socket-smoke" not in seen:
            seen += base64.b64decode(receive_type(first, "output")["b64"])
        second.send_json({"type": "detach"})
        with pytest.raises(WebSocketDisconnect) as exc:
            while True:
                second.receive_json()
        assert exc.value.code == 1000
    host, run, pid = isolated
    until(lambda: not host._connections)
    assert run("display-message", "-p", "-t", "disposable", "#{pane_pid}") == pid
    with test.websocket_connect(socket_url(opaque)) as again:
        assert again.receive_json()["mode"] == "view"
        again.send_json({"type": "control", "action": "take"})
        assert receive_type(again, "control")["mode"] == "control"


@pytest.mark.parametrize("case", ["auth", "origin", "id", "disabled", "hosted", "ssh", "profile"])
def test_negative_socket_gates(client, monkeypatch, case):
    test, state = client
    opaque = session(client)
    headers = {}
    if case == "auth":
        state["authorized"] = False
    elif case == "origin":
        headers["origin"] = "https://evil.example"
    elif case == "id":
        opaque = "nope"
    elif case == "disabled":
        monkeypatch.setattr(api.terminals, "terminals_enabled", lambda: False)
    elif case == "hosted":
        monkeypatch.setattr(api.workspace, "_managed_boundary", lambda: "/locked")
    elif case == "ssh":
        monkeypatch.setattr(api.workspace, "_workspace", lambda profile: types.SimpleNamespace(_fs=object()))
    else:
        async def refused(*args):
            raise HTTPException(403, "Profile plugin is off")
        from fastapi import HTTPException
        monkeypatch.setattr(api.core, "_conduit_route_profile", refused)
    with test.websocket_connect(socket_url(opaque), headers=headers) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == (4401 if case in ("auth", "origin") else 4404 if case == "id" else 4403)


@pytest.mark.parametrize("case", ["auth", "disabled", "profile"])
def test_idle_live_socket_revocation(client, monkeypatch, case):
    test, state = client
    with test.websocket_connect(socket_url(session(client))) as ws:
        assert ws.receive_json()["mode"] == "view"
        if case == "auth":
            state["authorized"] = False
        elif case == "disabled":
            monkeypatch.setattr(api.terminals, "terminals_enabled", lambda: False)
        else:
            from fastapi import HTTPException
            async def refused(*args):
                raise HTTPException(403, "Profile plugin turned off")
            monkeypatch.setattr(api.core, "_conduit_route_profile", refused)
        with pytest.raises(WebSocketDisconnect) as exc:
            while True:
                ws.receive_json()
        assert exc.value.code == (4401 if case == "auth" else 4403)


def test_oversized_frame_closes_and_invalid_frame_is_nonfatal(client):
    test, _ = client
    with test.websocket_connect(socket_url(session(client))) as ws:
        assert ws.receive_json()["type"] == "hello"
        ws.send_text("not json")
        assert receive_type(ws, "error")["code"] == "invalid_frame"
        ws.send_text("x" * (api.terminal_attach.MAX_FRAME_BYTES + 1))
        with pytest.raises(WebSocketDisconnect) as exc:
            while True:
                ws.receive_json()
        assert exc.value.code == 4408


def test_exit_and_reconnect_after_exit(client, isolated):
    test, _ = client
    _, run, _ = isolated
    opaque = session(client)
    with test.websocket_connect(socket_url(opaque)) as ws:
        assert ws.receive_json()["type"] == "hello"
        run("kill-session", "-t", "disposable")
        assert receive_type(ws, "exit") == {"type": "exit"}
    with test.websocket_connect(socket_url(opaque)) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 4404


def test_missing_tmux_and_disabled_discovery(client, monkeypatch):
    test, _ = client
    monkeypatch.setattr(ta._host, "argv", ["/nonexistent/conduit-tmux"])
    result = test.get(BASE + "/terminals/attach/sessions").json()
    assert result["available"] is False and "tmux" in result["reason"]
    monkeypatch.setattr(api.terminals, "terminals_enabled", lambda: False)
    assert test.get(BASE + "/terminals/attach/sessions").json()["sessions"] == []
    assert "terminal-attach-v1" in api.capabilities.ROUTE_CAPABILITIES


@pytest.mark.parametrize("credential", ["ticket", "internal", "subprotocol"])
def test_one_use_browser_credentials_fail_closed(client, credential):
    test, _ = client
    url = socket_url(session(client))
    headers = {}
    if credential == "subprotocol":
        headers["sec-websocket-protocol"] = "hermes-gateway, hermes-gateway-ticket.one-use"
    else:
        url += "&" + credential + "=one-use"
    with test.websocket_connect(url, headers=headers) as ws:
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
    assert exc.value.code == 4401


def test_slow_client_send_timeout_releases_attachment(client, monkeypatch, isolated):
    import asyncio
    from starlette.websockets import WebSocket
    test, _ = client
    original = WebSocket.send_json

    async def slow(ws, frame, *args, **kwargs):
        if frame.get("type") == "output":
            await asyncio.sleep(0.2)
        await original(ws, frame, *args, **kwargs)

    monkeypatch.setattr(WebSocket, "send_json", slow)
    monkeypatch.setattr(api.terminal_attach, "SEND_TIMEOUT_S", 0.03)
    with test.websocket_connect(socket_url(session(client))) as ws:
        assert ws.receive_json()["type"] == "hello"
        with pytest.raises(WebSocketDisconnect) as exc:
            while True:
                ws.receive_json()
    assert exc.value.code == 4408
    host, _, _ = isolated
    until(lambda: not host._connections)


def test_nonblocking_input_is_bounded_even_if_tmux_stops_reading(isolated, monkeypatch):
    host, _, _ = isolated
    connection = host.attach("me", host.list("me")[0]["id"])
    connection.control(True)
    assert os.get_blocking(connection.terminal.fd) is False
    real_write = os.write

    def full(fd, data):
        if fd == connection.terminal.fd:
            raise BlockingIOError(ta.terminal_host.errno.EAGAIN, "full")
        return real_write(fd, data)

    monkeypatch.setattr(ta.terminal_host, "WRITE_TIMEOUT_S", 0.03)
    monkeypatch.setattr(ta.terminal_host.os, "write", full)
    started = time.monotonic()
    with pytest.raises(ta.TerminalError, match="isn't reading"):
        connection.write(b"literal")
    assert time.monotonic() - started < 1


def test_control_is_shared_across_profile_ids_for_the_same_tmux_session(isolated):
    host, _, _ = isolated
    first = host.attach("first-profile", host.list("first-profile")[0]["id"])
    second = host.attach("second-profile", host.list("second-profile")[0]["id"])
    first.control(True)
    with pytest.raises(ta.TerminalError) as busy:
        second.control(True)
    assert busy.value.status == 409
    with pytest.raises(ta.TerminalError) as too_much:
        first.write(b"x" * (ta.MAX_INPUT_BYTES + 1))
    assert too_much.value.status == 413
