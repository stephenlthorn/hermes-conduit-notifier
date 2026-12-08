"""Live co-coding: view/control existing tmux sessions; never start a shell."""
from __future__ import annotations

import asyncio
import base64
import contextlib
import json

import anyio
from fastapi import HTTPException, Request, Response, WebSocket, WebSocketDisconnect

from . import core
from . import grok_live
from . import terminals
from . import workspace

router = core.router
MAX_FRAME_BYTES = 32 * 1024
SOCKET_BACKLOG = 64
SEND_TIMEOUT_S = 5
AUTH_INTERVAL_S = 1


def _host_module():
    return core._plugin_package_module("tmux_attach")


def _why_not(profile):
    refused = terminals._why_not(profile)
    if refused:
        return refused
    if getattr(workspace._workspace(profile), "_fs", None) is not None:
        return 501, "Existing sessions aren't available for SSH profiles"
    return None


async def _job(profile, operation):
    try:
        return await core._run_scoped(profile, operation, terminals._terminals_executor)
    except _host_module().TerminalError as exc:
        raise core.TokenError(exc.status, str(exc)) from None


def _one_use_credential(ws):
    # Hermes' browser tickets are consumed at upgrade. Re-running that check
    # would reject even the first frame, while simply caching True would miss
    # revocation. Until Hermes exposes a reusable ticket-session validator,
    # fail closed for these credentials. Paired apps use the existing session
    # token or the native plugin gate's connection-bound principal instead.
    protocols = ws.headers.get("sec-websocket-protocol", "").split(",")
    return bool(ws.query_params.get("ticket") or ws.query_params.get("internal")
                or any(p.strip().startswith("hermes-gateway-ticket.") for p in protocols))


@router.get("/terminals/attach/sessions")
async def attach_sessions(request: Request, response: Response, profile: str | None = None):
    response.headers.update(terminals.NO_STORE)
    profile = await core._conduit_route_profile_no_store(request, profile)

    def op():
        refused = _why_not(profile)
        if refused:
            return {"available": False, "reason": refused[1], "sessions": []}
        try:
            sessions = _host_module().host().list(core._limiter_key(profile))
        except _host_module().TerminalError as exc:
            return {"available": False, "reason": str(exc), "sessions": []}
        return {"available": True, "reason": None, "sessions": sessions}

    return await terminals._call(profile, op, "attach-list", check=False)


@router.websocket("/terminals/attach/socket")
async def attach_socket(ws: WebSocket):
    connection = None
    key = None
    tasks = []

    async def close(code, reason):
        with contextlib.suppress(Exception):
            await asyncio.wait_for(ws.close(code=code, reason=grok_live._close_reason(reason)), SEND_TIMEOUT_S)

    async def send(frame):
        await asyncio.wait_for(ws.send_json(frame), SEND_TIMEOUT_S)

    async def check(profile):
        if not await grok_live._ws_authorized(ws):
            raise core.TokenError(401, "Dashboard sign-in required")
        await core._conduit_route_profile(ws, profile)
        refused = await _job(profile, lambda: _why_not(profile))
        if refused:
            raise core.TokenError(*refused)

    try:
        if _one_use_credential(ws):
            await ws.accept()
            raise core.TokenError(401, "Use the paired app's session authentication for terminal attach")
        authorized = await grok_live._ws_authorized(ws)
        if not authorized:
            terminals._terminals_auth_failure_limiter.acquire("")
        await ws.accept()
        if not authorized:
            raise core.TokenError(401, "Dashboard sign-in required")
        profile = await core._conduit_route_profile(ws, (ws.query_params.get("profile") or "").strip() or None)
        await check(profile)
        await core._scoped_acquire(terminals._terminals_limiter, profile)
        owner = core._limiter_key(profile)
        # A bounded host operation runs to completion so cancellation can't orphan
        # a client created by an executor after the socket's finally ran.
        future = asyncio.create_task(_job(profile, lambda: _host_module().host().attach(
            owner, ws.query_params.get("id"), ws.query_params.get("cols", 80), ws.query_params.get("rows", 24))))
        try:
            connection = await asyncio.shield(future)
        except asyncio.CancelledError:
            def cleanup(done):
                if not done.cancelled() and done.exception() is None:
                    terminals._terminals_executor.submit(done.result().close)
            future.add_done_callback(cleanup)
            raise
        loop = asyncio.get_running_loop()
        queue = asyncio.Queue(maxsize=SOCKET_BACKLOG)
        overflow = asyncio.Event()

        def push(frame):
            if overflow.is_set():
                return
            try:
                queue.put_nowait(frame)
            except asyncio.QueueFull:
                overflow.set()

        def enqueue(frame):
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(push, frame)

        connection.changed = lambda mode: enqueue({"type": "control", "mode": mode})

        def output(chunk, _end):
            enqueue({"type": "output", "b64": base64.b64encode(chunk).decode("ascii")} if chunk is not None
                    else {"type": "exit"})

        key, missed, _, _ = connection.terminal.watch(output)
        await send({"type": "hello", "session": connection.row, "mode": "view"})
        if missed:
            await send({"type": "output", "b64": base64.b64encode(missed).decode("ascii")})
        if connection.terminal.exit_code is not None:
            await send({"type": "exit"})
            return

        async def sender():
            while True:
                frame = await queue.get()
                await send(frame)
                if frame["type"] == "exit":
                    await close(1000, "Detached")
                    return

        async def guard():
            while True:
                await asyncio.sleep(AUTH_INTERVAL_S)
                await check(profile)
                if overflow.is_set():
                    raise core.TokenError(413, "Fell behind; reconnect in view mode")

        async def receiver():
            while True:
                text = await ws.receive_text()
                if len(text.encode("utf-8")) > MAX_FRAME_BYTES:
                    raise core.TokenError(413, "Terminal frame is too large")
                await check(profile)
                try:
                    frame = json.loads(text)
                    if not isinstance(frame, dict):
                        raise ValueError()
                    kind = frame.get("type")
                    if kind == "detach":
                        await close(1000, "Detached")
                        return
                    if kind == "control" and frame.get("action") in ("take", "release"):
                        await _job(profile, lambda: connection.control(
                            frame["action"] == "take", frame.get("takeover") is True))
                    elif kind == "input" and isinstance(frame.get("data"), str):
                        await _job(profile, lambda: connection.write(frame["data"].encode("utf-8")))
                    elif kind == "resize":
                        await _job(profile, lambda: connection.resize(frame.get("cols"), frame.get("rows")))
                    else:
                        raise ValueError()
                except (ValueError, TypeError):
                    await send({"type": "error", "code": "invalid_frame", "message": "Invalid terminal frame"})
                except core.TokenError as exc:
                    if exc.status in (403, 409):
                        await send({"type": "error", "code": "read_only" if exc.status == 403 else "busy",
                                    "message": str(exc)})
                    else:
                        raise

        tasks = [asyncio.create_task(sender()), asyncio.create_task(receiver()), asyncio.create_task(guard())]
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    except (WebSocketDisconnect, asyncio.CancelledError):
        pass
    except (core.TokenError, HTTPException) as exc:
        status = getattr(exc, "status", None) or getattr(exc, "status_code", 500)
        code = {401: 4401, 404: 4404, 413: 4408, 429: 4408, 501: 4403}.get(status, 4403 if status < 500 else 4500)
        await close(code, str(exc.detail) if isinstance(exc, HTTPException) else str(exc))
    except asyncio.TimeoutError:
        await close(4408, "Fell behind; reconnect in view mode")
    except Exception:
        # No screen bytes, keystrokes, credentials or session names in logs.
        await close(4500, "The terminal attachment failed on the host")
    finally:
        # ASGI hosts can cancel a socket's scope on disconnect. Still release
        # the controller and reap only our attach client, even in that case.
        with anyio.CancelScope(shield=True):
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if connection is not None:
                if key is not None:
                    connection.terminal.unwatch(key)
                if any(task is not None and not task.done() for task in tasks):
                    # Rare disconnect-before-first-frame: wait until the group
                    # that closes after cancellation exits.
                    await asyncio.sleep(0.05)
                await asyncio.get_running_loop().run_in_executor(terminals._terminals_executor, connection.close)
