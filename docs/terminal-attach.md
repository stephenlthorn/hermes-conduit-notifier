# terminal-attach-v1

All routes use `/api/plugins/conduit_push`, the existing paired dashboard authentication and optional `profile` query. Capability absent: hide Existing session, keep ordinary terminals unchanged.

## Discover and connect

`GET /terminals/attach/sessions` returns `{ok:true,available:true,reason:null,sessions:[{id:"opaque",name:"dev",windows:1,attached:1}]}`. A refused host returns `available:false`, a plain-text reason and no sessions. The OS user's default local tmux server only: no arbitrary socket, shell creation, SSH host or command argument. Session IDs are HMAC-bound to this host process, tmux server/session incarnation and profile. Refresh after restart/exit.

`WS /terminals/attach/socket?id=OPAQUE&profile=...&cols=80&rows=24` uses paired app session-token authentication or Hermes' native plugin WebSocket gate. Browser one-use `ticket`, ticket subprotocol and `internal` credentials are **not supported**: re-consuming them would fail and caching success would skip revocation. They fail closed with 4401. No public/shared link or new listener. Every socket starts in **view** mode. No `since` or input replay: tmux redraws the current screen each time.

Server frames:

- `hello`: `{type:"hello",session:{id,name,windows,attached},mode:"view"}`.
- `output`: `{type:"output",b64:"..."}` terminal bytes. Use an ANSI renderer, never HTML; escape sequences must not silently grant clipboard/file/URL permissions. Do not persist screen or input in chat, analytics, client storage or plugin files.
- `control`: `{type:"control",mode:"view"|"control"}`. A takeover demotes the previous controller and notifies it.
- `error`: `{type:"error",code:"read_only"|"busy"|"invalid_frame",message:"..."}`. Nonfatal; show the reason. Never silently retry a busy request with takeover.
- `exit`: `{type:"exit"}`, then close 1000 when the attach client ends.

Client frames:

- `{type:"control",action:"take",takeover:false}`: explicit Take Keyboard Control. Ask for confirmation before retrying busy with `takeover:true`.
- `{type:"control",action:"release"}`: return to view.
- `{type:"input",data:"literal terminal bytes as UTF-8 text"}`: only after a control-mode event. Independently enforced by the host, with one controller per selected tmux session across profiles. Escape is `\u001b`, Ctrl-C `\u0003`, arrows `\u001b[A/B/C/D`. No model/voice input tool.
- `{type:"resize",cols:100,rows:30}`: bounded to 2..500 × 2..200. Viewers have tmux `ignore-size`; only the controller contributes to normal tmux window sizing.
- `{type:"detach"}` or close socket: end only this attach client and release its control. Never DELETE `/terminals` for an attachment. Close on background/switch/disconnect; reconnect always view-only and never resends input.

Host limits: 32 connections, 128 listed sessions, 256 KiB retained stream per connection in RAM, 64 × 64 KiB maximum queued output chunks, 5 s send timeout, 32 KiB UTF-8 JSON frame / 16 KiB input. Slow and oversized frames close 4408; malformed frames get an error. Expired/revoked standing auth is rechecked before every frame and every second while idle, along with profile permission and the host Allow terminals switch.

Close codes: 4401 auth/origin, 4403 setting/host/profile refusal, 4404 invalid/stale/cross-owner session ID, 4408 slow/oversized/rate-limit, 4500 host error, 1000 detach/exit. Setting-off disconnects attachments without killing tmux panes/sessions or native clients. No Watch/CarPlay/voice support. Linux/macOS with tmux required; Windows, managed/locked hosts and SSH profiles refuse.

Implementation: `tmux_attach.py`, `dashboard/api/terminal_attach.py`. Tests: `tests/test_terminal_attach.py` creates an isolated `tmux -S` socket and disposable foreground echo program; it never touches a personal server. Read-only is the host's controller lock, not tmux `-r` (tmux deliberately cannot remove that flag). Native tmux clients remain independent and can still type.
