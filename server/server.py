#!/usr/bin/env python3
"""MemPeek relay server.

One process, two listeners:
  * HTTP + WebSocket on --port (default 8080): serves static/ and broadcasts
    driver messages to every connected browser; relays browser commands down.
  * TCP on --driver-port (default 9124): the capture engine's control link
    (newline-delimited JSON, bidirectional).
"""
import argparse
import asyncio
import hmac
import json
import os
import secrets
import sys
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "vendor"))
from minws import WSServer  # noqa: E402


OUTPUT_KEEP = 64 * 1024   # chars of program output kept for replay


class Hub:
    def __init__(self):
        self.clients = set()
        self.driver = None
        self.last_snapshot = None
        self.last_state = None
        self.output = []        # recent program-output messages (replayed on connect)
        self.output_bytes = 0

    # ---- browser side --------------------------------------------------
    async def on_connect(self, conn):
        self.clients.add(conn)
        # replay cached state so a (re)connecting page recovers instantly
        for m in self.output:
            await conn.send_text(json.dumps(m))
        if self.last_snapshot:
            await conn.send_text(json.dumps(self.last_snapshot))
        if self.last_state:
            await conn.send_text(json.dumps(self.last_state))
        if self.driver is None:
            await conn.send_text(json.dumps({
                "type": "diagnostic", "severity": "warning",
                "message": "no capture engine connected yet"}))

    async def on_message(self, conn, text):
        try:
            msg = json.loads(text)
        except Exception:
            await self._to(conn, {"type": "ack", "id": None, "ok": False,
                                  "error": "malformed json"})
            return
        if msg.get("type") != "command":
            await self._to(conn, {"type": "ack", "id": msg.get("id"),
                                  "ok": False, "error": "only commands accepted"})
            return
        if self.driver is None:
            await self._to(conn, {"type": "ack", "id": msg.get("id"), "ok": False,
                                  "error": "no capture engine connected"})
            return
        self.driver.write((json.dumps(msg) + "\n").encode())
        await self.driver.drain()

    def on_disconnect(self, conn):
        self.clients.discard(conn)

    async def _to(self, conn, obj):
        try:
            await conn.send_text(json.dumps(obj))
        except Exception:
            self.clients.discard(conn)

    async def broadcast(self, obj):
        text = json.dumps(obj)
        dead = []
        for c in list(self.clients):
            try:
                await c.send_text(text)
            except Exception:
                dead.append(c)
        for c in dead:
            self.clients.discard(c)

    # ---- driver side ---------------------------------------------------
    async def driver_conn(self, reader, writer):
        self.driver = writer
        print("[server] capture engine connected", flush=True)
        try:
            while True:
                line = await reader.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                t = msg.get("type")
                if t == "snapshot":
                    self.last_snapshot = msg
                elif t == "state":
                    self.last_state = msg
                elif t == "output":
                    self.output.append(msg)
                    self.output_bytes += len(msg.get("text", ""))
                    while self.output_bytes > OUTPUT_KEEP and len(self.output) > 1:
                        self.output_bytes -= len(self.output.pop(0).get("text", ""))
                await self.broadcast(msg)
        except Exception as e:
            print("[server] driver link error: %s" % e, flush=True)
        finally:
            if self.driver is writer:
                self.driver = None
            print("[server] capture engine disconnected", flush=True)


# ---- WebSocket gate: token + Host/Origin validation ---------------------
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


def make_ws_gate(token, bind_host):
    """Returns gate(path, headers) -> error text (reject, HTTP 403) or None.

    The WebSocket is a control channel (it can drive GDB), so an upgrade needs
    (1) a Host we serve, defeating DNS rebinding, (2) an Origin equal to that
    Host when a browser sends one, defeating cross-site WebSocket hijacking,
    and (3) the secret token, compared in constant time."""
    allowed = set(LOOPBACK_HOSTS) | {bind_host.lower()}

    def gate(path, headers):
        host = headers.get("host", "").lower()
        hostname = host.rsplit(":", 1)[0] if not host.endswith("]") else host
        if hostname not in allowed:
            return "forbidden host"
        origin = headers.get("origin")
        if origin is not None and origin.lower() not in ("http://" + host,
                                                         "https://" + host):
            return "forbidden origin"
        got = parse_qs(urlparse(path).query).get("token", [""])[0]
        if not hmac.compare_digest(got.encode(), token.encode()):
            return "missing or invalid token"
        return None

    return gate


# ---- /src: guarded source-file reader for the browser listing ----------
_MAX_SRC_BYTES = 2 * 1024 * 1024
_REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
            405: "Method Not Allowed", 413: "Payload Too Large"}


def _allowed_roots():
    roots = [os.path.realpath(os.getcwd()), os.path.realpath(ROOT)]
    out, seen = [], set()
    for r in roots:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def _within(real, root):
    try:
        return os.path.commonpath([real, root]) == root
    except ValueError:
        return False


async def _http_json(writer, code, obj):
    body = json.dumps(obj).encode()
    reason = _REASONS.get(code, "OK")
    writer.write((f"HTTP/1.1 {code} {reason}\r\n"
                  "Content-Type: application/json\r\n"
                  f"Content-Length: {len(body)}\r\n"
                  "Cache-Control: no-cache\r\nConnection: close\r\n\r\n").encode() + body)
    await writer.drain()


async def serve_src(method, path, writer):
    """HTTP hook: GET /src?path=<file> -> JSON {ok, path, lines}.

    Only files under the server's cwd or the repo root are served, so the
    endpoint cannot be used to read arbitrary host files. Returns True when
    the request was handled.
    """
    u = urlparse(path)
    if u.path != "/src":
        return False
    if method != "GET":
        await _http_json(writer, 405, {"ok": False, "error": "method not allowed"})
        return True
    want = parse_qs(u.query).get("path", [""])[0]
    if not want:
        await _http_json(writer, 400, {"ok": False, "error": "missing ?path="})
        return True
    real = os.path.realpath(want)
    roots = _allowed_roots()
    allowed = any(_within(real, r) for r in roots)
    if not allowed:
        await _http_json(writer, 403, {"ok": False, "error": "outside workspace"})
        return True
    if not os.path.isfile(real):
        await _http_json(writer, 404, {"ok": False, "error": "no such file"})
        return True
    try:
        with open(real, "rb") as fh:
            raw = fh.read(_MAX_SRC_BYTES + 1)
        if len(raw) > _MAX_SRC_BYTES:
            await _http_json(writer, 413, {"ok": False, "error": "file too large"})
            return True
        lines = raw.decode("utf-8", "replace").split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        await _http_json(writer, 200, {"ok": True, "path": real, "lines": lines})
    except OSError as e:
        await _http_json(writer, 404, {"ok": False, "error": str(e)})
    return True


async def main():
    ap = argparse.ArgumentParser(description="MemPeek relay server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080, help="HTTP+WebSocket port")
    ap.add_argument("--driver-port", type=int, default=9124,
                    help="capture-engine TCP port")
    ap.add_argument("--static", default=os.path.join(ROOT, "static"))
    ap.add_argument("--token", default=os.environ.get("MEMPEEK_TOKEN"),
                    help="WebSocket secret (default: random per start)")
    a = ap.parse_args()
    token = a.token or secrets.token_urlsafe(16)  # 128 bits

    hub = Hub()
    ws = WSServer(a.host, a.port, static_dir=a.static,
                  on_connect=hub.on_connect, on_message=hub.on_message,
                  on_disconnect=hub.on_disconnect, http_hook=serve_src,
                  ws_gate=make_ws_gate(token, a.host))
    drv = await asyncio.start_server(hub.driver_conn, a.host, a.driver_port)
    ws_srv = await ws.start()
    print(f"[server] UI:  http://{a.host}:{a.port}/?token={token}", flush=True)
    print(f"[server] WS:  ws://{a.host}:{a.port}/ (token required)", flush=True)
    print(f"[server] driver link on tcp/{a.driver_port}", flush=True)
    async with drv:
        async with ws_srv:
            await asyncio.gather(drv.serve_forever(), ws_srv.serve_forever())


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
