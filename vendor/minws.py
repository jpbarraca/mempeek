"""Minimal asyncio HTTP + WebSocket (RFC6455 subset) server — zero dependencies.

Supports exactly what MemPeek needs:
  * HTTP GET for static frontend files
  * WebSocket upgrade + unfragmented text frames (client frames are masked,
    as browsers always send them)
"""
import asyncio
import base64
import hashlib
import os
import struct

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
}


class WSConn:
    """One upgraded WebSocket connection."""

    def __init__(self, reader, writer):
        self.r, self.w = reader, writer
        self.open = True

    async def recv_text(self):
        """Next text message, or None when the peer closes / link breaks."""
        while self.open:
            hdr = await self.r.readexactly(2)
            op = hdr[0] & 0x0F
            masked = hdr[1] & 0x80
            ln = hdr[1] & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", await self.r.readexactly(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", await self.r.readexactly(8))[0]
            mask = await self.r.readexactly(4) if masked else b""
            payload = await self.r.readexactly(ln) if ln else b""
            if masked and payload:
                payload = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
            if op == 0x8:                                   # close
                await self.close()
                return None
            if op == 0x9:                                   # ping → pong
                await self._frame(0xA, payload)
                continue
            if op == 0xA:                                   # pong
                continue
            if op in (0x1, 0x2):                            # text / binary
                return payload.decode("utf-8", "replace")
            # other opcodes ignored (no fragmentation support needed)

    async def _frame(self, op, payload=b""):
        n = len(payload)
        hdr = bytes([0x80 | op])
        if n < 126:
            hdr += bytes([n])
        elif n < 65536:
            hdr += bytes([126]) + struct.pack(">H", n)
        else:
            hdr += bytes([127]) + struct.pack(">Q", n)
        self.w.write(hdr + payload)
        await self.w.drain()

    async def send_text(self, s):
        if self.open:
            await self._frame(0x1, s.encode())

    async def close(self):
        if self.open:
            self.open = False
            try:
                await self._frame(0x8, b"")
            except Exception:
                pass


class WSServer:
    """Single-port server: HTTP static files + WebSocket endpoints."""

    def __init__(self, host, port, static_dir, on_connect, on_message,
                 on_disconnect, http_hook=None, ws_gate=None):
        self.host, self.port, self.static_dir = host, port, static_dir
        self.on_connect, self.on_message, self.on_disconnect = \
            on_connect, on_message, on_disconnect
        self.http_hook = http_hook  # optional async (method, path, writer) -> bool
        self.ws_gate = ws_gate      # optional (path, headers) -> error text or None

    async def start(self):
        return await asyncio.start_server(self._handle, self.host, self.port)

    async def serve(self):
        srv = await self.start()
        await srv.serve_forever()

    async def _handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(self._read_head(reader), timeout=15)
        except Exception:
            head = None
        if head is None:
            writer.close()
            return
        method, path, headers = head
        if headers.get("upgrade", "").lower() == "websocket" \
                and headers.get("sec-websocket-key"):
            denied = self.ws_gate(path, headers) if self.ws_gate else None
            if denied:
                await self._reply(writer, 403, denied)
                return
            await self._ws(reader, writer, headers)
        elif self.http_hook and await self.http_hook(method, path, writer):
            pass  # custom route handled the request
        else:
            await self._static(method, path, writer)

    async def _read_head(self, reader):
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = await reader.read(4096)
            if not chunk:
                return None
            head += chunk
            if len(head) > 65536:
                return None
        lines = head.decode("latin1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0] if parts else ""
        path = parts[1] if len(parts) > 1 else "/"
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return method, path, headers

    async def _ws(self, reader, writer, headers):
        key = headers["sec-websocket-key"]
        accept = base64.b64encode(
            hashlib.sha1((key + _GUID).encode()).digest()).decode()
        writer.write(("HTTP/1.1 101 Switching Protocols\r\n"
                      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: " + accept + "\r\n\r\n").encode())
        await writer.drain()
        conn = WSConn(reader, writer)
        try:
            await self.on_connect(conn)
            while True:
                text = await conn.recv_text()
                if text is None:
                    break
                await self.on_message(conn, text)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self.on_disconnect(conn)
            try:
                writer.close()
            except Exception:
                pass

    async def _static(self, method, path, writer):
        if method != "GET":
            await self._reply(writer, 405, "method not allowed")
            return
        rel = path.split("?")[0].lstrip("/")
        if rel == "":
            rel = "index.html"
        rel = os.path.normpath(rel)
        if rel.startswith("..") or os.path.isabs(rel):
            await self._reply(writer, 403, "forbidden")
            return
        fp = os.path.join(self.static_dir, rel)
        if not os.path.isfile(fp):
            await self._reply(writer, 404, "not found: " + rel)
            return
        ext = os.path.splitext(fp)[1].lower()
        ctype = _TYPES.get(ext, "application/octet-stream")
        with open(fp, "rb") as fh:
            body = fh.read()
        writer.write((f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\n"
                      f"Content-Length: {len(body)}\r\n"
                      "Cache-Control: no-cache\r\nConnection: close\r\n\r\n"
                      ).encode() + body)
        await writer.drain()

    async def _reply(self, writer, code, text):
        body = text.encode()
        writer.write((f"HTTP/1.1 {code} {text}\r\n"
                      "Content-Type: text/plain\r\n"
                      f"Content-Length: {len(body)}\r\n"
                      "Connection: close\r\n\r\n").encode() + body)
        await writer.drain()
