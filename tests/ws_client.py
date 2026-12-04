#!/usr/bin/env python3
"""Minimal WebSocket client for end-to-end testing of server.py.

Connects, expects replayed snapshot+state, sends a step command, expects an
ack and a fresh snapshot. Prints PASS/FAIL and exits accordingly.

    MEMPEEK_TOKEN=<token> python3 tests/ws_client.py [port]
"""
import base64
import hashlib
import json
import os
import socket
import struct
import sys

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WSClient:
    def __init__(self, host, port, path="/"):
        self.sock = socket.create_connection((host, port), timeout=20)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
               "Upgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            resp += self.sock.recv(4096)
        head, rest = resp.split(b"\r\n\r\n", 1)
        assert b"101" in head.split(b"\r\n")[0], head
        want = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest())
        assert want in head, "bad Sec-WebSocket-Accept"
        self.buf = rest

    def _recv_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_text(self, timeout=20):
        self.sock.settimeout(timeout)
        while True:
            b1, b2 = self._recv_exact(2)
            op = b1 & 0x0F
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._recv_exact(8))[0]
            payload = self._recv_exact(ln)
            if op == 0x9:  # ping → pong
                self.sock.sendall(bytes([0x8A, 0]))
                continue
            if op == 0x8:
                raise EOFError("server closed")
            if op == 0x1:
                return payload.decode()

    def send_text(self, s):
        payload = s.encode()
        n = len(payload)
        hdr = bytes([0x81])
        mask = os.urandom(4)
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        masked = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
        self.sock.sendall(hdr + mask + masked)


def run_e2e(port, token):
    """Connect, expect replayed snapshot+state, relay a step; True on success."""
    c = WSClient("127.0.0.1", port, path="/?token=" + token)
    msgs = []
    snap = None
    state = None
    for _ in range(12):
        m = json.loads(c.recv_text())
        msgs.append(m.get("type"))
        if m.get("type") == "snapshot" and not snap:
            snap = m
        if m.get("type") == "state" and not state:
            state = m
        if snap and state:
            break
    ok = True
    if not snap:
        print("FAIL: no snapshot replayed on connect")
        ok = False
    else:
        print(f"PASS: replayed snapshot seq={snap['seq']} "
              f"frames={len(snap['frames'])}")
    if not state:
        print("FAIL: no state replayed on connect")
        ok = False
    else:
        print(f"PASS: replayed state {state['state']}")
    if not (snap and state):
        return False

    c.send_text(json.dumps({"type": "command", "id": "w1", "cmd": "step",
                            "args": {}}))
    got_ack = got_snap = False
    seq_before = snap["seq"]
    for _ in range(8):
        m = json.loads(c.recv_text())
        if m.get("type") == "ack" and m.get("id") == "w1" and m.get("ok"):
            got_ack = True
        if m.get("type") == "snapshot" and m.get("seq") > seq_before:
            got_snap = True
            print(f"PASS: new snapshot seq={m['seq']} after command")
            break
    if not got_ack:
        print("FAIL: no ack for browser command")
        ok = False
    if not got_snap:
        print("FAIL: no fresh snapshot after step command")
        ok = False
    print("WS E2E " + ("PASSED" if ok else "FAILED"))
    return ok


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    sys.exit(0 if run_e2e(port, os.environ.get("MEMPEEK_TOKEN", "")) else 1)


if __name__ == "__main__":
    main()
