#!/usr/bin/env python3
"""Every asset the page references must be served (HTTP 200, right type), the
page must declare an icon so browsers do not request a missing /favicon.ico,
and every control in the page must actually be wired up in app.js.

    python3 tests/test_static.py
"""
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT, DPORT = 8442, 9442
FAILURES = []


def check(cond, label):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    if not cond:
        FAILURES.append(label)


class Refs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.refs, self.icon, self.buttons = [], None, []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "button" and (a.get("id") or "").startswith("btn-"):
            self.buttons.append(a["id"])
        if tag == "link" and a.get("href"):
            self.refs.append(a["href"])
            if "icon" in (a.get("rel") or ""):
                self.icon = a["href"]
        if tag == "script" and a.get("src"):
            self.refs.append(a["src"])


def main():
    srv = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "server", "server.py"), "--port", str(PORT),
         "--driver-port", str(DPORT), "--token", "t"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        base = f"http://127.0.0.1:{PORT}"
        print("== static assets ==")
        html = urllib.request.urlopen(base + "/").read().decode()
        p = Refs()
        p.feed(html)
        check(p.icon is not None, "page declares an icon")
        check(len(p.refs) >= 3, f"page references {len(p.refs)} local assets")
        for ref in p.refs:
            try:
                r = urllib.request.urlopen(f"{base}/{ref}")
                check(r.status == 200 and len(r.read()) > 0, f"{ref} -> 200")
            except urllib.error.HTTPError as e:
                check(False, f"{ref} -> HTTP {e.code}")
        if p.icon:
            ct = urllib.request.urlopen(f"{base}/{p.icon}").headers.get("Content-Type", "")
            check(ct.startswith("image/"), f"icon served as {ct}")

        print("== controls are wired ==")
        js = urllib.request.urlopen(f"{base}/app.js").read().decode()
        for bid in p.buttons:
            check(f'$("{bid}")' in js, f"{bid} has a handler in app.js")
    finally:
        srv.terminate()
        srv.wait(timeout=5)
    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURES")
        sys.exit(1)
    print("STATIC TESTS PASSED")


if __name__ == "__main__":
    main()
