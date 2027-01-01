#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 Itay Glick
#
# `itai login` makes itai:// links open itai, and `itai logout` ends it: tried with the system's own
# way to open a link, against a stand-in hub that only lists one device.
#   python3 scripts/itai_link_smoke.py target/debug/itai
import http.server, json, os, subprocess, sys, threading, time

ITAI = os.path.abspath(sys.argv[1])
LINK = "itai://screen/hc-0123abcd"
asked = []


class Hub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        asked.append(self.path.split("?")[0])
        ok = "agents" in self.path
        b = json.dumps({"agents": [{"name": "line-pc", "ip": "hc-0123abcd", "scheme": "relay", "port": 0, "online": True}]} if ok else {"error": "not here"}).encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    do_POST = do_GET

    def log_message(self, *a):
        pass


def open_link():
    if sys.platform == "win32":
        os.startfile(LINK)
    elif sys.platform == "darwin":
        subprocess.run(["open", LINK], check=True)
    else:
        subprocess.run(["xdg-open", LINK], check=True, timeout=20)


def main():
    hub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hub)
    threading.Thread(target=hub.serve_forever, daemon=True).start()
    env = {k: v for k, v in os.environ.items() if k not in ("HAIVE_HUB", "HIVE_MCP_TOKEN", "HIVE_OWNER")}
    env["HIVE_MCP_TOKEN"] = "stand-in"
    r = subprocess.run([ITAI, "--hub", f"http://127.0.0.1:{hub.server_port}", "login", f"http://127.0.0.1:{hub.server_port}"], env=env, capture_output=True, text=True, timeout=90)
    print(r.stdout, r.stderr, sep="")
    if r.returncode or "now opens this program" not in r.stdout:
        sys.exit("login did not set the link up")
    asked.clear()
    open_link()
    end = time.time() + 60
    while not asked and time.time() < end:
        time.sleep(0.5)
    print("the hub was asked for:", asked)
    out = subprocess.run([ITAI, "logout"], env=env, capture_output=True, text=True, timeout=60)
    print(out.stdout, out.stderr, sep="")
    if not asked:
        sys.exit("the link did not open itai")
    if out.returncode:
        sys.exit("logout failed")
    print("ok")


main()
