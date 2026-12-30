#!/usr/bin/env python3
"""The assistant's menu bar icon and window on a real Mac (CI), from an app bundle as shipped.

    mac_assistant_smoke.py <it-ai binary> <out dir>

Stands in for the agent: serves the page, starts `--assistant-helper`, opens the chat over its
pipe, and checks that the window loaded the page with its key and that the helper ends with us.
"""
import http.server, json, os, plistlib, shutil, subprocess, sys, threading, time

exe, out = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.makedirs(out, exist_ok=True)
app = os.path.join(out, "IT-AI.app", "Contents")
os.makedirs(os.path.join(app, "MacOS"))
inside = os.path.join(app, "MacOS", "it-ai")
shutil.copy2(exe, inside)
with open(os.path.join(root, "macos", "Info.plist")) as f:
    text = f.read().replace("__VERSION__", "0.0.1")
plistlib.loads(text.encode())
with open(os.path.join(app, "Info.plist"), "w") as f:
    f.write(text)

seen = []
PAGE = b"""<!doctype html><title>t</title><body style="font:20px sans-serif;background:#0b0d13;color:#fff">
<h2>IT Assistant</h2><script>fetch('/loaded',{method:'POST',headers:{'X-ITAI-Page':location.hash.slice(3)}})</script>"""


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        seen.append(("GET", self.path, self.headers.get("User-Agent", "")))
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE)

    def do_POST(self):
        seen.append(("POST", self.path, self.headers.get("X-ITAI-Page", "")))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_port}"
p = subprocess.Popen([inside, "--assistant-helper"], stdin=subprocess.PIPE, text=True)
p.stdin.write(json.dumps({"chat": base + "/chat#k=abc123", "admin": base + "/request-admin#k=abc123"}) + "\n")
p.stdin.flush()
time.sleep(4)
assert p.poll() is None, f"the helper ended by itself: {p.returncode}"
p.stdin.write("open chat\n")
p.stdin.flush()
for _ in range(60):
    if ("POST", "/loaded", "abc123") in seen:
        break
    time.sleep(0.5)
time.sleep(2)
subprocess.run(["screencapture", "-x", os.path.join(out, "screen.png")])
print("requests:", seen)
p.stdin.close()
code = p.wait(timeout=15)
shutil.rmtree(os.path.join(out, "IT-AI.app"))
assert ("POST", "/loaded", "abc123") in seen, "the window did not load the page and run its script"
assert code == 0, f"exit code {code}"
print("ok: icon started, window loaded the page with its key, helper ended with its agent")
