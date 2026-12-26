#!/usr/bin/env python3
"""The Windows service, on a real Windows (run as administrator, on a machine to throw away).

    python scripts/windows-service-e2e.py <it-ai.exe> [<folder with an older release>]

A small hub on this machine plays the hub's side of the relay. Checks: the switch from a sign-in
agent to the service and what it leaves behind, a crash, a stop, an older agent offered as an
update, a hub that never hears from the service (everything must go back), and the removal.
"""
import base64, hashlib, http.server, json, os, pathlib, queue, shutil, subprocess, sys, threading, time, urllib.parse

PORT = 18080
HUB = f"http://127.0.0.1:{PORT}"
EXE = pathlib.Path(sys.argv[1]).resolve()
OLD = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
HOME = pathlib.Path(os.environ["USERPROFILE"])
SYS = pathlib.Path(r"C:\Windows\System32\config\systemprofile\.it-ai")
PROGRAM = pathlib.Path(r"C:\Program Files\IT-AI\it-ai.exe")
NAME = "the test PC"

hellos, asked, answers = [], queue.Queue(), {}
deaf_to_service, serve_old, bins = False, False, []


class Hub(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def say(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            body = b""
            while n := int(self.rfile.readline().split(b";")[0], 16):
                body += self.rfile.read(n)
                self.rfile.readline()
            self.rfile.readline()
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        tok = q.get("tok") or q.get("token") or self.headers.get("Authorization", "")
        if u.path == "/relay/hello":
            v = json.loads(body)
            service = (v.get("boot") or {}).get("service")
            if service and deaf_to_service:
                return self.say(503)
            hellos.append((time.time(), v, tok))
            return self.say(200, b"" if "hdev_" in tok else b'{"device_secret":"hdev_test_1"}')
        if u.path == "/relay/poll":
            if deaf_to_service and not user_agent_polls():
                return self.say(503)
            try:
                r = asked.get(timeout=3)
            except queue.Empty:
                return self.say(204)
            return self.say(200, json.dumps([r]).encode())
        if u.path == "/relay/reply":
            answers[int(q["req"])] = (int(q["st"]), body)
            return self.say(200)
        if u.path.startswith("/bin/") and serve_old:
            f = OLD / u.path[5:]
            bins.append(u.path)
            if u.path == "/bin/SHA256SUMS":
                h = hashlib.sha256((OLD / "it-ai-windows.exe").read_bytes()).hexdigest()
                return self.say(200, f"{h}  it-ai-windows.exe\n".encode())
            if f.is_file():
                return self.say(200, f.read_bytes())
        self.say(404)

    do_GET = do_POST = do


def user_agent_polls():
    # While the service is refused, only the first agent's connection counts.
    return not sc_running()


def sc_running():
    return "RUNNING" in run("sc", "query", "IT-AI")


def run(*a, **k):
    p = subprocess.run(a, capture_output=True, text=True, errors="replace", **k)
    return p.stdout + p.stderr


ids = iter(range(1, 10**6))


def ask(m, p, body=None, wait=90):
    i = next(ids)
    r = {"id": i, "m": m, "p": p}
    if body is not None:
        r |= {"b": base64.b64encode(json.dumps(body).encode()).decode(), "ct": "application/json"}
    asked.put(r)
    until = time.time() + wait
    while i not in answers:
        if time.time() > until:
            return 0, b"no answer"
        time.sleep(0.1)
    return answers.pop(i)


def cmd(c):
    st, b = ask("POST", "/exec", {"cmd": c})
    try:
        v = json.loads(b)
        return (v.get("stdout", "") + v.get("stderr", "")).strip()
    except ValueError:
        return f"{st} {b[:200]}"


bad = 0


def check(what, ok, more=""):
    global bad
    bad += not ok
    print(("ok   " if ok else "FAIL ") + what + (f"  [{more}]" if more != "" and not ok else ""), flush=True)


def heard(want, secs, since=None):
    """The next hello for which `want` holds."""
    since, until = since or time.time(), time.time() + secs
    while time.time() < until:
        for t, v, tok in list(hellos):
            if t >= since and want(v):
                return v, tok
        time.sleep(0.2)
    return None, None


is_service = lambda v: (v.get("boot") or {}).get("service") is True
is_user = lambda v: (v.get("boot") or {}).get("service") is False


def agents():
    out = run("powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_Process -Filter \"Name like 'it-ai%'\" | % { \"$($_.ProcessId)|$($_.ExecutablePath)|$($_.SessionId)\" }")
    return [l.split("|") for l in out.split() and out.splitlines() if "|" in l]


def run_value():
    return "REG_SZ" in run("reg", "query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "IT-AI")


def user_agent():
    p = HOME / "it-ai-77.exe"
    shutil.copy(EXE, p)
    env = os.environ | {"HIVE_RELAY_TOKEN": "htok_test", "HIVE_PQ": "off"}
    t = time.time()
    subprocess.run([str(p), "--relay", HUB, "--name", NAME, "--persist", "--background"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return heard(is_user, 60, t)


def as_user(c, **k):
    st, b = ask("POST", "/exec", {"cmd": c, "as_user": True} | k)
    try:
        return st, json.loads(b)
    except ValueError:
        return st, {"raw": b[:300]}


def regular_user():
    """The agent is an administrator here, and a regular user's command is not."""
    probe = pathlib.Path(r"C:\Windows\itai-probe.txt")
    cmd(f"echo x > {probe}")
    check("the agent itself may write to Windows' folder", probe.exists())
    probe.unlink(missing_ok=True)
    st, v = as_user("whoami /groups & whoami /priv & echo to-err 1>&2 & exit 7")
    o = v.get("stdout", "")
    admins = [l for l in o.splitlines() if "S-1-5-32-544" in l]
    check("its command runs, with its output and exit code", st == 200 and v.get("code") == 7 and "to-err" in v.get("stderr", "") and v.get("ran_as"), (st, v))
    check("the administrators group only denies", admins and "deny only" in admins[0], admins or o)
    check("it runs at the ordinary level", "S-1-16-8192" in o and "S-1-16-12288" not in o, o[-900:])
    check("no privilege of an administrator is left", not any(p in o for p in ["SeDebugPrivilege", "SeBackupPrivilege", "SeTakeOwnershipPrivilege", "SeImpersonatePrivilege", "SeLoadDriverPrivilege"]), o[-900:])
    st, v = as_user(f"echo x > {probe}")
    check("it may not write to Windows' folder", v.get("code") != 0 and not probe.exists(), (st, v))
    st, v = as_user("reg add HKLM\\Software\\ItAiProbe /f")
    check("nor to the machine's registry", v.get("code") != 0, (st, v))
    st, v = as_user('powershell -NoProfile -Command "$x = Get-Date; 1..3 | Measure-Object -Sum | % Sum; cd ~; pwd | % Path"')
    check("PowerShell works, in the person's own folder", v.get("code") == 0 and "6" in v.get("stdout", "") and str(pathlib.Path.home()) in v.get("stdout", ""), (st, v))
    t = time.time()
    st, v = as_user("ping -n 60 127.0.0.1", timeout=3)
    check("a long one is ended", v.get("timed_out") is True and time.time() - t < 20, (st, v))
    check("with what it started", "PING.EXE" not in run("tasklist").upper())
    st, b = ask("POST", "/jobs/start", {"cmd": "whoami /groups", "as_user": True})
    j = json.loads(b)
    time.sleep(3)
    log = json.loads(ask("GET", f"/jobs/logs?id={j.get('id')}&as=user")[1])
    check("a background job too", st == 200 and j.get("ran_as") and log.get("exit_code") == 0 and "deny only" in log.get("data", ""), (j, log))
    j2 = json.loads(ask("POST", "/jobs/start", {"cmd": "whoami"})[1])
    mine = json.loads(ask("GET", "/jobs/list?as=user")[1])["jobs"]
    check("and it does not see the agent's own", [x["id"] for x in mine] == [j.get("id")] and ask("GET", f"/jobs/logs?id={j2['id']}&as=user")[0] == 404, mine)


def restart(who, want):
    v = heard(who, 30)[0]
    st, b = ask("GET", "/restart")
    r = json.loads(b) if st == 200 else {}
    check(f"it says what starts it again: {want}", (r.get("after_boot"), r.get("watched"), r.get("problem", "?")) == want, (st, b))
    pid, t = agents()[0][0], time.time()
    st, b = ask("POST", "/restart")
    n, _ = heard(lambda x: who(x) and x["start"]["at"] != v["start"]["at"], 60, t)
    a = agents()
    check("asked to restart, it is back as a new process, alone", st == 200 and n and len(a) == 1 and a[0][0] != pid, (st, b, a))
    print(f"      after {time.time() - t:.0f} s")


def service_log():
    f = SYS / "agent.log"
    return f.read_text(errors="replace")[-3000:] if f.exists() else "(no log)"


hub = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Hub)
hub.daemon_threads = True
hub.handle_error = lambda *a: None  # a killed agent resets its connections
threading.Thread(target=hub.serve_forever, daemon=True).start()
try:
    print("== a hub that never hears from the service")
    # An account that has no such key yet: the agent has to make it.
    run("reg", "delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/f")
    v, _ = user_agent()
    check("it made its autostart entry", run_value())
    check("the sign-in agent connects", bool(v))
    check("it says it is an administrator here", v and v["boot"]["admin"] is True, v and v.get("boot"))
    time.sleep(12)
    restart(is_user, ("signin", False, None))
    print("== commands as a regular user")
    regular_user()
    time.sleep(12)
    cred = (HOME / ".it-ai" / "relay.cred").read_text()
    deaf_to_service = True
    t = time.time()
    p = subprocess.run([str(EXE), "--install"], capture_output=True, text=True)
    print("     ", p.stdout.strip().replace("\n", " / "))
    check("the install gives up with its own code", p.returncode == 12, p.returncode)
    check("after about two minutes", 110 < time.time() - t < 170, time.time() - t)
    deaf_to_service = False
    check("no service is left", "1060" in run("sc", "query", "IT-AI"))
    check("no program or credential is left", not PROGRAM.exists() and not (SYS / "relay.cred").exists())
    check("the sign-in agent still answers", bool(heard(is_user, 30)[0]))
    check("with its autostart and its credential", run_value() and (HOME / ".it-ai" / "relay.cred").read_text() == cred)

    print("== the switch, asked for by the hub")
    before = heard(is_user, 30)[0]
    t = time.time()
    st, b = ask("POST", "/boot-service")
    check("the agent starts it", st == 200 and b'"starting"' in b, (st, b))
    v, tok = heard(is_service, 60, t)
    check("the service connects", bool(v), service_log())
    check("as the same device, with the same name and credential", v and v["relay_id"] == before["relay_id"] and v["name"] == NAME and "hdev_test_1" in tok, (v and v["name"], tok))
    time.sleep(12)
    a = agents()
    check("one agent runs, from Program Files, in session 0", len(a) == 1 and a[0][1].lower() == str(PROGRAM).lower() and a[0][2] == "0", a)
    check("it is SYSTEM", cmd("whoami").lower() == r"nt authority\system", cmd("whoami"))
    st, r = as_user("whoami /groups")
    print("      as a regular user:", st, {k: str(x)[:200] for k, x in r.items()}, v and v.get("user_cmds"), [l.strip() for l in r.get("stdout", "").splitlines() if "544" in l or "Label" in l])
    check("a regular user's command is refused with nobody signed in, or runs as the person who is, never as SYSTEM", (st == 409 and "signed in" in r.get("error", "")) or (r.get("code") == 0 and "S-1-16-8192" in r["stdout"] and "S-1-16-16384" not in r["stdout"]), (st, r))
    q = run("sc", "qc", "IT-AI")
    check("Windows starts it with the computer", "AUTO_START" in q and "LocalSystem" in q and '"C:\\Program Files\\IT-AI\\it-ai.exe" --service-run' in q, q)
    check("no autostart and no second credential are left", not run_value() and not (HOME / ".it-ai" / "relay.cred").exists())
    left = [p.name for p in [*PROGRAM.parent.iterdir(), *SYS.iterdir()] if "before-" in p.name or p.name == "service-trial"]
    check("nothing half done is left", not left, left)
    acl = run("icacls", str(PROGRAM)) + run("icacls", str(SYS / "relay.cred"))
    print("     ", acl.replace("\n", " "))
    check("other users cannot read the credential or change the program", not any(x in run("icacls", str(SYS / "relay.cred")) for x in ["Users", "Everyone"]) and "Users:(I)(RX)" in run("icacls", str(PROGRAM)))
    check("asking again is refused", ask("POST", "/boot-service")[0] == 409)
    st, b = ask("GET", "/frame", wait=60)
    print("      screenshot:", st, len(b), b[:120] if len(b) < 400 else "")
    print("      winget as SYSTEM:", cmd("winget --version")[:200])

    print("== a restart asked for by the hub")
    restart(is_service, ("boot", True, None))
    run("sc", "config", "IT-AI", "start=", "demand")
    check("a service set to manual is told", json.loads(ask("GET", "/restart")[1]).get("after_boot") == "never")
    run("sc", "config", "IT-AI", "start=", "auto")
    time.sleep(12)

    print("== a crash")
    pid = agents()[0][0]
    t = time.time()
    run("taskkill", "/F", "/PID", pid)
    v, _ = heard(is_service, 60, t + 1)
    a = agents()
    check("Windows starts it again", bool(v) and len(a) == 1 and a[0][0] != pid, a)
    print(f"      after {time.time() - t:.0f} s")

    print("== a stop, and a start")
    run("sc", "stop", "IT-AI")
    time.sleep(12)
    check("a stopped service stays stopped", not agents() and "STOPPED" in run("sc", "query", "IT-AI"), agents())
    t = time.time()
    run("sc", "start", "IT-AI")
    check("and starts", bool(heard(is_service, 60, t)[0]))

    print("== an agent for one user beside it")
    env = os.environ | {"HIVE_RELAY_TOKEN": "htok_test"}
    p = subprocess.run([str(EXE), "--relay", HUB, "--name", "second"], env=env, capture_output=True, text=True, timeout=60)
    check("does not start", "already runs" in p.stdout and len(agents()) == 1, (p.stdout, agents()))

    if OLD:
        print("== a hub that serves an older agent")
        size = PROGRAM.stat().st_size
        serve_old = True
        until = time.time() + 200
        while "/bin/it-ai-windows.exe" not in bins and time.time() < until:
            time.sleep(1)
        time.sleep(15)
        serve_old = False
        check("it was offered", "/bin/it-ai-windows.exe" in bins, bins)
        check("and refused", PROGRAM.stat().st_size == size and "too old to run as a Windows service" in service_log(), service_log())
        check("the service still answers", bool(heard(is_service, 30)[0]))

    print("== installed again over itself")
    t = time.time()
    p = subprocess.run([str(EXE), "--install"], capture_output=True, text=True)
    print("     ", p.stdout.strip().replace("\n", " / "))
    v, _ = heard(is_service, 30, time.time())
    check("the service is back, with its name", p.returncode == 0 and v and v["name"] == NAME, (p.returncode, v and v["name"]))

    print("== removed from the hub")
    st, _ = ask("POST", "/dissolve")
    time.sleep(12)
    check("the service and the agent are gone, and stay gone", st == 200 and not agents() and "1060" in run("sc", "query", "IT-AI"), (st, agents(), run("sc", "query", "IT-AI")))
except Exception as e:
    import traceback
    traceback.print_exc()
    bad += 1
if bad:
    print("---- service log\n" + service_log())
print(f"{bad} failed")
sys.exit(bool(bad))
