#!/usr/bin/python3
"""Lan Mouse flow between two daemons, using real Lan Mouse with dummy backends.
Run: ~/.local/bin/sandbox-gui python3 tests/input-test.py BINDIR [SHOTDIR]"""
import json, os, socket, tomllib, struct, subprocess, sys, time
from gi.repository import Gio, GLib

T = os.environ["SANDBOX_GUI_DIR"]
B = sys.argv[1]
SHOTS = sys.argv[2] if len(sys.argv) > 2 else ""
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
UI = B + "/ammonite-link" if os.path.exists(B + "/ammonite-link") else B + "/ammonite-ssh-config"
procs, fails, passes = [], [0], [0]

def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what, flush=True)
    (passes if ok else fails)[0] += 1

def spawn(args, log, env=None):
    p = subprocess.Popen(args, stdout=open(f"{T}/{log}", "w"), stderr=subprocess.STDOUT, env=env)
    procs.append(p)
    return p

def stop(p, hard=False):
    (p.kill if hard else p.terminate)()
    p.wait(10)

def read(p):
    try:
        return open(p).read()
    except OSError:
        return ""

def until(f, secs=15):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = f()
            if v:
                return v
        except (GLib.Error, KeyError, TypeError, IndexError):
            pass
        time.sleep(0.1)
    return None

def bus(name):
    path = f"{T}/{name}.bus"
    spawn(["dbus-daemon", "--session", "--nofork", f"--address=unix:path={path}"], name + ".buslog")
    until(lambda: os.path.exists(path))
    return "unix:path=" + path

def connect(addr):
    return Gio.DBusConnection.new_for_address_sync(addr, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)

def rpc(c, iface, m, args):
    r = c.call_sync("com.webaugur.AmmoniteLink.Daemon", "/com/webaugur/AmmoniteLink/Daemon", "com.webaugur.AmmoniteLink." + iface, m, args, None, 0, 20000, None)
    return r.unpack() if r else None

class Node:
    def __init__(s, name, sysbus, addr=None, env=None, extra=None):
        s.name, s.sysbus = name, sysbus
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("127.0.0.1", 0)); s.udp = str(u.getsockname()[1]); u.close()
        if env is None:
            h = f"{T}/{name}"
            env = dict(os.environ, HOME=h, XDG_DATA_HOME=h + "/data", XDG_CONFIG_HOME=h + "/cfg", XDG_RUNTIME_DIR=h + "/run")
            os.makedirs(h + "/run", mode=0o700)
            addr = bus(name)
            env["DBUS_SESSION_BUS_ADDRESS"] = addr
        env.update(extra or {})
        s.env, s.c = env, connect(addr)
        s.start()
    def start(s):
        s.p = spawn([B + "/ammonite-linkd", "--test-bus", s.sysbus, "--test-name", s.name, "--test-lan-mouse", s.udp], s.name + ".log", s.env)
        assert until(lambda: s.st())
    def call(s, op, **kw):
        return json.loads(rpc(s.c, "Link1", "Call", GLib.Variant("(ss)", (op, json.dumps(kw))))[0])
    def st(s):
        return s.call("status")
    def state(s, want):
        return until(lambda: (lambda p: p if p["state"] == want else None)(s.st()["pairing"]))
    def hosts(s):
        return json.loads(rpc(s.c, "Daemon1", "ListHosts", None)[0])

def helper_root(name, button=True):
    r = f"{T}/{name}"
    os.makedirs(r + "/sys/class/input"); os.makedirs(r + "/dev")
    if button:
        d = r + "/sys/devices/platform/PNP0C0C:00/input/input0"
        os.makedirs(d + "/event0/device/capabilities")
        open(d + "/event0/device/capabilities/key", "w").write("8000 10000000000000 0\n")
        os.symlink(d + "/event0", r + "/sys/class/input/event0")
        os.mkfifo(r + "/dev/event0")
    return r

def helper(r, addr):
    p = spawn([B + "/ammonite-link-powerkey", "--test-root", r, "--bus", addr], os.path.basename(r) + ".log")
    c = connect(addr)
    until(lambda: c.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", GLib.Variant("(s)", ("com.webaugur.AmmoniteLink.PowerKey",)), None, 0, 2000, None).unpack()[0])
    return p

def press(r):
    time.sleep(2.5)
    fd = os.open(r + "/dev/event0", os.O_WRONLY | os.O_NONBLOCK)
    os.write(fd, b"".join(struct.pack("llHHi", 0, 0, 1, 116, v) for v in (1, 0)))
    os.close(fd)

def mock(addr, log, *extra):
    spawn([sys.executable, "tests/mock-system.py", addr, log, *extra], os.path.basename(log) + ".out")
    assert until(lambda: "ready" in read(log))

def shot(name):
    if SHOTS:
        time.sleep(4)
        subprocess.run(["import", "-window", "root", f"{SHOTS}/{name}.png"])

def cfg(n):
    return tomllib.loads(read(n.env["XDG_CONFIG_HOME"] + "/lan-mouse/config.toml"))

def up(n):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(n.env["XDG_RUNTIME_DIR"] + "/lan-mouse-socket.sock"); return True
    except OSError:
        return False
    finally:
        s.close()

def ipc(n, *reqs):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5)
    s.connect(n.env["XDG_RUNTIME_DIR"] + "/lan-mouse-socket.sock")
    f = s.makefile("rw")
    def sync():
        out = {}
        while "AuthorizedUpdated" not in out:
            out.update(json.loads(f.readline()))
        return out
    out = sync()
    if reqs:
        f.write("".join(json.dumps(r) + "\n" for r in [*reqs, "Sync"])); f.flush()
        out = sync()
    s.close()
    return out

def ctl(n, *a):
    return subprocess.run([UI, "ctl", *a], env=n.env, capture_output=True, text=True)

def keys(n):
    return [d for d in cfg(n).get("authorized_fingerprints", {}).values() if d.startswith("ammonite-link:")]

def clients(n):
    return [c for c in cfg(n).get("clients", []) if "ctl hook enter" in c.get("enter_hook", "")]

def main():
    sysbus = bus("sys")
    mock(sysbus, T + "/mock")
    r = helper_root("hk")
    helper(r, sysbus)
    d = os.environ["XDG_CONFIG_HOME"] + "/lan-mouse"
    os.makedirs(d, exist_ok=True)
    open(d + "/config.toml", "w").write('[authorized_fingerprints]\n"aa:bb" = "mine"\n')
    lm = os.environ.get("AMMONITE_TEST_LAN_MOUSE")
    sink = T + "/sink"
    xa, xb = {}, {}
    if lm:
        # The uinput path, recorded by a test broker instead of /dev/uinput.
        spawn([lm, "uinput-broker", "--test-listen", T + "/u.sock", "--test-sink", sink], "broker.log")
        until(lambda: os.path.exists(T + "/u.sock"))
        xa = dict(LAN_MOUSE_DUMMY_REENTER="1")
        xb = dict(AMMONITE_TEST_EMULATION="uinput", LAN_MOUSE_UINPUT_SOCKET=T + "/u.sock")
    a = Node("Alpha", sysbus, os.environ["DBUS_SESSION_BUS_ADDRESS"], dict(os.environ), xa)
    b = Node("Bravo", sysbus, extra=xb)
    until(lambda: a.st()["peers"])
    check("input" in a.st()["available"] and not up(a), "input offered, Lan Mouse idle")
    a.call("pair", target=b.st()["id"], caps=["input", "clipboard"])
    b.state("waiting")
    press(r)
    ha, hb = a.state("paired")["host_id"], b.state("paired")["host_id"]
    check(until(lambda: clients(a) and keys(b)), "pairing started Lan Mouse and configured both sides")
    fa, fb = ipc(a)["PublicKeyFingerprint"], ipc(b)["PublicKeyFingerprint"]
    check(fb in json.dumps(a.hosts()) and fa in cfg(b)["authorized_fingerprints"], "fingerprints exchanged and controller authorized")
    c = clients(a)[0]
    check(c["position"] == "right" and c["ips"] == ["127.0.0.1"] and str(c["port"]) == b.udp and c["activate_on_startup"], f"client on the right edge: {c}")
    check(not clients(b) and not keys(a), "only the initiator controls")
    ui = spawn([UI, "--host", ha], "ui.log")
    shot("input"); time.sleep(1)
    check(ui.poll() is None, "UI shows input settings")
    stop(ui)

    check(ctl(a, "edge", ha, "left").returncode == 0 and until(lambda: clients(a)[0]["position"] == "left"), "edge changed over IPC")
    check(ctl(a, "input", "off", ha).returncode == 0 and until(lambda: not up(a) and not clients(a)), "off removes the client and stops Lan Mouse")
    check(until(lambda: not keys(b)), "peer withdraws authorization")
    check(cfg(a)["authorized_fingerprints"] == {"aa:bb": "mine"}, "user entry preserved")
    rpc(a.c, "Clipboard1", "Add", GLib.Variant("(sayas)", ("text/plain", b"follow me", [])))
    until(lambda: "follow me" in rpc(b.c, "Clipboard1", "List", GLib.Variant("(su)", ("", 10)))[0])
    ctl(a, "input", "on", ha)
    check(until(lambda: clients(a) and keys(b)), "on restores both sides")
    check(until(lambda: "entered this device" in read(T + "/Bravo.log")), "Lan Mouse connection accepted by the peer")
    if lm:
        check(until(lambda: "using emulation backend: uinput" in read(T + "/Bravo.log")), "peer uses the uinput backend")
        check(until(lambda: read(sink).count("1 3 0 ") > 1), "motion reaches the uinput broker")
        check(until(lambda: "left through its entry edge" in read(T + "/Bravo.log")), "pointer returns through the entry edge without capture")
        check(until(lambda: "left remote client device region" in read(T + "/Alpha.log")), "controller releases capture")
    # The dummy backend usually drops its only Begin event, so run the hooks Lan Mouse holds.
    held = ipc(a)["Enumerate"][0][1]
    if lm:
        ctl(a, "input", "off", ha); until(lambda: not up(a))
        stop(a.p); a.env.pop("LAN_MOUSE_DUMMY_REENTER"); a.start()
        ctl(a, "input", "on", ha); until(lambda: up(a) and clients(a) and keys(b))
        time.sleep(3)
    subprocess.run(["sh", "-c", held["cmd"]], env=a.env)
    check(until(lambda: a.st()["active_input"] == ha and b.st()["active_input"] == hb), "enter hook marks the peer active on both sides")
    subprocess.run(["sh", "-c", held["leave_cmd"]], env=a.env)
    check(until(lambda: not a.st()["active_input"] and not b.st()["active_input"]), "leave hook clears it")
    if lm:
        ctl(a, "input", "off", ha); until(lambda: not up(a))
        stop(b.p); b.env["LAN_MOUSE_UINPUT_SOCKET"] = T + "/missing"; b.start()
        stop(a.p); a.env["LAN_MOUSE_DUMMY_REENTER"] = "1"; a.start()
        ctl(a, "input", "on", ha)
        check(until(lambda: "can't accept" in a.st()["input_error"], 25), "refusal is reported")
        check("can't accept" in ctl(a, "status").stdout, "ctl status shows the refusal")
        check(until(lambda: ipc(a)["Enumerate"] and not ipc(a)["Enumerate"][0][2]["active"]), "refusing client stays, deactivated")
        time.sleep(2)
        n = read(T + "/Alpha.log").count("entering client")
        time.sleep(3)
        check(n == read(T + "/Alpha.log").count("entering client"), "no bounce loop")
    b.call("unpair", host=hb)
    check(until(lambda: not keys(b) and not up(b)), "unpair removes authorization and stops Lan Mouse")

try:
    main()
except Exception as ex:
    import traceback; traceback.print_exc(); fails[0] += 1
finally:
    if fails[0]:
        for f in sorted(os.listdir(T)):
            if f.endswith((".log", ".out")) and f != "shell.log":
                print(f"--- {f}\n" + read(f"{T}/{f}")[-1500:])
        print(read(T + "/shell.log")[-1500:])
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill()
    for m in ("doc", "gvfs"):
        subprocess.run(["fusermount3", "-uz", f"{os.environ['XDG_RUNTIME_DIR']}/{m}"], stderr=subprocess.DEVNULL)
print(f"{passes[0]} passed, {fails[0]} failed")
sys.exit(1 if fails[0] else 0)
