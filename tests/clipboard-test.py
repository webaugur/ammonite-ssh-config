#!/usr/bin/python3
"""Clipboard sync between two paired daemons in sandbox-gui (webaugur/ammonite#140).
Run: ~/.local/bin/sandbox-gui python3 tests/clipboard-test.py BINDIR"""
import base64, json, os, struct, subprocess, sys, time, zlib
from gi.repository import Gio, GLib

T = os.environ["SANDBOX_GUI_DIR"]
B = sys.argv[1]
UI = B + "/ammonite-ssh-config"
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
procs, fails, passes = [], [0], [0]
NAME, PATH = "com.webaugur.AmmoniteLink.Daemon", "/com/webaugur/AmmoniteLink/Daemon"

def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what, flush=True)
    (passes if ok else fails)[0] += 1

def spawn(args, log, env=None):
    p = subprocess.Popen(args, stdout=open(f"{T}/{log}", "w"), stderr=subprocess.STDOUT, env=env)
    procs.append(p)
    return p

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
    r = c.call_sync(NAME, PATH, "com.webaugur.AmmoniteLink." + iface, m, args, None, 0, 20000, None)
    return r.unpack() if r else None

class Node:
    def __init__(s, name, sysbus, addr=None, env=None):
        if env is None:
            h = f"{T}/{name}"
            env = dict(os.environ, HOME=h, XDG_DATA_HOME=h + "/data", XDG_CONFIG_HOME=h + "/cfg", XDG_RUNTIME_DIR=h + "/run")
            os.makedirs(h + "/run", mode=0o700)
            addr = bus(name)
            env["DBUS_SESSION_BUS_ADDRESS"] = addr
        s.name, s.sysbus, s.env, s.addr = name, sysbus, env, addr
        s.c = connect(addr)
        s.received = []
        s.start()
        s.c.signal_subscribe(NAME, "com.webaugur.AmmoniteLink.Clipboard1", "Received", PATH, None,
                             Gio.DBusSignalFlags.NONE, lambda *a: s.received.append(a[5].unpack()[0]))
    def start(s):
        s.p = spawn([B + "/ammonite-linkd", "--test-bus", s.sysbus, "--test-name", s.name], s.name + ".log", s.env)
        # NameHasOwner never activates the installed daemon; a Call would.
        owned = lambda: s.c.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", GLib.Variant("(s)", (NAME,)), None, 0, 2000, None).unpack()[0]
        assert until(owned)
        assert until(lambda: s.st())
    def call(s, op, **kw):
        return json.loads(rpc(s.c, "Link1", "Call", GLib.Variant("(ss)", (op, json.dumps(kw))))[0])
    def st(s):
        return s.call("status")
    def state(s, want):
        return until(lambda: (lambda p: p if p["state"] == want else None)(s.st()["pairing"]))
    def add(s, mime, data):
        return rpc(s.c, "Clipboard1", "Add", GLib.Variant("(sayas)", (mime, data, [])))
    def entries(s):
        return json.loads(rpc(s.c, "Clipboard1", "List", GLib.Variant("(su)", ("", 50)))[0])
    def get(s, id):
        return rpc(s.c, "Clipboard1", "Get", GLib.Variant("(s)", (id,)))
    def attach(s, on):
        s.c.call_sync(NAME, PATH, "com.webaugur.AmmoniteLink.Link1", "AttachNotifier", GLib.Variant("(b)", (on,)), None, 0, 5000, None)
    def pump(s, secs=0.5):
        end = time.time() + secs
        ctx = GLib.MainContext.default()
        while time.time() < end:
            while ctx.pending():
                ctx.iteration(False)
            time.sleep(0.02)

def png(w=4, h=4):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))

def mock(addr, log):
    spawn([sys.executable, "tests/mock-system.py", addr, log], os.path.basename(log) + ".out")
    assert until(lambda: "ready" in read(log))

def helper_root(name):
    r = f"{T}/{name}"
    os.makedirs(r + "/sys/class/input"); os.makedirs(r + "/dev")
    d = r + "/sys/devices/platform/PNP0C0C:00/input/input0"
    os.makedirs(d + "/event0/device/capabilities")
    open(d + "/event0/device/capabilities/key", "w").write("8000 10000000000000 0\n")
    os.symlink(d + "/event0", r + "/sys/class/input/event0")
    os.mkfifo(r + "/dev/event0")
    return r

def press(r):
    time.sleep(2.5)
    fd = os.open(r + "/dev/event0", os.O_WRONLY | os.O_NONBLOCK)
    os.write(fd, b"".join(struct.pack("llHHi", 0, 0, 1, 116, v) for v in (1, 0)))
    os.close(fd)

def ctl(node, *args):
    return subprocess.run([UI, "ctl", *args], capture_output=True, text=True, env=node.env)

def has(node, data):
    for e in node.entries():
        if bytes(node.get(e["id"])[1]) == data:
            return e["id"]
    return None

def main():
    sysbus, L = bus("sys"), T + "/mock"
    mock(sysbus, L)
    r = helper_root("hk")
    spawn([B + "/ammonite-link-powerkey", "--test-root", r, "--bus", sysbus], "hk.log")
    b = Node("Bravo", sysbus, os.environ["DBUS_SESSION_BUS_ADDRESS"], dict(os.environ))
    a = Node("Alpha", sysbus)
    check(until(lambda: a.st()["peers"] and b.st()["peers"]), "both daemons discovered each other")
    a.call("pair", target=b.st()["id"], caps=["clipboard"])
    pa = a.state("waiting")
    check(pa is not None and b.state("waiting"), "pairing requested")
    press(r)
    ha, hb = a.state("paired"), b.state("paired")
    check(ha and hb, "paired")
    a.attach(True); b.attach(True)
    an = [h["id"] for h in b.call("status") and json.loads(rpc(b.c, "Daemon1", "ListHosts", None)[0]) if h.get("link")][0]
    bn = [h["id"] for h in json.loads(rpc(a.c, "Daemon1", "ListHosts", None)[0]) if h.get("link")][0]
    print("paired host ids", an, bn)

    # Alpha -> Bravo, text
    a.add("text/plain", b"hello from alpha")
    idb = until(lambda: has(b, b"hello from alpha"))
    b.pump()
    check(idb, "text copied on Alpha reaches Bravo")
    check(idb in b.received, "Bravo asks its shell extension to put the text on the clipboard")

    # Bravo -> Alpha, text
    b.add("text/plain;charset=utf-8", "copied on bravo \u2713".encode())
    ida = until(lambda: has(a, "copied on bravo \u2713".encode()))
    a.pump()
    check(ida, "text copied on Bravo reaches Alpha")
    check(ida in a.received, "Alpha asks its shell extension to put the text on the clipboard")

    # Images both ways
    img1, img2 = png(4, 4), png(6, 3)
    b.add("image/png", img1)
    ida = until(lambda: has(a, img1))
    a.pump()
    check(ida, "PNG screenshot on Bravo reaches Alpha")
    check(ida in a.received, "Alpha applies the received PNG")
    a.add("image/png", img2)
    idb = until(lambda: has(b, img2))
    b.pump()
    check(idb, "PNG on Alpha reaches Bravo")
    check(idb in b.received, "Bravo applies the received PNG")

    # No echo loop: right after receiving, the extension reports the clip it just set.
    a.pump(); b.pump()
    n_a, n_b = len(a.received), len(b.received)
    b.add("image/png", img2)  # what Bravo's extension reports after setting img2 from Alpha
    a.pump(); b.pump()
    check(len(a.received) == n_a and len(b.received) == n_b, "applying a received clip does not echo it back")

    # Per-host toggle through the new ctl command, on Bravo's side for receiving.
    out = ctl(b, "clipboard", an)
    check("clipboard=on" in out.stdout, "ctl clipboard HOST shows on: " + out.stdout.strip() + out.stderr.strip())
    out = ctl(b, "clipboard", an, "off")
    check(out.returncode == 0, "ctl clipboard HOST off: " + out.stderr.strip())
    check("clipboard=off" in ctl(b, "clipboard", an).stdout, "ctl clipboard HOST shows off")
    a.add("text/plain", b"blocked text")
    time.sleep(2)
    check(not has(b, b"blocked text"), "clipboard off on Bravo drops clips from Alpha")
    ctl(b, "clipboard", an, "on")
    check("clipboard=on" in ctl(b, "clipboard", an).stdout, "ctl clipboard HOST on")

    # Clip received while the extension is not attached is applied when it attaches.
    b.attach(False)
    b.pump()
    n_b = len(b.received)
    a.add("text/plain", b"while extension away")
    check(until(lambda: has(b, b"while extension away")), "clip stored in history while the extension is away")
    b.pump()
    check(len(b.received) == n_b, "no Received signal while the extension is away")
    b.attach(True)
    b.pump(1.5)
    wid = has(b, b"while extension away")
    check(wid in b.received, "held clip is applied when the extension attaches")

try:
    main()
except Exception as ex:
    import traceback; traceback.print_exc(); fails[0] += 1
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill()
print(f"{passes[0]} passed, {fails[0]} failed")
sys.exit(1 if fails[0] else 0)
