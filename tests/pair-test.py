#!/usr/bin/python3
"""Two-peer pairing in sandbox-gui with mocked system services.
Run: ~/.local/bin/sandbox-gui python3 tests/pair-test.py BINDIR [SHOTDIR]"""
import json, os, struct, subprocess, sys, time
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
    # No <servicedir>: D-Bus activation of the installed ammonite-linkd would
    # claim the daemon name (with the sandbox HOME, whose sharing the test turns
    # off) before the test daemon starts.
    conf = f"{T}/{name}.bus.conf"
    with open(conf, "w") as f:
        f.write('<busconfig><type>session</type><listen>unix:path=' + path + '</listen>'
                '<policy context="default"><allow own="*"/><allow send_destination="*"/>'
                '<allow receive_sender="*"/></policy></busconfig>')
    spawn(["dbus-daemon", "--nofork", f"--config-file={conf}"], name + ".buslog")
    until(lambda: os.path.exists(path))
    return "unix:path=" + path

def connect(addr):
    return Gio.DBusConnection.new_for_address_sync(addr, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)

def rpc(c, iface, m, args):
    r = c.call_sync("com.webaugur.AmmoniteLink.Daemon", "/com/webaugur/AmmoniteLink/Daemon", "com.webaugur.AmmoniteLink." + iface, m, args, None, 0, 20000, None)
    return r.unpack() if r else None

class Node:
    def __init__(s, name, sysbus, addr=None, env=None):
        s.name, s.sysbus = name, sysbus
        if env is None:
            h = f"{T}/{name}"
            env = dict(os.environ, HOME=h, XDG_DATA_HOME=h + "/data", XDG_CONFIG_HOME=h + "/cfg", XDG_RUNTIME_DIR=h + "/run")
            os.makedirs(h + "/run", mode=0o700)
            addr = bus(name)
            env["DBUS_SESSION_BUS_ADDRESS"] = addr
        s.env, s.c = env, connect(addr)
        s.start()
    def start(s):
        s.p = spawn([B + "/ammonite-linkd", "--test-bus", s.sysbus, "--test-name", s.name], s.name + ".log", s.env)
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

def main():
    sysbus, L = bus("sys"), T + "/mock"
    mock(sysbus, L)
    r = helper_root("hk")
    h = helper(r, sysbus)
    b = Node("Bravo", sysbus, os.environ["DBUS_SESSION_BUS_ADDRESS"], dict(os.environ))
    a = Node("Alpha", sysbus)
    check(until(lambda: a.st()["peers"] and b.st()["peers"]), "both daemons discovered each other")
    check("add _ammonite-link._tcp v=1 id=" in read(L) and "caps=clipboard fp=" in read(L), "TXT records announced")
    check(a.hosts() == [] and b.hosts() == [], "discovery grants nothing")
    bid = b.st()["id"]

    # Notification through the shell extension, declined there.
    U = "ammonite-link@webaugur.com"
    E = os.environ["XDG_DATA_HOME"] + "/gnome-shell/extensions"
    os.makedirs(E + "/pairtest@test")
    subprocess.run(["cp", "-r", "extension/" + U, E + "/"], check=True)
    subprocess.run(["glib-compile-schemas", "--strict", f"{E}/{U}/schemas"], check=True)
    open(E + "/pairtest@test/metadata.json", "w").write('{"uuid":"pairtest@test","name":"t","description":"t","shell-version":["50"]}')
    subprocess.run(["cp", "tests/pair-driver.js", E + "/pairtest@test/extension.js"], check=True)
    env = dict(os.environ, GSETTINGS_BACKEND="keyfile", LINKTEST_SHOT=f"{SHOTS}/notification.png" if SHOTS else "")
    for k, v in [("enabled-extensions", f"['{U}','pairtest@test']"), ("disable-user-extensions", "false"), ("disabled-extensions", "[]")]:
        subprocess.run(["gsettings", "set", "org.gnome.shell", k, v], env=env, check=True)
    sh = spawn(["gnome-shell", "--headless", "--wayland", "--no-x11", "--wayland-display", "wl-pair", "--virtual-monitor", "1280x800"], "shell.log", env)
    check(until(lambda: "LINKTEST ready" in read(T + "/shell.log"), 40), "shell extension loaded")
    a.call("pair", target=bid, caps=["clipboard"])
    check(until(lambda: "grab event0" in read(r + "/grabs.log")), "helper grabbed the power button")
    check("inhibit handle-power-key block" in read(L) and "polkit com.webaugur.ammonite-link.powerkey" in read(L), "inhibitor taken after polkit check")
    check(a.state("declined") and b.state("declined"), "Decline in the notification ended pairing")
    check(until(lambda: "release event0" in read(r + "/grabs.log") and "uninhibit" in read(L)), "grab and inhibitor released on decline")
    lines = [l[l.index("LINKTEST"):] for l in read(T + "/shell.log").splitlines() if "LINKTEST" in l]
    print("\n".join(lines))
    check(not any("FAIL" in l for l in lines) and sum("ok" in l for l in lines) == 4, "shell checks passed")
    stop(sh)
    a.call("pair", target=bid, caps=["clipboard"])
    check(a.state("failed") and b.st()["dropped"] == 1, "cooldown drops an immediate retry")

    stop(b.p); b.start()
    until(lambda: any(p["port"] == b.st()["port"] for p in a.st()["peers"]))
    ui = spawn([UI, "--page", "hosts"], "ui.log", a.env)
    shot("hosts")
    stop(ui)

    a.call("pair", target=bid, caps=["clipboard"])
    pa, pb = a.state("waiting"), b.state("waiting")
    check(pa and pb and pa["code"] == pb["code"] and len(pa["code"]) == 6, f"matching code {pa and pa['code']}")
    ui = spawn([UI, "--page", "hosts"], "ui2.log")
    shot("incoming")
    check(ui.poll() is None, "UI shows the incoming request")
    press(r)
    ha, hb = a.state("paired"), b.state("paired")
    check(ha and hb, "power button press paired both sides")
    stop(ui)
    ak = read(os.environ["HOME"] + "/.ssh/authorized_keys")
    # Power-button pairing grants SSH shell access by default (DESIGN.md), so the
    # peer key is a plain key tagged ammonite-link:<peer>, not a restricted relay key.
    check(ak.strip() != "" and not ak.startswith("restrict,") and " ammonite-link:" in ak, "SSH key installed for shell access after power-button pairing")
    check(a.call("ping", host=ha["host_id"])["reply"] == "ok", "authenticated channel works")
    rpc(a.c, "Clipboard1", "Add", GLib.Variant("(sayas)", ("text/plain", b"from alpha", [])))
    check(until(lambda: "from alpha" in rpc(b.c, "Clipboard1", "List", GLib.Variant("(su)", ("", 10)))[0]), "clipboard synced to the peer")
    out = subprocess.run([UI, "ctl", "hosts"], capture_output=True, text=True).stdout
    check("paired clipboard=true ssh=true" in out, "CLI lists the paired host")
    ui = spawn([UI, "--host", hb["host_id"]], "ui3.log")
    shot("manage")
    time.sleep(1)
    check(ui.poll() is None, "UI shows sharing settings")
    stop(ui)

    # Crash of the helper while waiting.
    c = Node("Charlie", sysbus)
    until(lambda: c.st()["peers"])
    before = read(L).count("uninhibit")
    c.call("pair", target=bid, caps=["clipboard"])
    c.state("waiting")
    until(lambda: read(r + "/grabs.log").count("grab") == 3)
    stop(h, hard=True)
    check(until(lambda: read(L).count("uninhibit") == before + 1), "helper crash releases the inhibitor")
    check(b.state("failed"), "helper crash fails the pairing")

    b.call("unpair", host=hb["host_id"])
    check(read(os.environ["HOME"] + "/.ssh/authorized_keys") == "", "unpair removes the key")
    a.call("sharing", on=False)
    check(until(lambda: "withdraw Alpha" in read(L) and not a.st()["listening"]), "turning sharing off withdraws the announcement")

    # Headless, no button: PIN on the console.
    sys2 = bus("sys2")
    mock(sys2, T + "/mock2", "headless")
    r2 = helper_root("hk2", button=False)
    helper(r2, sys2)
    d, e = Node("Delta", sys2), Node("Echo", sys2)
    until(lambda: e.st()["peers"])
    e.call("pair", target=d.st()["id"], caps=["clipboard"])
    pe = e.state("waiting")
    con = until(lambda: read(r2 + "/console"))
    pin = con.split("PIN: ")[1][:6] if con else ""
    check(pe and pe["method"] == "pin" and len(pin) == 6, "headless PIN prompt on the console for the default account")
    check("Chain Link pairing" in read(T + "/hk2.log") and pin not in read(T + "/hk2.log"), "journal has the prompt without the PIN")
    e.call("pin", request=pe["request"], pin=pin)
    check(e.state("paired") and d.state("paired"), "PIN fallback paired")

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
