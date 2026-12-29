#!/usr/bin/python3
"""Mock Avahi, logind and polkit on a private bus. Usage: mock-system.py ADDR LOG [headless]"""
import os, sys, threading
from gi.repository import Gio, GLib

addr, logpath = sys.argv[1], sys.argv[2]
headless = len(sys.argv) > 3

def log(s):
    with open(logpath, "a") as f:
        f.write(s + "\n")

def m(name, ins="", outs=""):
    a = "".join(f'<arg type="{t}" direction="in"/>' for t in ins.split())
    a += "".join(f'<arg type="{t}" direction="out"/>' for t in outs.split())
    return f'<method name="{name}">{a}</method>'

def sig(name, types):
    return f'<signal name="{name}">' + "".join(f'<arg type="{t}"/>' for t in types.split()) + '</signal>'

def iface(name, body):
    return Gio.DBusNodeInfo.new_for_xml(f'<node><interface name="{name}">{body}</interface></node>').interfaces[0]

RES = "i i s s s s i s q aay u"
server = iface("org.freedesktop.Avahi.Server", m("EntryGroupNew", "", "o") + m("ServiceBrowserNew", "i i s s u", "o") + m("ResolveService", "i i s s s i u", RES))
group = iface("org.freedesktop.Avahi.EntryGroup", m("AddService", "i i u s s s s q aay") + m("Commit") + m("Free"))
browser = iface("org.freedesktop.Avahi.ServiceBrowser", m("Free") + sig("ItemNew", "i i s s s u") + sig("ItemRemove", "i i s s s u"))
login = iface("org.freedesktop.login1.Manager", m("Inhibit", "s s s s", "h"))
seat = iface("org.freedesktop.login1.Seat", '<property name="ActiveSession" type="(so)" access="read"/>')
sess = iface("org.freedesktop.login1.Session", '<property name="User" type="(uo)" access="read"/><property name="Type" type="s" access="read"/><property name="Class" type="s" access="read"/><property name="LockedHint" type="b" access="read"/>')
polkit = iface("org.freedesktop.PolicyKit1.Authority", m("CheckAuthorization", "(sa{sv}) s a{ss} u s", "(bba{ss})"))

c = Gio.DBusConnection.new_for_address_sync(addr, Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION, None, None)
groups, browsers, n = {}, {}, [0]

def reg(path, info):
    c.register_object(path, info, call, get, None)

def new(kind):
    n[0] += 1
    return f"/{kind}{n[0]}"

def item(b, name, svc):
    c.emit_signal(browsers[b][0], b, "org.freedesktop.Avahi.ServiceBrowser", name, GLib.Variant("(iisssu)", (1, 0, svc, "_ammonite-link._tcp", "local", 0)))

def drop_group(p):
    g = groups.pop(p, None)
    if g and g.get("live"):
        log("withdraw " + g["name"])
        for b in browsers:
            item(b, "ItemRemove", g["name"])

def get(conn, sender, path, ifc, prop):
    return {
        "ActiveSession": GLib.Variant("(so)", ("", "/") if headless else ("1", "/s/1")),
        "User": GLib.Variant("(uo)", (os.getuid(), "/u/1")),
        "Type": GLib.Variant("s", "wayland"),
        "Class": GLib.Variant("s", "user"),
        "LockedHint": GLib.Variant("b", False),
    }[prop]

def watch(fd):
    os.read(fd, 1)
    os.close(fd)
    log("uninhibit")

def call(conn, sender, path, ifc, method, params, inv):
    a = params.unpack()
    V = GLib.Variant
    if method == "Inhibit":
        log(f"inhibit {a[0]} {a[3]}")
        r, w = os.pipe()
        fds = Gio.UnixFDList.new()
        i = fds.append(w)
        os.close(w)
        threading.Thread(target=watch, args=(r,), daemon=True).start()
        inv.return_value_with_unix_fd_list(V("(h)", (i,)), fds)
    elif method == "CheckAuthorization":
        log("polkit " + a[1])
        inv.return_value(V("((bba{ss}))", ((True, False, {}),)))
    elif method == "EntryGroupNew":
        p = new("g"); groups[p] = {"owner": sender}; reg(p, group); inv.return_value(V("(o)", (p,)))
    elif method == "AddService":
        groups[path].update(name=a[3], port=a[7], txt=a[8])
        log(f"add {a[4]} " + " ".join(bytes(t).decode() for t in a[8]))
        inv.return_value(None)
    elif method == "Commit":
        g = groups[path]; g["live"] = True
        for b in browsers:
            item(b, "ItemNew", g["name"])
        inv.return_value(None)
    elif method == "Free":
        drop_group(path); browsers.pop(path, None); inv.return_value(None)
    elif method == "ServiceBrowserNew":
        p = new("b"); browsers[p] = (sender, a[2]); reg(p, browser); inv.return_value(V("(o)", (p,)))
        for g in groups.values():
            if g.get("live"):
                item(p, "ItemNew", g["name"])
    elif method == "ResolveService":
        g = next(g for g in groups.values() if g.get("name") == a[2])
        inv.return_value(V("(iissssisq aayu)".replace(" ", ""), (1, 0, a[2], a[3], "local", "peer.local", 0, "127.0.0.1", g["port"], g["txt"], 0)))

def gone(conn, sender, path, ifc, name, params):
    who, old, now = params.unpack()
    if not now:
        for p in [p for p, g in groups.items() if g["owner"] == who]:
            drop_group(p)
        for p in [p for p, b in browsers.items() if b[0] == who]:
            browsers.pop(p)

reg("/", server)
reg("/org/freedesktop/login1", login)
reg("/org/freedesktop/login1/seat/seat0", seat)
reg("/s/1", sess)
reg("/org/freedesktop/PolicyKit1/Authority", polkit)
c.signal_subscribe("org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged", None, None, 0, gone)
for name in ["org.freedesktop.Avahi", "org.freedesktop.login1", "org.freedesktop.PolicyKit1"]:
    c.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName", GLib.Variant("(su)", (name, 4)), None, 0, 5000, None)
log("ready")
GLib.MainLoop().run()
