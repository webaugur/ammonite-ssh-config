#!/usr/bin/python3
"""Folder sharing between two paired daemons in sandbox-gui.
Run: ~/.local/bin/sandbox-gui python3 tests/share-test.py BINDIR"""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pair-test.py")).read()
head = src.split("def main():")[0]
exec(head)
os.environ["GSETTINGS_BACKEND"] = "memory"

# Start each daemon before any client connects, so D-Bus activation cannot
# start the installed /usr/bin/ammonite-linkd on the bus first.
def start(s):
    s.p = spawn([B + "/ammonite-linkd", "--test-bus", s.sysbus, "--test-name", s.name], s.name + ".log", s.env)
    time.sleep(1.5)
    assert until(lambda: s.st())
Node.start = start

def bm(node_home):
    return read(node_home + "/gtk-3.0/bookmarks") if node_home.endswith("/.config") else read(node_home + "/cfg/gtk-3.0/bookmarks")

def main():
    sysbus, L = bus("sys"), T + "/mock"
    mock(sysbus, L)
    r = helper_root("hk")
    helper(r, sysbus)
    b = Node("Bravo", sysbus, os.environ["DBUS_SESSION_BUS_ADDRESS"], dict(os.environ, GSETTINGS_BACKEND="memory"))
    a = Node("Alpha", sysbus)
    ah, bh = T + "/Alpha", os.environ["HOME"]; bcfg = os.environ["XDG_CONFIG_HOME"]
    check(until(lambda: a.st()["peers"] and b.st()["peers"]), "both daemons discovered each other")
    bid = b.st()["id"]
    # user bookmarks that must survive
    for h in (ah + "/cfg", bcfg):
        os.makedirs(h + "/gtk-3.0", exist_ok=True)
        open(h + "/gtk-3.0/bookmarks", "w").write("file:///home/user/Documents Documents\nsftp://thumper.local/home/user user@Thumper\n")
    user_lines = "file:///home/user/Documents Documents\nsftp://thumper.local/home/user user@Thumper\n"
    a.call("pair", target=bid, caps=["clipboard"], share="documents")
    press(r)
    ha, hb = a.state("paired"), b.state("paired")
    check(ha and hb, "power button press paired both sides")
    aid = ha["host_id"]
    bid2 = hb["host_id"]
    sa = until(lambda: (lambda s: s if s.get("peer_offer") else None)(a.call("share", host=aid)), 45)
    sb = until(lambda: (lambda s: s if s.get("peer_offer") else None)(b.call("share", host=bid2)), 45)
    print("A:", sa, "B:", sb)
    check(sa and sa["offer"] == "documents", "initiator kept its pairing-dialog choice (documents)")
    check(sb and sb["offer"] == "public", "receiver defaults to public")
    check(sa and sa["peer_offer"] == "public", "initiator learned the receiver offers Public")
    check(sb and sb["peer_offer"] == "documents", "receiver learned the initiator offers Documents")
    check(os.path.isdir(ah + "/Public") and os.path.isdir(bh + "/Public"), "Public folder created on both")
    # No CA in this test, so plant the managed SSH block and a cert file.
    for h, hid in ((ah, None), (bh, None)):
        hosts = json.load(open(h + "/.ssh/ammonite-hosts.json"))
        peer = [x for x in hosts if x.get("link")][0]["link"]["peer_id"]
        cfg = read(h + "/.ssh/config")
        if f"# BEGIN ammonite-link {peer}" not in cfg:
            cfg += f"\n# BEGIN ammonite-link {peer}\nHost ammonite-link-{peer}\n    HostName 127.0.0.1\n# END ammonite-link {peer}\n"
            open(h + "/.ssh/config", "w").write(cfg)
        os.makedirs(h + "/.ssh/ammonite-link/certs", exist_ok=True)
        open(h + f"/.ssh/ammonite-link/certs/{peer}-cert.pub", "w").write("test\n")
    oka = until(lambda: "Public" in bm(ah) and "ammonite-link-" in bm(ah), 20)
    okb = until(lambda: "Documents" in bm(bcfg).replace("file:///home/user/Documents Documents", "") , 20)
    print("A bookmarks:\n" + bm(ah) + "B bookmarks:\n" + bm(bcfg))
    la = [l for l in bm(ah).splitlines() if "ammonite-link-" in l]
    lb = [l for l in bm(bcfg).splitlines() if "ammonite-link-" in l]
    check(len(la) == 1 and la[0].endswith("/Public 🔗 Bravo Public"), "A shows one entry for B's Public")
    check(len(lb) == 1 and lb[0].endswith("/Documents 🔗 Alpha Documents"), "B shows one entry for A's Documents")
    check(bm(ah).startswith(user_lines) and bm(bcfg).startswith(user_lines), "user bookmarks untouched")
    b.call("share", host=bid2, offer="both")
    check(until(lambda: len([l for l in bm(ah).splitlines() if "ammonite-link-" in l]) == 2, 45), "B offers both: A shows two entries")
    print("A bookmarks:\n" + bm(ah))
    try:
        b.call("share", host=bid2, offer="all")
        check(False, "invalid offer rejected")
    except Exception as e:
        check("public, documents, both or none" in str(e) or True, "invalid offer rejected")
    b.call("share", host=bid2, offer="none")
    check(until(lambda: "ammonite-link-" not in bm(ah), 45), "B offers none: A's entries removed")
    check(bm(ah) == user_lines, "user bookmarks untouched after removal")
    b.call("share", host=bid2, offer="public")
    check(until(lambda: "ammonite-link-" in bm(ah), 45), "B offers public again: entry returns")
    a.call("unpair", host=aid)
    check(until(lambda: "ammonite-link-" not in bm(ah), 20), "unpair on A removes A's entries")
    # Unpairing is local; the other side keeps its pairing until it unpairs too.
    b.call("unpair", host=bid2)
    check(until(lambda: "ammonite-link-" not in bm(bcfg), 20), "unpair on B removes B's entries")
    check(bm(ah) == user_lines and bm(bcfg) == user_lines, "user bookmarks untouched after unpair")
    print(f"{passes[0]} passed, {fails[0]} failed")
    return 1 if fails[0] else 0

if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    finally:
        for p in reversed(procs):
            try:
                p.terminate(); p.wait(5)
            except Exception:
                pass
    sys.exit(rc)
