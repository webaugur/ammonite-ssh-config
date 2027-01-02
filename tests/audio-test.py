#!/usr/bin/python3
"""PipeWire audio sharing between two paired daemons in sandbox-gui, with two
private PipeWire instances (no hardware monitors) and a stand-in ssh.
Run: ~/.local/bin/sandbox-gui python3 tests/audio-test.py BINDIR"""
import json, os, sys, time, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pair-test.py")).read()
head = src.split("def main():")[0]
exec(head)
os.environ["GSETTINGS_BACKEND"] = "memory"
W = "/home/user/Documents/Grok_Automation/chainlink-audio"
HERE = os.path.dirname(os.path.abspath(__file__))

def start(s):
    s.p = spawn([B + "/ammonite-linkd", "--test-bus", s.sysbus, "--test-name", s.name], s.name + ".log", s.env)
    time.sleep(1.5)
    assert until(lambda: s.st())
Node.start = start

def kids(pid):
    out = subprocess.run(["ps", "-o", "pid=,args=", "--ppid", str(pid)], capture_output=True, text=True).stdout
    return [l.strip() for l in out.splitlines() if l.strip()]

def nodes(rt):
    env = dict(os.environ, XDG_RUNTIME_DIR=rt, PIPEWIRE_RUNTIME_DIR=rt)
    out = subprocess.run(["pw-dump"], capture_output=True, text=True, env=env).stdout
    res = []
    for o in json.loads(out or "[]"):
        p = (o.get("info") or {}).get("props") or {}
        if o["type"].endswith("Node"):
            res.append((p.get("node.name"), p.get("node.description"), p.get("media.class"), p.get("audio.channels")))
    return res

def audio_nodes(rt):
    return [n for n in nodes(rt) if (n[0] or "").startswith("ammonite_link.")]

def defaults(rt):
    env = dict(os.environ, XDG_RUNTIME_DIR=rt, PIPEWIRE_RUNTIME_DIR=rt)
    return subprocess.run(["pactl", "info"], capture_output=True, text=True, env=env).stdout.split("Default Sink:")[-1].split("\n")[0].strip()

def start_pw(name, rt):
    os.makedirs(rt + "/pulse", exist_ok=True)
    env = dict(os.environ, XDG_RUNTIME_DIR=rt, PIPEWIRE_RUNTIME_DIR=rt)
    spawn(["pipewire", "-c", W + "/server.conf"], name + "-pw.log", env)
    time.sleep(0.5)
    pp = ["pipewire-pulse"] + ([] if name == "pwA" else ["-c", W + "/pp-nodbus.conf"])
    spawn(pp, name + "-pp.log", env)
    assert until(lambda: os.path.exists(rt + "/pulse/native"))
    spawn(["wireplumber", "-c", W + "/wp.conf", "-p", "sandbox-nohw"], name + "-wp.log", env)
    time.sleep(1.5)
    subprocess.run(["pactl", "load-module", "module-null-sink", f"sink_name={name}_sink"], env=env, capture_output=True)
    subprocess.run(["pactl", "load-module", "module-null-sink", f"sink_name={name}_src", "media.class=Audio/Source/Virtual"], env=env, capture_output=True)
    return env

def plant(home, peer):
    cfg = read(home + "/.ssh/config")
    alias = "ammonite-link-" + peer
    if f"# BEGIN ammonite-link {peer}" not in cfg:
        cfg += f"\n# BEGIN ammonite-link {peer}\nHost {alias}\n    HostName 127.0.0.1\n# END ammonite-link {peer}\n"
        os.makedirs(home + "/.ssh", exist_ok=True)
        open(home + "/.ssh/config", "w").write(cfg)
    os.makedirs(home + "/.ssh/ammonite-link/certs", exist_ok=True)
    open(home + f"/.ssh/ammonite-link/certs/{peer}-cert.pub", "w").write("test\n")
    return alias

def main():
    sysbus, L = bus("sys"), T + "/mock"
    mock(sysbus, L)
    r = helper_root("hk")
    helper(r, sysbus)
    ah = T + "/Alpha"
    art, brt = ah + "/run", os.environ["XDG_RUNTIME_DIR"]
    bh = os.environ["HOME"]
    remotes = T + "/remotes.json"
    down = T + "/ssh-down"
    fake = T + "/fake-ssh"
    open(fake, "w").write("#!/bin/sh\nexec python3 " + HERE + "/fake-ssh.py \"$@\"\n")
    os.chmod(fake, 0o755)
    common = {"PIPEWIRE_DEBUG": "3", "AMMONITE_LINK_SSH_BIN": fake, "FAKE_SSH_REMOTES": remotes, "FAKE_SSH_DOWN": down, "FAKE_SSH_LOG": T + "/ssh-calls.log"}
    b = Node("Bravo", sysbus, os.environ["DBUS_SESSION_BUS_ADDRESS"], dict(os.environ, GSETTINGS_BACKEND="memory", **common))
    a = Node("Alpha", sysbus)
    a.p.terminate(); a.p.wait()
    a.env.update(common)
    a.start()
    start_pw("pwA", art)
    start_pw("pwB", brt)
    check(until(lambda: a.st()["peers"] and b.st()["peers"]), "both daemons discovered each other")
    bid = b.st()["id"]
    a.call("pair", target=bid, caps=["clipboard"])
    press(r)
    ha, hb = a.state("paired"), b.state("paired")
    check(ha and hb, "power button press paired both sides")
    aid, bid2 = ha["host_id"], hb["host_id"]
    pa = [x for x in json.load(open(ah + "/.ssh/ammonite-hosts.json")) if x.get("link")][0]["link"]["peer_id"]
    pb = [x for x in json.load(open(bh + "/.ssh/ammonite-hosts.json")) if x.get("link")][0]["link"]["peer_id"]
    aa, ab = plant(ah, pa), plant(bh, pb)
    json.dump({aa: brt, ab: art}, open(remotes, "w"))
    sa = a.call("audio", host=aid)
    check(sa["audio"] == "off" and sa["state"] == "off", "audio is off by default")
    time.sleep(3)
    check(not audio_nodes(art) and not audio_nodes(brt), "no tunnel nodes while off")
    da0, db0 = defaults(art), defaults(brt)
    print("defaults before:", da0, "|", db0)

    a.call("audio", host=aid, on=True)
    ok = until(lambda: len(audio_nodes(art)) == 2, 20)
    na = audio_nodes(art)
    print("A nodes:", na)
    check(ok, "turning audio on for A creates two nodes on A")
    check(any(n[1] == "🔗 Bravo Speakers" and n[2] == "Audio/Sink" and n[3] == 2 for n in na), "'🔗 Bravo Speakers' is a stereo sink")
    check(any(n[1] == "🔗 Bravo Microphone" and n[2] == "Audio/Source" and n[3] == 2 for n in na), "'🔗 Bravo Microphone' is a stereo source")
    sock = art + "/ammonite-link/audio-" + pa + ".sock"
    check(os.path.exists(sock) and (os.stat(sock).st_mode & 0o777) == 0o600, "forwarded socket exists, mode 0600")
    st = until(lambda: (lambda s: s if s["state"] == "connected" else None)(a.call("audio", host=aid)), 10)
    check(bool(st), "ctl audio reports connected")
    print("defaults after:", defaults(art), "|", defaults(brt))
    subprocess.run(["bash", W + "/prio.sh"], env=dict(os.environ, XDG_RUNTIME_DIR=art, PIPEWIRE_RUNTIME_DIR=art))
    check(defaults(art) == da0, "A default sink unchanged")
    check(not audio_nodes(brt), "B has no tunnel nodes (B has not turned audio on)")
    ka = kids(a.p.pid)
    print("A children:", ka)
    check(sum("socat" in k for k in ka) == 1 and sum("pipewire -c" in k for k in ka) == 1, "A runs one ssh tunnel and one pipewire client")

    b.call("set", host=bid2, feature="audio", value="on")
    ok = until(lambda: len(audio_nodes(brt)) == 2, 60)
    nb = audio_nodes(brt)
    print("B nodes:", nb, "all B:", nodes(brt))
    time.sleep(6); print("B nodes later:", audio_nodes(brt))
    for p_ in subprocess.run(["pgrep","-f","pipewire -c /tmp/sandbox"],capture_output=True,text=True).stdout.split():
        try: print(p_, open(f"/proc/{p_}/cmdline").read().replace("\0"," "), [e for e in open(f"/proc/{p_}/environ").read().split("\0") if "RUNTIME" in e or "PIPEWIRE" in e])
        except Exception as e: print(e)
    for rt_, nm in ((art, "A"), (brt, "B")):
        d = json.loads(subprocess.run(["pw-dump"], env=dict(os.environ, XDG_RUNTIME_DIR=rt_), capture_output=True, text=True).stdout)
        print(nm, "clients:", [(o["id"], o["info"]["props"].get("application.process.id"), o["info"]["props"].get("application.name")) for o in d if o["type"].endswith("Client")])
    for rt_, nm in ((art, "A"), (brt, "B")):
        d = json.loads(subprocess.run(["pw-dump"], env=dict(os.environ, XDG_RUNTIME_DIR=rt_), capture_output=True, text=True).stdout)
        for o in d:
            if o["type"].endswith("Node"):
                p_ = o["info"]["props"]; print(nm, "node", o["id"], "client", p_.get("client.id"), p_.get("node.name"), "|", p_.get("node.description"), "|", p_.get("media.class"), "|", p_.get("media.name"))
    for rt_, nm in ((art, "A"), (brt, "B")):
        e = dict(os.environ, XDG_RUNTIME_DIR=rt_, PULSE_SERVER="unix:" + rt_ + "/pulse/native")
        print(nm, "sink-inputs:", subprocess.run(["pactl","list","sink-inputs"],env=e,capture_output=True,text=True).stdout)
        print(nm, "source-outputs:", subprocess.run(["pactl","list","source-outputs"],env=e,capture_output=True,text=True).stdout)
        print(nm, "clients:", subprocess.run(["pactl","list","clients"],env=e,capture_output=True,text=True).stdout)
    import glob
    for f in glob.glob(brt + "/ammonite-link/*"): print("==", f); print(read(f)[-1500:])
    print(subprocess.run(["pw-dump"], env=dict(os.environ, XDG_RUNTIME_DIR=brt), capture_output=True, text=True).stdout.count("Alpha")); print("A all:", nodes(art)); print("\n".join(l for l in subprocess.run(["ps","-eo","pid,ppid,args"],capture_output=True,text=True).stdout.splitlines() if ("socat" in l or "pipewire -c" in l or "linkd" in l))); print(read(T + "/Bravo.log").split("paired.")[-1])
    check(ok and any(n[1] == "🔗 Alpha Speakers" for n in nb) and any(n[1] == "🔗 Alpha Microphone" for n in nb), "'set HOST audio on' on B creates '🔗 Alpha Speakers/Microphone' on B")
    check(defaults(brt) == db0, "B default sink unchanged")

    # Peer unreachable: stop B's pulse server socket by marking ssh down, and kill A's tunnel.
    open(down, "w").write("1")
    for k in kids(a.p.pid):
        if "socat" in k:
            os.kill(int(k.split()[0]), 15)
    check(until(lambda: not audio_nodes(art), 15), "tunnel lost: A's nodes are removed")
    st = a.call("audio", host=aid)
    print("A status while down:", st)
    check(st["audio"] == "on" and st["state"] == "connecting", "status shows connecting while the peer is unreachable")
    time.sleep(8)
    ka = kids(a.p.pid)
    check(not any("pipewire -c" in k for k in ka), "no pipewire client left while unreachable")
    os.remove(down)
    t0 = time.time(); okr = until(lambda: len(audio_nodes(art)) == 2, 90); print("reconnect secs", round(time.time() - t0, 1), nodes(art), a.call("audio", host=aid))
    check(okr, "peer back: A reconnects with backoff")

    a.call("audio", host=aid, on=False)
    check(until(lambda: not audio_nodes(art), 10), "audio off removes A's nodes")
    check(until(lambda: not os.path.exists(sock), 10), "audio off removes the forwarded socket")
    check(not any("socat" in k or "pipewire -c" in k for k in kids(a.p.pid)), "audio off stops A's tunnel processes")
    check(len(audio_nodes(brt)) == 2, "B keeps its own audio link")

    a.call("audio", host=aid, on=True)
    check(until(lambda: len(audio_nodes(art)) == 2, 20), "audio on again restores A's nodes")
    b.call("unpair", host=bid2)
    check(until(lambda: not audio_nodes(brt), 10), "unpair on B removes B's nodes")
    check(not any("socat" in k or "pipewire -c" in k for k in kids(b.p.pid)), "unpair stops B's tunnel processes")
    try:
        a.call("audio", host=aid, on="maybe")
    except Exception:
        pass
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
