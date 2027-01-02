#!/usr/bin/python3
# Usage: ~/.local/bin/sandbox-gui python3 tests/waypipe-test.py [--ptyxis-daemon BINDIR]
# Uses a private user-mode sshd on 127.0.0.1 and a private headless compositor.
import json
import os
import pty
import pwd
import select
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

if not os.environ.get("SANDBOX_GUI_DIR"):
    sys.exit("run inside sandbox-gui")

ROOT = Path(__file__).resolve().parent.parent
T = Path(os.environ["SANDBOX_GUI_DIR"])
H = Path(os.environ["HOME"])
REAL_HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
if H.resolve() == REAL_HOME.resolve() or T.resolve() not in H.resolve().parents:
    sys.exit("refusing to use a non-private HOME")

USER = pwd.getpwuid(os.getuid()).pw_name
S = H / ".ssh"
LIB = T / "lib"
children = []
failures = 0
sessions = []


def check(name, ok, detail=""):
    global failures
    print(("ok   " if ok else "FAIL ") + name, flush=True)
    if not ok:
        failures += 1
        if detail:
            print(detail, flush=True)


def write(path, text, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


def start(args, **kw):
    p = subprocess.Popen(args, **kw)
    children.append(p)
    return p


def wait_for(fn, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        value = fn()
        if value:
            return value
        time.sleep(0.1)
    return fn()


class Session:
    def __init__(self, args, env, tty=True):
        self.out = b""
        self.tty = tty
        if tty:
            pid, fd = pty.fork()
            if pid == 0:
                try:
                    os.execvpe(args[0], args, env)
                finally:
                    os._exit(127)
            self.pid = pid
            self.fd = fd
            self.status = None
        else:
            self.p = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.pid = self.p.pid
            self.fd = self.p.stdout.fileno()
            self.status = None
        sessions.append(self)

    def read(self, timeout=0.2):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if r:
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                data = b""
            self.out += data

    def poll(self):
        if self.status is not None:
            return self.status
        if self.tty:
            pid, st = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = os.waitstatus_to_exitcode(st)
        else:
            self.status = self.p.poll()
        return self.status

    def expect(self, text, timeout=15):
        b = text.encode()
        end = time.time() + timeout
        while time.time() < end:
            if b in self.out:
                return True
            self.read()
            if self.poll() is not None:
                self.read(0)
                return b in self.out
        return b in self.out

    def send(self, text):
        os.write(self.fd, text.encode())

    def finish(self, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            self.read()
            if self.poll() is not None:
                self.read(0)
                return self.status
        return None

    def close(self):
        if self.poll() is None:
            try:
                os.kill(self.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            end = time.time() + 2
            while time.time() < end and self.poll() is None:
                time.sleep(0.05)
            if self.poll() is None:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if self.tty:
                    os.waitpid(self.pid, 0)
                    self.status = -9
                else:
                    self.p.wait()
                    self.status = self.p.returncode
        if self.fd >= 0:
            try:
                if self.tty:
                    os.close(self.fd)
                else:
                    self.p.stdout.close()
            except OSError:
                pass
            self.fd = -1

    def text(self):
        return self.out.decode(errors="replace")


APP = r"""#!/usr/bin/python3
import os, sys, json, time
import gi
gi.require_version("Gtk", "4.0")
from gi.repository import Gtk, Gio, GLib

log = os.environ["CL_APP_LOG"]
def record(event):
    with open(log, "a") as f:
        f.write(json.dumps({
            "event": event,
            "pid": os.getpid(),
            "role": os.environ.get("CL_ROLE", "forwarded"),
            "display": os.environ.get("WAYLAND_DISPLAY", ""),
            "bus": os.environ.get("DBUS_SESSION_BUS_ADDRESS", ""),
        }) + "\n")

class App(Gtk.Application):
    def __init__(self):
        super().__init__(application_id="org.ammonite.ChainLinkTest")
        self.connect("activate", self.activate)
    def activate(self, app):
        record("activate")
        w = self.get_active_window()
        if w is None:
            w = Gtk.ApplicationWindow(application=self, title="Chain Link forwarding test")
            w.set_default_size(300, 180)
            w.set_child(Gtk.Label(label="Chain Link forwarding test"))
            w.connect("map", lambda *_: record("mapped"))
        w.present()

GLib.timeout_add_seconds(40, lambda: app.quit() or False)
app = App()
app.run([])
"""


def main():
    S.mkdir(mode=0o700, exist_ok=True)
    LIB.mkdir()
    (LIB / "bin").mkdir()
    remote = T / "remote"
    remote.mkdir()
    rr = T / "rr"
    rr.mkdir(mode=0o700)
    data = Path(os.environ["XDG_DATA_HOME"]) / "ammonite-link"
    data.mkdir(parents=True, exist_ok=True)

    for name in ("client", "host"):
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-f", str(S / name)], check=True)
    (S / "authorized_keys").write_text((S / "client.pub").read_text())
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    cert = write(S / "ammonite-link/certs/peer-a-cert.pub", "test placeholder\n", 0o600)
    hosts = [
        {"name": "Thumper", "address": "127.0.0.1", "port": port, "user": USER,
         "source": "Saved", "link": {"peer_id": "peer-a", "ssh_shell_access": True}},
        {"name": "Unpaired", "address": "127.0.0.1", "port": port, "user": USER,
         "source": "Saved"},
    ]
    write(S / "ammonite-hosts.json", json.dumps(hosts), 0o600)

    base = f"""Host *
    GlobalKnownHostsFile /dev/null
    UserKnownHostsFile {S}/known_hosts
    StrictHostKeyChecking yes
    IdentitiesOnly yes

"""
    managed = f"""# BEGIN ammonite-link peer-a
Host thumper Thumper 127.0.0.1 ammonite-link-peer-a
    HostName 127.0.0.1
    User {USER}
    Port {port}
    IdentityFile {S}/client
    CertificateFile {cert}
    IdentitiesOnly yes
# END ammonite-link peer-a

Host unpaired
    HostName 127.0.0.1
    User {USER}
    Port {port}
    IdentityFile {S}/client
"""
    # The managed aliases must not be overridden, but test transport settings
    # below are global and identical for every host.
    config = base + managed

    def set_config(extra=""):
        # Put per-host test settings first because OpenSSH uses the first value.
        write(S / "config", extra + config, 0o600)

    set_config()
    hostpub = (S / "host.pub").read_text().split()
    write(S / "known_hosts", f"[127.0.0.1]:{port} {hostpub[0]} {hostpub[1]}\n", 0o600)

    app = write(T / "app.py", APP, 0o755)
    applog = T / "app.log"
    write(remote / ".bash_profile", 'PS1="CLREMOTE> "\nexport PS1\n')
    write(remote / ".profile", 'PS1="CLREMOTE> "\nexport PS1\n')

    remote_env = {
        "HOME": str(remote),
        "XDG_RUNTIME_DIR": str(rr),
        "XDG_CONFIG_HOME": str(remote / ".config"),
        "XDG_DATA_HOME": str(remote / ".local/share"),
        "XDG_CACHE_HOME": str(remote / ".cache"),
        "XDG_STATE_HOME": str(remote / ".local/state"),
        "GSETTINGS_BACKEND": "memory",
        "DBUS_SESSION_BUS_ADDRESS": os.environ["DBUS_SESSION_BUS_ADDRESS"],
        # Simulate the remote computer's existing desktop.
        "WAYLAND_DISPLAY": os.environ["XDG_RUNTIME_DIR"] + "/wl-waypipe",
        "DISPLAY": ":99",
        "GDK_BACKEND": "wayland",
        "GSK_RENDERER": "cairo",
        "NO_AT_BRIDGE": "1",
        "CL_APP_LOG": str(applog),
        "PATH": "/usr/bin:/bin",
    }
    sshd_conf = f"""Port {port}
ListenAddress 127.0.0.1
PidFile {T}/sshd.pid
HostKey {S}/host
AuthorizedKeysFile {S}/authorized_keys
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
PrintMotd no
PrintLastLog no
AllowStreamLocalForwarding yes
StreamLocalBindUnlink yes
SetEnv {" ".join(k + "=" + v for k, v in remote_env.items())}
"""
    write(T / "sshd_config", sshd_conf)
    sshdlog = open(T / "sshd.log", "w")
    sshd = start(["/usr/sbin/sshd", "-D", "-e", "-f", str(T / "sshd_config")],
                 stdout=sshdlog, stderr=subprocess.STDOUT)

    def listening():
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return True
        except OSError:
            return False
    if not wait_for(listening):
        raise RuntimeError("sshd did not start: " + (T / "sshd.log").read_text())

    record = T / "record"
    calls = T / "calls.jsonl"
    testssh = write(T / "test-ssh", f"""#!/usr/bin/python3
import os, sys, json
args = sys.argv[1:]
with open({str(calls)!r}, "a") as f:
    f.write(json.dumps(args) + "\\n")
if os.path.exists({str(record)!r}) and args[:1] != ["-G"]:
    sys.exit(37)
os.execv("/usr/bin/ssh", ["/usr/bin/ssh", "-F", {str(S / "config")!r}] + args)
""", 0o755)

    def install(missing=False):
        w = (ROOT / "data/ssh-wrapper").read_text()
        w = w.replace("/usr/bin/ssh", str(testssh)).replace("/usr/lib/ammonite-link", str(LIB))
        write(LIB / "bin/ssh", w, 0o755)
        p = (ROOT / "data/waypipe-ssh").read_text()
        p = p.replace('SSH = "/usr/bin/ssh"', f"SSH = {str(testssh)!r}")
        p = p.replace('LIB = "/usr/lib/ammonite-link"', f"LIB = {str(LIB)!r}")
        p = p.replace('/usr/lib/ammonite-link/dbus-daemon-quiet', str(LIB / 'dbus-daemon-quiet'))
        if missing:
            # Simulate a remote machine without waypipe without changing /usr.
            p = p.replace("if [ -x /usr/bin/waypipe ]; then", "if [ -x /nonexistent/waypipe ]; then")
            p = p.replace("elif command -v waypipe >/dev/null 2>&1;", "elif false;")
        write(LIB / "waypipe-ssh", p, 0o755)
        q = (ROOT / "data/dbus-daemon-quiet").read_text()
        write(LIB / "dbus-daemon-quiet", q, 0o755)
        link = LIB / "waypipe-session"
        if not link.is_symlink():
            link.symlink_to("waypipe-ssh")

    install()
    gs_log = open(T / "gnome-shell.log", "w")
    start(["gnome-shell", "--headless", "--wayland", "--no-x11",
           "--wayland-display", "wl-waypipe", "--virtual-monitor", "1280x800"],
          stdout=gs_log, stderr=subprocess.STDOUT)
    if not wait_for(lambda: Path(os.environ["XDG_RUNTIME_DIR"], "wl-waypipe").exists(), 30):
        raise RuntimeError("headless compositor did not start")
    time.sleep(2)

    env = dict(os.environ)
    env["WAYLAND_DISPLAY"] = "wl-waypipe"
    env["PATH"] = f"{LIB}/bin:/usr/bin:/bin"
    shim = str(LIB / "bin/ssh")

    # Profile and its idempotence.
    profile = (ROOT / "data/ammonite-link-waypipe.sh").read_text().replace(
        "/usr/lib/ammonite-link", str(LIB))
    pf = write(T / "profile.sh", profile)
    pr = subprocess.run(
        ["/bin/sh", "-c", '. "$1"; . "$1"; printf %s "$PATH"', "sh", str(pf)],
        env=dict(env, PATH="/usr/bin:/bin"), text=True, capture_output=True)
    check("profile adds wrapper once", pr.stdout == f"{LIB}/bin:/usr/bin:/bin", pr.stdout + pr.stderr)

    def get_calls():
        if not calls.exists():
            return []
        return [json.loads(l) for l in calls.read_text().splitlines()]

    def run_record(args, e=None, tty=True):
        calls.write_text("")
        record.touch()
        s = Session([shim] + args, e or env, tty=tty)
        st = s.finish(10)
        s.close()
        record.unlink()
        return st, [c for c in get_calls() if c[:1] != ["-G"]], s.text()

    passthrough = [
        ["unpaired"],
        ["unpaired", "hostname"],
        ["thumper", "-T"],
        ["-T", "thumper"],
        ["thumper", "-T"],
        ["-o", "BatchMode=yes", "thumper"],
        ["-oBatchMode=yes", "thumper"],
        ["-J", "jump", "thumper"],
        ["-W", "[127.0.0.1]:22", "thumper"],
        ["-X", "thumper"],
        ["-N", "thumper"],
        ["-Gcheck"],
        ["-s", "thumper", "sftp"],
        ["thumper", "git-upload-pack 'repo with spaces.git'"],
        ["user@thumper"],
    ]
    # -G itself is filtered from recorded calls above; remove that special case.
    passthrough = [x for x in passthrough if x != ["-Gcheck"]]
    passthrough.append(["-vV"])
    for args in passthrough:
        st, got, out = run_record(args)
        check("passthrough " + shlex.join(args), st == 37 and got == [args], f"{st} {got} {out}")

    st, got, out = run_record(["thumper"], tty=False)
    check("passthrough when stdin is not a terminal", st == 37 and got == [["thumper"]], f"{st} {got} {out}")

    no_wl = dict(env)
    no_wl.pop("WAYLAND_DISPLAY", None)
    st, got, out = run_record(["thumper"], e=no_wl)
    check("passthrough without a local Wayland display", st == 37 and got == [["thumper"]], f"{st} {got} {out}")

    for setting in ("ProxyJump jump", "ProxyCommand false", "BatchMode yes",
                    "RequestTTY no", "RemoteCommand true", "ForwardX11 yes"):
        set_config(f"Host thumper\n    {setting}\n\n")
        st, got, out = run_record(["thumper"])
        check("config passthrough " + setting, st == 37 and got == [["thumper"]], f"{st} {got} {out}")
    set_config("Host thumper\n    HostName 127.0.0.2\n\n")
    st, got, out = run_record(["thumper"])
    check("passthrough when an earlier user block overrides the host",
          st == 37 and got == [["thumper"]], f"{st} {got} {out}")
    set_config()

    disabled = data / "waypipe-disabled"
    disabled.touch()
    st, got, out = run_record(["thumper"])
    check("disabled forwarding passes through", st == 37 and got == [["thumper"]], f"{st} {got} {out}")
    disabled.unlink()
    st, got, out = run_record(["thumper"], e=dict(env, AMMONITE_LINK_WAYPIPE="0"))
    check("single-command disable passes through", st == 37 and got == [["thumper"]], f"{st} {got} {out}")

    saved = cert.read_text()
    cert.unlink()
    st, got, out = run_record(["thumper"])
    check("host without Chain Link certificate passes through", st == 37 and got == [["thumper"]], f"{st} {got} {out}")
    cert.write_text(saved)

    (S / "ammonite-hosts.json").write_text(json.dumps(hosts[1:]))
    st, got, out = run_record(["thumper"])
    check("unpaired host with stale managed block passes through", st == 37 and got == [["thumper"]], f"{st} {got} {out}")
    (S / "ammonite-hosts.json").write_text(json.dumps(hosts))

    def forwarded(c):
        return len(c) >= 6 and c[0:2] == ["-t", "-R"] and c[-2] == "--" and "dbus-run-session" in c[-1]

    for args in (["thumper"], ["Thumper"], ["127.0.0.1"], ["ammonite-link-peer-a"],
                 ["-t", "thumper"], ["--", "thumper"]):
        st, got, out = run_record(args)
        check("forwards " + shlex.join(args), len(got) == 1 and forwarded(got[0]), f"{st} {got} {out}")

    def forwarded_command(c):
        return (len(c) >= 5 and "-R" in c[:2] and c[-2] == "--"
                and "dbus-run-session" in c[-1] and "--no-gpu" in c[-1])

    for args in (["thumper", "hostname"], ["thumper", "gnome-text-editor"],
                 ["-t", "thumper", "top"], ["--", "thumper", "ls", "-l"],
                 ["-t", "--", "Thumper", "printf", "a b"]):
        st, got, out = run_record(args)
        check("forwards command " + shlex.join(args),
              len(got) == 1 and forwarded_command(got[0]), f"{st} {got} {out}")

    for args in (["-T", "thumper", "hostname"], ["-N", "thumper", "hostname"],
                 ["-o", "BatchMode=yes", "thumper", "hostname"],
                 ["-p", "22", "thumper", "hostname"], ["user@thumper", "hostname"]):
        st, got, out = run_record(args)
        check("command passthrough " + shlex.join(args), st == 37 and got == [args], f"{st} {got} {out}")
    st, got, out = run_record(["thumper", "hostname"], tty=False)
    check("command passthrough when stdin is not a terminal",
          st == 37 and got == [["thumper", "hostname"]], f"{st} {got} {out}")

    # An existing single-instance application on the simulated remote desktop bus.
    app_env = dict(env, GDK_BACKEND="wayland", GSK_RENDERER="cairo",
                   CL_APP_LOG=str(applog), CL_ROLE="desktop")
    start(["/usr/bin/python3", str(app)], env=app_env,
          stdout=open(T / "app.out", "w"), stderr=subprocess.STDOUT)

    def events():
        if not applog.exists():
            return []
        return [json.loads(l) for l in applog.read_text().splitlines()]

    check("desktop single-instance app started",
          bool(wait_for(lambda: any(e["role"] == "desktop" and e["event"] == "mapped" for e in events()), 15)),
          (T / "app.out").read_text())

    def interactive(name, args, fallback=False):
        s = Session(args, env)
        ok = s.expect("CLREMOTE> ", 15)
        check(name + " opens a login shell", ok, s.text())
        if not ok:
            s.close()
            return
        result = T / (name.replace(" ", "-") + ".json")
        cmd = (
            "python3 -c 'import os,json; "
            f"json.dump(dict(os.environ),open(\"{result}\",\"w\"))'; "
            "shopt -q login_shell && echo CL_IS_\"\"LOGIN\n"
        )
        s.send(cmd)
        login = s.expect("CL_IS_LOGIN", 10)
        wait_for(lambda: result.exists() and result.stat().st_size > 0, 5)
        info = json.loads(result.read_text()) if result.exists() else {}
        check(name + " shell is a login shell", login, s.text())
        if fallback:
            check(name + " falls back without Wayland forwarding",
                  "AMMONITE_LINK_FORWARDED" not in info
                  and s.text().count("waypipe is not installed on the remote machine") == 1,
                  s.text())
        else:
            check(name + " sets forwarded display and private D-Bus",
                  info.get("AMMONITE_LINK_FORWARDED") == "1"
                  and info.get("WAYLAND_DISPLAY", "").startswith("wayland-")
                  and info.get("DBUS_SESSION_BUS_ADDRESS") not in (None, "", os.environ["DBUS_SESSION_BUS_ADDRESS"])
                  and "DISPLAY" not in info,
                  json.dumps({k: info.get(k) for k in ("AMMONITE_LINK_FORWARDED", "WAYLAND_DISPLAY",
                                                        "DBUS_SESSION_BUS_ADDRESS", "DISPLAY")}) + "\n" + s.text())
            before = len(events())
            s.send(f"/usr/bin/python3 {shlex.quote(str(app))} &\n")
            mapped = wait_for(lambda: any(e["role"] == "forwarded" and e["event"] == "mapped"
                                          for e in events()[before:]), 15)
            new = events()[before:]
            check(name + " maps a new single-instance window over waypipe",
                  bool(mapped) and not any(e["role"] == "desktop" for e in new),
                  json.dumps(new) + "\n" + s.text())
            for e in new:
                if e["role"] == "forwarded" and e["event"] == "activate":
                    try:
                        os.kill(e["pid"], signal.SIGTERM)
                    except ProcessLookupError:
                        pass
            time.sleep(.3)
        s.send("exit 7\n")
        st = s.finish(10)
        # waypipe ends the session with status 0 when the remote shell exits.
        check(name + " exits cleanly", st == 0, "status=" + str(st) + chr(10) + s.text())
        s.close()

    interactive("plain wrapper", [shim, "thumper"])
    terminal = ["/usr/bin/waypipe", "--ssh-bin", str(LIB / "waypipe-session"),
                "--socket", str(T / "run" / "term"), "ssh", "ammonite-link-peer-a"]
    interactive("terminal profile", terminal)

    before = len(events())
    control = subprocess.run(["/usr/bin/python3", str(app)], env=dict(app_env, CL_ROLE="control"),
                             timeout=10, capture_output=True, text=True)
    new = events()[before:]
    check("control app on original bus activates the existing desktop instance",
          any(e["role"] == "desktop" and e["event"] == "activate" for e in new),
          json.dumps(new) + control.stderr)

    install(missing=True)
    interactive("missing waypipe wrapper", [shim, "thumper"], fallback=True)
    interactive("missing waypipe terminal", terminal, fallback=True)
    install()

    # Interactive remote command through the wrapper: forwarded display, private bus.
    probe_script = write(remote / "cl-probe.py",
        "import os, json" + chr(10) + "print(" + repr("CLPROBE ") + " + json.dumps({k: os.environ.get(k) "
        "for k in (" + repr("WAYLAND_DISPLAY") + ", " + repr("DISPLAY") + ", " + repr("DBUS_SESSION_BUS_ADDRESS") + ", " + repr("AMMONITE_LINK_FORWARDED") + ")}))" + chr(10), 0o755)
    probe = "python3 " + str(remote / "cl-probe.py")
    s = Session([shim, "thumper", probe], env)
    s.expect("CLPROBE ", 20)
    st = s.finish(15)
    text = s.text()
    s.close()
    line = next((l for l in text.splitlines() if l.startswith("CLPROBE ")), "")
    try:
        info = json.loads(line[len("CLPROBE "):])
    except ValueError:
        info = {}
    check("interactive command gets forwarded display and private D-Bus",
          info.get("AMMONITE_LINK_FORWARDED") == "1"
          and (info.get("WAYLAND_DISPLAY") or "").startswith("wayland-")
          and info.get("DISPLAY") is None
          and info.get("DBUS_SESSION_BUS_ADDRESS") not in (None, "", os.environ["DBUS_SESSION_BUS_ADDRESS"]),
          json.dumps(info) + chr(10) + text)

    # Actual noninteractive SSH command.
    r = subprocess.run([shim, "thumper", "printf", "CL_COMMAND"], env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    check("noninteractive command reaches the private sshd unchanged",
          r.returncode == 0 and r.stdout == "CL_COMMAND", r.stdout + r.stderr)

    if "--daemon" in sys.argv:
        bindir = Path(sys.argv[sys.argv.index("--daemon") + 1]).resolve()
        dlog = open(T / "daemon.log", "w")
        denv = dict(env)
        start([str(bindir / "ammonite-linkd")], env=denv, stdout=dlog, stderr=subprocess.STDOUT)
        cli = bindir / "ammonite-link"
        if not cli.exists():
            cli = bindir / "ammonite-ssh-config"
        wait_for(lambda: subprocess.run(
            ["gdbus", "wait", "--session", "--timeout", "1", "com.webaugur.AmmoniteLink.Daemon"],
            capture_output=True).returncode == 0, 10)

        def ctl(*args):
            return subprocess.run([str(cli), "ctl", "waypipe", *args], env=denv,
                                  capture_output=True, text=True, timeout=15)

        r = ctl()
        check("ctl waypipe reports enabled by default",
              r.returncode == 0 and json.loads(r.stdout or "{}").get("enabled") is True,
              r.stdout + r.stderr + (T / "daemon.log").read_text())
        r = ctl("off")
        check("ctl waypipe off saves disabled setting",
              r.returncode == 0 and disabled.exists()
              and json.loads(r.stdout or "{}").get("enabled") is False, r.stdout + r.stderr)
        st, got, out = run_record(["thumper"])
        check("wrapper honors ctl waypipe off", st == 37 and got == [["thumper"]], f"{st} {got} {out}")
        r = ctl("on")
        check("ctl waypipe on restores forwarding",
              r.returncode == 0 and not disabled.exists()
              and json.loads(r.stdout or "{}").get("enabled") is True, r.stdout + r.stderr)



if __name__ == "__main__":
    try:
        main()
    finally:
        for s in sessions:
            try:
                s.close()
            except Exception as e:
                print("cleanup:", e, file=sys.stderr)
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
        for p in reversed(children):
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for m in ("doc", "gvfs"):
            if os.path.ismount(os.path.join(os.environ["XDG_RUNTIME_DIR"], m)):
                subprocess.run(["fusermount3", "-uz", os.path.join(os.environ["XDG_RUNTIME_DIR"], m)])
    sys.exit(1 if failures else 0)
