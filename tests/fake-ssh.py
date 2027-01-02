#!/usr/bin/python3
"""Stand-in for /usr/bin/ssh in the audio sandbox test.
Maps the destination alias to a private remote runtime dir (FAKE_SSH_REMOTES json)
and forwards unix sockets locally with socat. Logs calls to FAKE_SSH_LOG."""
import json, os, sys
args = sys.argv[1:]
log = os.environ.get("FAKE_SSH_LOG")
if log:
    open(log, "a").write(json.dumps(args) + "\n")
remotes = json.load(open(os.environ["FAKE_SSH_REMOTES"]))
fwd, rest, i = None, [], 0
while i < len(args):
    a = args[i]
    if a == "-o":
        i += 2; continue
    if a == "-L":
        fwd = args[i + 1]; i += 2; continue
    if a in ("-N", "-T"):
        i += 1; continue
    rest.append(a); i += 1
dest = rest[0]
if dest not in remotes:
    sys.stderr.write(f"fake-ssh: unknown host {dest}\n"); sys.exit(255)
rt = remotes[dest]
if os.environ.get("FAKE_SSH_DOWN") and os.path.exists(os.environ["FAKE_SSH_DOWN"]):
    sys.stderr.write("ssh: connect to host: Connection refused\n"); sys.exit(255)
if fwd:
    local, remote = fwd.split(":", 1)
    remote = remote.replace(rt, rt)  # remote path as asked
    os.execvp("socat", ["socat", f"UNIX-LISTEN:{local},fork,mode=600", f"UNIX-CONNECT:{remote}"])
if rest[1:]:
    sys.stdout.write(rt); sys.exit(0)
sys.exit(0)
