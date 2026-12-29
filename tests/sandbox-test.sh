#!/bin/bash
# Run: ~/.local/bin/sandbox-gui bash tests/sandbox-test.sh BINDIR [SCREENSHOT]
set -u
ulimit -c 0
[ -n "${SANDBOX_GUI_DIR:-}" ] || { echo "run inside sandbox-gui"; exit 2; }
cd "$(dirname "$0")/.."
T=$SANDBOX_GUI_DIR
B=$1
SHOT=${2:-}
pids=(); rc=0
cleanup() {
    for ((i=${#pids[@]}-1; i>=0; i--)); do kill "${pids[$i]}" 2>/dev/null; wait "${pids[$i]}" 2>/dev/null; done
    for m in doc gvfs; do fusermount3 -uz "$XDG_RUNTIME_DIR/$m" 2>/dev/null || true; done
}
trap cleanup EXIT
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; rc=1; fi; }
call() { gdbus call --session --dest com.webaugur.AmmoniteLink.Daemon --object-path /com/webaugur/AmmoniteLink/Daemon --method "$@"; }
D=com.webaugur.AmmoniteLink.Daemon1
C=com.webaugur.AmmoniteLink.Clipboard1

mkdir -m 700 "$HOME/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$HOME/.ssh/id_ed25519"
printf 'Host lab\n HostName 192.0.2.30\n User user\n' > "$HOME/.ssh/config"
cat > "$HOME/.ssh/ammonite-hosts.json" <<'J'
[{"name":"Thumper","address":"192.0.2.30","port":22,"user":"user","source":"Saved","identity":null,"host_key_alias":null,"mac":"f8:b1:56:cc:79:14"}]
J
(cd "$HOME/.ssh" && sha256sum * > "$T/before")

"$B/ammonite-linkd" >"$T/d.log" 2>&1 & pids+=($!)
gdbus wait --session --timeout 10 com.webaugur.AmmoniteLink.Daemon || { cat "$T/d.log"; exit 1; }
check "second daemon refused" '! "$B/ammonite-linkd" 2>/dev/null'
check "legacy host listed" 'call $D.ListHosts | grep -q "f8:b1:56:cc:79:14"'
check "ssh files untouched" '(cd "$HOME/.ssh" && sha256sum -c --quiet "$T/before")'
S=$XDG_DATA_HOME/ammonite-link/search-hosts.json
check "search export has alias" 'grep -q "\"lab\"" "$S"'
check "search export 0600" '[ "$(stat -c %a "$S")" = 600 ]'
printf 'Host other\n HostName 192.0.2.40\n' >> "$HOME/.ssh/config"; sleep 2
check "search export follows changes" 'grep -q 192.0.2.40 "$S"'
check "sensitive hint skipped" 'call $C.Add text/plain "[0x70,0x77]" "[\"x-kde-passwordManagerHint\"]" | grep -q sensitive'

U=ammonite-link@webaugur.com
E=$XDG_DATA_HOME/gnome-shell/extensions
mkdir -p "$E/linktest@test"
cp -r "extension/$U" "$E/"
glib-compile-schemas --strict "$E/$U/schemas"
echo '{"uuid":"linktest@test","name":"t","description":"t","shell-version":["50"]}' > "$E/linktest@test/metadata.json"
cp tests/shell-driver.js "$E/linktest@test/extension.js"
export GSETTINGS_BACKEND=keyfile
gsettings set org.gnome.shell enabled-extensions "['$U','linktest@test']"
gsettings set org.gnome.shell disable-user-extensions false
gsettings set org.gnome.shell disabled-extensions "[]"
LINKTEST_SHOT=$SHOT gnome-shell --headless --wayland --no-x11 --wayland-display wl-link --virtual-monitor 1280x800 >"$T/shell.log" 2>&1 & pids+=($!)
for _ in $(seq 60); do grep -q "LINKTEST done" "$T/shell.log" && break; sleep 1; done
grep -o 'LINKTEST.*' "$T/shell.log"
check "shell driver passed" 'grep -q "LINKTEST done" "$T/shell.log" && ! grep -q "LINKTEST FAIL" "$T/shell.log"'
check "no extension errors" '! grep -E "ammonite-link|JS ERROR" "$T/shell.log" | grep -v LINKTEST | grep -qiE "error|warn|ammonite-link:"'
grep -A6 -E 'JS ERROR|ammonite-link' "$T/shell.log" | grep -v LINKTEST | head -30
check "history files private" '[ -z "$(find "$XDG_DATA_HOME/ammonite-link" -perm /077)" ]'

ID=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['records'][0]['id'])" "$S")
UI=$B/ammonite-link; [ -x "$UI" ] || UI=$B/ammonite-ssh-config
GDK_BACKEND=wayland WAYLAND_DISPLAY=wl-link "$UI" --host "$ID" >"$T/ui.log" 2>&1 & pids+=($!)
UP=$!
sleep 5
check "UI --host stays up" 'kill -0 $UP'
cat "$T/ui.log" "$T/d.log"
[ $rc = 0 ] || tail -n 15 "$T/shell.log"
exit $rc
