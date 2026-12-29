# Ammonite Hosts: design

Status: 2026-12-29. Epic [webaugur/ammonite#80](https://github.com/webaugur/ammonite/issues/80).
Design only. Nothing in this document has been built yet.

## 1. Goal and name

One app manages every machine the user works with. It replaces both the separate
SSH key manager (ammonite-ssh-config) and the planned console-sharing suite, and
it replaces CopyQ as the clipboard manager without using X11.

Proposed name: **Ammonite Hosts**. Package and command: ammonite-hosts.
Daemon: ammonite-hostsd. App id: com.webaugur.AmmoniteHosts.
The name describes what the app is about, a list of hosts, and still fits hosts
that only have SSH access.

## 2. Grow the existing code

ammonite-ssh-config 0.3.0 is already Rust (about 5,800 lines plus 770 lines of
tests) with a library crate that does not use GTK and a GTK4/libadwaita UI.
It already has Avahi discovery, a saved host list, careful atomic writes,
host-key pinning, authorized_keys editing, key rotation and Wake-on-LAN.

Recommendation: grow this repository. Starting over would throw away tested
handling of private keys. The UI stays GTK4/libadwaita, which is also what
epic #68 asks for. The UI code is the only part tied to GTK.

Layout:

    /            existing library (keys, hosts, discovery, wake) and UI
    /daemon      ammonite-hostsd, a workspace member with no GTK dependency,
                 reusing the existing library
    /extension   GNOME Shell 50 extension
    /helper      privileged power-button helper

## 3. Processes

| Process | Runs as | Responsibility |
|---|---|---|
| ammonite-hosts | user | The single UI and CLI. Talks to the daemon. |
| ammonite-hostsd | user service | Discovery, pairing, clipboard history and sync, audio, tunnels, Lan Mouse control, RDP setup. |
| ammonite-hosts-powerkey | root, D-Bus activated | One-shot wait for a physical power-button press. |
| ammonite-hosts@webaugur.com | inside GNOME Shell | Clipboard access, history menu, notifications, remote workspaces. |
| lan-mouse | user | Upstream input sharing, a separate package, configured and driven by the daemon. |

The daemon is split into modules (hosts, clipboard, discovery, pairing, input,
audio, screen, transport, sync) behind one local socket,
$XDG_RUNTIME_DIR/ammonite-hosts/daemon.sock (directory 0700). The protocol is
newline-delimited JSON, which GJS handles without extra libraries.

## 4. One entry per host

The host list in ~/.ssh/ammonite-hosts.json grows into the single trust store.
Each host has:

- Identity: stable host id, display name, addresses (LAN, SSH, later ZeroTier), MAC.
- SSH: user, port, pinned host key (stored in known_hosts under a stable
  HostKeyAlias), the identity file used, and whether full shell access is allowed.
- Sharing toggles: input, clipboard, audio (off, receive, send), screen,
  remote workspace.
- Transport: auto, direct, or ssh.
- Public material for the other channels: Lan Mouse fingerprint, RDP certificate
  fingerprint.
- A reference to per-pair secrets.

Per-pair secrets live in a 0600 file beside the store (or the keyring) and are
never included in synced configuration. Lan Mouse's config.toml and the
generated ssh config are outputs derived from this entry, not separate stores.

Plain SSH hosts, such as servers, remain valid entries with no sharing section.

## 5. Discovery

The daemon registers _ammonite-hosts._tcp through Avahi's D-Bus API
(EntryGroup) instead of a static /etc/avahi/services file. The announcement
exists only while sharing is on. The announcement
describes one logged-in user's session: its capabilities change with toggles
and its fingerprint is per user. A static root-owned file cannot follow that
and would keep advertising when nobody is logged in. Avahi drops the entry if
the daemon exits. The existing static _ssh._tcp announcement stays, because
sshd is a system service.

TXT records: v=1, id=<host id>, name=<display name>,
caps=input,clipboard,audio,screen, fp=<fingerprint prefix>.

Discovery only fills a list. Nothing announced is trusted. Turning sharing off
withdraws the announcement. The same daemon browses _ssh._tcp for the host list.

## 6. Pairing with the power button

### Flow

1. The user picks host B on machine A and chooses what to share.
2. A and B run an ephemeral X25519 exchange. A sends a commitment to its nonce
   first and reveals it after receiving B's nonce, so a man in the middle
   cannot grind for a matching code.
3. Both derive a 6-digit code (SAS) from the full transcript: both ephemeral
   keys, both identities, both nonces and the requested capabilities.
4. A shows the code. B shows a notification with the same code.
5. The user compares the codes and presses B's power button within 30 seconds.
6. The press accepts exactly that pending transcript. Inside the resulting
   channel the machines exchange SSH host keys, per-peer SSH public keys,
   Lan Mouse fingerprints and, if enabled, RDP material. Per-feature keys are
   derived with HKDF.
7. Each side records the host and applies the chosen toggles.

The press proves someone is at B. Comparing the code is what proves it is A.
The notification therefore leads with the code.

### Capturing the press

A logind handle-power-key inhibitor is not sufficient on a GNOME desktop.
gsd-media-keys already holds that inhibitor and acts on the key itself through
GNOME Shell (on Tower5810 the action is "interactive"). Changing GNOME's
power-button-action setting would persist after a crash and does nothing on a
headless machine.

The helper therefore takes an exclusive grab (EVIOCGRAB) on the dedicated
power-button input devices, and also a logind handle-power-key block
inhibitor as a second guard.

- Devices: only platform/ACPI buttons (PNP0C0C, LNXPWRBN, gpio-keys) that
  report KEY_POWER and no ordinary typing keys. Keyboards that also expose
  KEY_POWER are never grabbed.
- The kernel releases the grab and logind releases the inhibitor when the file
  descriptors close, so a crash restores normal behavior. The helper also
  enforces its own 30 second deadline and a systemd RuntimeMaxSec.
- The grab is released after the key comes back up, so the release event does
  not leak to GNOME or logind.
- Holding the button for several seconds still forces power off in firmware.

### Helper interface

System D-Bus service, activated on demand, with one method:
WaitForPress(request_id, timeout <= 30) returning pressed, timeout or cancelled.
It exposes no other input. A polkit action allows the active local session
without a password prompt. Only one wait exists at a time. The wait ends if the
caller disconnects. The unit is sandboxed to the input devices it needs.

### Notification

The daemon tells the extension, which posts a MessageTray notification with
CRITICAL urgency so it appears during Do Not Disturb. Without the extension the
daemon uses org.freedesktop.Notifications with urgency 2.

Content: the requesting name and host, the requested capabilities, the code,
"Check that this code matches, then press this computer's power button within
30 seconds to accept", and a Decline action. It is removed on accept, decline,
timeout or cancel. Peer-supplied text is length-limited and stripped of markup
and control characters.

### Headless machines and missing buttons

- No graphical session: the prompt goes to /dev/console, logged-in terminals
  (wall) and the journal. Accepting for a specific user on a headless machine
  needs that user to have armed pairing beforehand, for example with
  "ammonite-hosts pair --listen" over SSH, because the press alone does not say
  which account is meant.
- No usable power-button device (some VMs): B shows a one-time PIN on its
  console or screen and the user types it on A. The PIN is used in a PAKE
  (SPAKE2 or CPace), with one attempt per request.

### Security edge cases

- Someone presses the button to suspend just as an unsolicited request arrives.
  Ignore presses in the first 2 seconds, accept only one request at a time, and
  back off after declines and timeouts. An optional setting requires arming B.
- Remote management (IPMI, AMT, hypervisor ACPI power events, uinput) can fake
  a press. Reject virtual devices under /devices/virtual. Firmware-level
  injection cannot be told apart.
- A locked screen: do not accept pairing while the session is locked.
- Several logged-in users: only the active seat session may receive requests.
- An attacker can occupy the single pending slot. That denies service but
  grants nothing.
- Unpairing deletes the peer's secrets, its restricted SSH key, its Lan Mouse
  fingerprint and client, and rotates RDP credentials.

## 7. Input

Lan Mouse 0.12.0, packaged as lan-mouse. It uses DTLS over UDP 4242, reads
$XDG_CONFIG_HOME/lan-mouse/config.toml, keeps its certificate in lan-mouse.pem,
and is controlled over lan-mouse-socket.sock. Its user unit is not enabled by
default.

The daemon authorizes the peer fingerprint, adds a client, sets enter_hook and
leave_hook to notify the daemon, and enables lan-mouse.service. The hooks carry
no arguments, so each client's hook names its host id.

Limits found in 0.12.0: the IPC can activate or deactivate a client (arm or
disarm its edge) but cannot start capture on demand. On GNOME, capture begins
only when the pointer crosses an InputCapture portal barrier. There are four
edges. GNOME may ask the user to approve input capture and remote control.

## 8. Clipboard

The clipboard manager is a module of the daemon plus the watching and menu code
in the one shell extension. It works locally with no paired host.

- The extension listens to Meta.Selection owner-changed and reads through
  St.Clipboard. No X11 and no polling.
- Text up to 1 MiB and PNG/JPEG images up to 10 MiB. Primary selection is
  optional and off by default, and is never synced.
- Skipped: content offering x-kde-passwordManagerHint or similar hints, content
  copied while a known password manager has focus, and anything while paused.
  Apps that mark nothing cannot be detected.
- History: 200 entries and 100 MiB by default, pinned entries exempt. Stored
  unencrypted with 0600 files in a 0700 directory under
  $XDG_DATA_HOME/ammonite-hosts/clipboard.
- Top-panel menu with search, pin, delete, clear and pause. Proposed shortcut
  Super+Shift+V (Super+V belongs to GNOME's message tray).
- Sync uses the per-host clipboard toggle and the shared authenticated channel
  (section 12). Received items are not forwarded again, and failed sends are
  dropped rather than queued.

Not in the first version: rich text, file lists, editing entries, CopyQ-style
scripting and tabs, importing CopyQ history.

## 9. Audio

PipeWire 1.6.2 on 26.04 ships roc, rtp, pulse-tunnel, vban and netjack2 modules
in libpipewire-0.3-modules. None of them encrypts.

| Option | Notes |
|---|---|
| module-rtp-sink/source | One UDP port, PCM or Opus, jitter buffer default 100 ms and adjustable. |
| module-roc-sink/source | FEC and adaptive latency, but three ports and a bidirectional control channel. |
| module-pulse-tunnel | TCP, default 200 ms, and exposes a PulseAudio server to the other side. |

Choice for the LAN: RTP bound to 127.0.0.1 on both machines, carried between
them by the daemon in UDP datagrams sealed with an AEAD cipher and a replay
window. This keeps encryption and authentication, which matters because an open
RTP receiver lets anyone on the LAN play sound. The cost is one extra hop per
packet and a little CPU. Start with a 40 to 60 ms buffer and measure.

The modules run in a separate "pipewire -c" client process owned by the daemon,
the same pattern as filter-chain.service. A drop-in under
~/.config/pipewire/pipewire.conf.d would need a restart of the main PipeWire
daemon on every change.

Over SSH the TCP path in section 12 is used instead.

The sending side gets a sink named after the peer. ammonite-sound-nanny and
ammonite-preferred-audio must ignore or deliberately accept these nodes.

## 10. Screen (optional, off by default)

Server: GNOME Remote Desktop 50, configured with grdctl rdp (set-tls-cert,
set-tls-key, set-credentials, disable-view-only, enable). view-only defaults to
true and must be turned off. Credentials are stored in the user's keyring.

Client: freerdp3-sdl (3.33.1). It supports full screen, certificate pinning and
turning off RDP clipboard and audio. gnome-connections 49 has no usable
automation or pinning controls. wlfreerdp is the older, less maintained client.
Embedding libfreerdp in our own widget is a later option. Exact flags and how to
pass the password without exposing it in argv must be checked against the
installed 3.33.1 man page.

GNOME Remote Desktop has one set of credentials per user, so unpairing one peer
rotates them for all. If the user already had Remote Desktop on, the daemon
must not silently take it over.

## 11. Remote workspace

Mutter 18 provides append_new_workspace, remove_workspace, reorder_workspace,
the workspace-switched signal, Meta.Workspace.activate and
Meta.Window.change_workspace.

- Dynamic workspaces: GNOME deletes empty workspaces in
  WorkspaceTracker._checkWorkspaces. The extension wraps that method to keep
  reserved workspaces.
- Fixed workspaces (Tower5810's current setting): the extension raises
  num-workspaces by one per peer and restores it afterwards.
- GNOME 50's overview and switcher show no workspace names, so the extension
  draws its own labels.
- With workspaces-only-on-primary, only the primary monitor switches.

Screen mode: the RDP window is moved to the workspace and made full screen.
The Lan Mouse client for that peer is deactivated on entry and reactivated on
exit. If the client grabs the keyboard, GNOME's switch shortcuts will not work,
so the extension offers an on-screen way back and the grab setting is chosen
during testing.

Input-only mode: the workspace shows a card with the peer's name and status.
Because Lan Mouse cannot start capture on demand, the options are, in order:

1. Patch Lan Mouse in our package with an "enter now" request. On GNOME this
   still needs a barrier crossing, so the extension would move a virtual
   pointer across the barrier. Whether a synthetic motion triggers the portal
   is unverified and is the first experiment.
2. If that fails, capture input in the extension on that workspace and send it
   over the daemon's own channel to be injected on the peer. The same path
   could replace the UDP shim over SSH.
3. Minimum fallback: the card tells the user which edge to cross.

While input is on the peer, local shortcuts do not reach the local machine.
Returning uses Lan Mouse's release chord or the opposite edge, and leave_hook
switches back to the previous workspace.

Clipboard and audio follow the active workspace: entering sends the current
clipboard to that peer and unmutes its audio.

## 12. Transport: direct LAN and SSH

Control and clipboard traffic share one authenticated, encrypted stream between
the two daemons. On the LAN it runs over TCP, using mutual TLS or Noise with
keys established at pairing. With no paired host and pairing closed, the daemon
listens on nothing.

Policy per host: auto uses direct LAN when the peer answers there and SSH
otherwise. The user can force either. One ControlMaster connection per host
carries the channels. Inner authentication stays on, so access to a forwarded
port on a shared machine is not enough to get in.

| Channel | Direct LAN | Over SSH |
|---|---|---|
| Control, clipboard | TCP stream | Same stream over ssh -W or a forwarded socket |
| Audio | RTP inside encrypted UDP | Framed Opus or PCM over a TCP stream |
| Input | Lan Mouse DTLS over UDP | UDP-over-TCP shim, or RDP input |
| Screen | RDP over TCP 3389 | RDP through ssh -L, certificate pinned by fingerprint |

- Audio: RTP and ROC cannot cross SSH. The TCP path needs a larger buffer.
  pulse-tunnel over a forwarded socket is a quick prototype, but a full
  PulseAudio socket also exposes microphones, so prefer the framed path.
- Input: on a clean LAN the shim adds little delay. On a lossy or distant link
  one lost packet stalls everything behind it, and sharing a connection with
  audio or video adds more. A separate SSH connection for input helps.

Access: pairing installs a dedicated per-peer key with "restrict" and only the
access it needs. OpenSSH's permitopen covers TCP but not Unix sockets, so the
safer shape is a forced command that multiplexes Ammonite channels to the
daemon. Granting a normal shell is a separate toggle, off by default.

## 13. Migration from ammonite-ssh-config

Data: keys, known_hosts, authorized_keys, backups, "# ammonite-mac" comments and
wake-hosts.json stay where they are. New Host fields are optional with
defaults. The first write keeps a copy of the old hosts file. 0.3.0 drops
unknown fields when it rewrites the file, so the two versions must not be
installed together.

Packaging, in one release:

    Package: ammonite-hosts
    Provides: ammonite-ssh-config (= VERSION)
    Breaks: ammonite-ssh-config (<< VERSION)
    Replaces: ammonite-ssh-config (<< VERSION)

plus a transitional ammonite-ssh-config package depending on ammonite-hosts,
which is what makes apt upgrade pull in the new name. ammonite-desktop then
depends on ammonite-hosts. A compatibility symlink /usr/bin/ammonite-ssh-config
and the --page option are kept for one cycle. The repository is renamed at that
point; GitHub redirects the old URL.

Epic #68's open milestones move under #80:

- #89, sync of keys and host configuration, including changed host keys after a
  reinstall. Pairing secrets and restricted per-peer keys are excluded, and
  sync must not spread pairing trust to other machines. Generated Host entries
  go in a managed include file and keep the "# ammonite-mac" comments that the
  Power menu Wake submenu reads.
- #90, ZeroTier: alternate addresses per host, usable by the SSH transport.
  This stays last.

## 14. Packaging and rollout

There is one package, ammonite-hosts, containing the UI, CLI, daemon, helper
and extension. It depends on lan-mouse, openssh-client, avahi-daemon and
pipewire-bin, and recommends freerdp3-sdl and gnome-remote-desktop.
ammonite-desktop depends on it and enables the extension by default. The
separate lan-mouse dependency added in #79 can stay or be dropped then.

The Live image gets it through ammonite-desktop with no injected files. No keys
are baked in, and discovery and pairing are opt-in there.

No Ammonite package ships CopyQ. Tower5810 has a manual install (13.0.0), and
IndianaDell's bin/fix-indianadell.sh and bin/fix-desktop-integration.sh recreate
its autostart entry.

Order of work:

1. Unified host store, daemon skeleton and local clipboard (#81)
2. Discovery, pairing and the combined UI (#82)
3. Audio (#83)
4. Screen (#84)
5. Remote workspace (#85)
6. SSH transport (#86). The stream abstraction it needs is part of step 1.
7. Rename, migration, desktop and Live image (#87)
8. Key and config sync (#89), then ZeroTier (#90)
