# Chain Link: design

Status: 2026-12-29. Epic [webaugur/ammonite#80](https://github.com/webaugur/ammonite/issues/80).
Updated with David's decisions of 2026-12-29 14:54. Step 1 (#81) and most of
step 2 (#82) are implemented; see section 16. The other steps are design only.

## 1. Goal and name

One app manages every machine the user works with. It replaces both the separate
SSH key manager (ammonite-ssh-config) and the planned console-sharing suite, and
it replaces CopyQ as the clipboard manager without using X11.

Name, chosen by David: **Chain Link**. Package and command: ammonite-link.
Daemon: ammonite-linkd. App id: com.webaugur.AmmoniteLink.
D-Bus: com.webaugur.AmmoniteLink.Daemon at /com/webaugur/AmmoniteLink/Daemon,
with interfaces com.webaugur.AmmoniteLink.Daemon1 and
com.webaugur.AmmoniteLink.Clipboard1. The helper uses
com.webaugur.AmmoniteLink.PowerKey on the system bus.
Avahi service: _ammonite-link._tcp.

The host store keeps its path, ~/.ssh/ammonite-hosts.json, so existing hosts
need no move.

### Decisions (2026-12-29)

1. The app is named Chain Link.
2. The empty repository webaugur/ammonite-link is kept for later. Development
   continues in webaugur/ammonite-ssh-config.
3. Pairing grants sharing only. SSH shell access is a separate per-host opt-in;
   the default is a restricted key with a forced command.
4. Any machine on the LAN can trigger a pairing prompt, with no arming step. The
   power button on the receiving machine gates acceptance.
5. #68 is closed in favor of #80.
6. Hosts are searchable through doclog's GNOME search provider (section 15).
7. Pairing prompts are on by default on the Live image too, so a freshly booted
   Live system can be controlled from another computer. The power button still
   gates acceptance.
8. Headless machines come ready to pair. The identity is generated at first
   boot beside the sshd host keys, and the primary account receives requests.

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
    /daemon      ammonite-linkd, a workspace member with no GTK dependency,
                 reusing the existing library
    /extension   GNOME Shell 50 extension
    /helper      privileged power-button helper

## 3. Processes

| Process | Runs as | Responsibility |
|---|---|---|
| ammonite-link | user | The single UI and CLI. Talks to the daemon. |
| ammonite-linkd | user service | Discovery, pairing, clipboard history and sync, audio, tunnels, Lan Mouse control, RDP setup. |
| ammonite-link-powerkey | root, D-Bus activated | One-shot wait for a physical power-button press. |
| ammonite-link@webaugur.com | inside GNOME Shell | Clipboard access, history menu, notifications, remote workspaces. |
| lan-mouse | user | Upstream input sharing, a separate package, configured and driven by the daemon. |

The daemon is split into modules (hosts, clipboard, discovery, pairing, input,
audio, screen, transport, sync, search) behind one D-Bus API on the session bus.
D-Bus replaced the earlier local-socket plan: GJS and GTK use it natively, it
guarantees a single instance, and it carries binary clipboard data without
encoding. Structured results are JSON strings. The daemon runs as the systemd
user unit ammonite-linkd.service.

## 4. One entry per host

The host list in ~/.ssh/ammonite-hosts.json grows into the single trust store.
Each host has:

- Identity: stable host id, display name, addresses (LAN, SSH, later ZeroTier), MAC.
- SSH: user, port, pinned host key (stored in known_hosts under a stable
  HostKeyAlias), the identity file used, and whether full shell access is allowed
  (off by default).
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

On disk the file stays a JSON array. New optional fields on each entry are id,
aliases, addresses and link. link holds peer_id, sharing (input, clipboard,
audio, screen, remote_workspace), transport, ssh_shell_access,
lan_mouse_fingerprint, rdp_fingerprint and secret_ref. Unknown fields are
preserved. Hosts without a stored id get one derived from their endpoint.

## 5. Discovery

The daemon registers _ammonite-link._tcp through Avahi's D-Bus API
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

### Who can ask, and what is granted

Any machine on the local network can trigger a prompt on B. There is no arming
step. The daemon accepts pairing requests only from addresses on a directly
connected subnet of a physical or bridged LAN interface, not from VPN or routed
networks.

Acceptance grants sharing only, limited to the capabilities shown in the prompt.
The per-peer SSH key installed by default has "restrict" and a forced command
that reaches only the daemon's channels. SSH shell access cannot be requested in
a pairing prompt. It is a separate per-host opt-in made afterwards on the
machine that would grant it.

### Rate limiting and anti-spam

Because anyone on the LAN can ask and the prompt breaks through Do Not Disturb:

- One prompt at a time. Other requests are refused as busy and not queued.
- Per-peer cooldown, tracked by both source address and claimed identity:
  1 minute after a timeout or cancel, 10 minutes after a decline, doubling on
  repeats up to 24 hours.
- Global limit, since an attacker can change address and identity: at most 3
  prompts in 10 minutes and 10 per hour. After 3 declines or timeouts in a row
  from any sources, all prompts pause for 15 minutes.
- Requests over a limit are dropped silently and counted in the journal.
- Handshakes before a prompt are limited per source and overall, with a 5 second
  timeout and bounded message sizes.
- The notification offers "Block this device". The UI lists blocked devices and
  has a switch to stop receiving pairing requests.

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
- Every dedicated power-button device is grabbed before the prompt appears.
  Thumper, for example, has event0 (PNP0C0C) and event1 (LNXPWRBN). If any
  device cannot be opened or grabbed, the helper logs which device failed,
  releases the other devices and refuses that button confirmation without
  showing a power-button prompt; the press must never reach GNOME or logind.
  Machines with no power-button device use the PIN method.
- With several devices, the helper keeps all grabs for another 750 ms after
  release (and waits for another device that is still held, up to the release
  timeout), because firmware can report one physical press on more than one
  ACPI device.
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

Every incoming request uses all of these channels, whether the helper is in
desktop mode or headless mode:

1. A critical desktop notification (urgency 2). It appears over fullscreen
   windows and remains until the request is accepted, declined or times out.
   The GNOME extension also shows a non-interactive label above fullscreen
   windows. Failure to reach one channel is logged and does not stop the others.
2. The local text consoles: /dev/console, the active virtual terminal, and
   every virtual terminal waiting at a text login (agetty, getty or login).
   The active terminal is not written twice when /dev/console already prints
   to it.
3. wall, to every logged-in terminal.
4. The journal.

The one-time PIN is shown only on the local screen and local text consoles.
Both lines that contain it, including the PIN title, are removed from wall and
the journal. The comparison code used for power-button pairing may appear in
every channel.

The extension retries attaching to the daemon for up to 10 seconds, because the
daemon claims its D-Bus name before registering its objects.

### GDM login screen and locked sessions

When nobody is logged in, the root helper asks logind over D-Bus for the active
session on seat0. If that session has class greeter, the helper resolves its
user through NSS (GDM can create greeter users dynamically) and starts a copy
of itself after dropping to that user's uid and gid with no supplementary
groups. The child connects to the greeter's session bus,
/run/user/<uid>/bus, and posts a critical notification through
org.freedesktop.Notifications. GNOME's gdm session mode enables notifications,
but not ordinary user extensions, so this needs no greeter extension and no
change to the static GDM banner. The prompt is passed over a pipe, never in
the command line. When the request ends, the helper closes the pipe and the
child removes the notification; the child also removes it after the timeout.
The helper's capability bounding set adds only CAP_SETUID and CAP_SETGID for
this drop in privileges.

When a logged-in session is locked, GNOME disables notification banners in the
unlock-dialog session mode. The Chain Link extension therefore stays enabled
in unlock-dialog mode and places the same read-only label in the screen shield,
above the lock screen. It removes the label when the request ends. Clipboard
changes made while locked are not recorded.

### Screen-only machines

A machine such as Thumper may have only a screen and a power button, with no
keyboard or mouse. Its prompt shows the code and the instruction to press the
power button. No click or key is required to accept. Decline and Block are
optional actions, and a timeout declines the request.

The user can decline or block from the initiating computer, or with
Chain Link's command line on either side:

    ammonite-link ctl decline [REQUEST]
    ammonite-link ctl block [REQUEST]
    ammonite-link ctl cancel [REQUEST]

Without a request id the command applies to the current pairing. Blocking adds
the other computer to the local block list of the computer where the command
runs. Declining on the initiating computer closes the prompt on the receiver.

### Completing or rolling back pairing

All certificate authority, sshd and authorized-principal operations go through
the root helper's com.webaugur.AmmoniteLink.SshCa1 interface. The helper checks
authorization without allowing a polkit dialog. Its unit keeps
ProtectSystem=strict and allows writes to /etc/ammonite-link and
/etc/ssh/sshd_config.d only.

If creating the CA, granting access, signing or installing a certificate, or
confirming storage fails, both sides report failure. Each side removes the SSH
access, certificates, known_hosts entries and SSH configuration created for
that attempt, deletes the pairing secret, and removes the new host entry or
restores the previous one. Rollback does not revoke the user's persistent SSH
key, so the user can retry. Both 0.5.2 computers exchange a final confirmation;
pairing with an older computer uses the previous end-of-pairing messages.

### Headless machines and missing buttons

- No graphical session: the same prompt channels are used, including the GDM
  login screen. There is no per-request arming and no setup. The
  receiving account is the primary user: uid 1000, which is the first installed
  user or the Live user, or else the lowest ordinary account.
  /etc/ammonite-link/headless.conf can name another account or "none". The
  prompt shows the account.
- No usable power-button device (some VMs): B shows a one-time PIN on its
  console or screen and the user types it on A. The PIN is used in a PAKE
  (SPAKE2 or CPace), with one attempt per request.

### First-boot identity

ammonite-link-keygen.service is a oneshot ordered after sshd-keygen.service and
before ssh.service, sshd.service, sshd@.service and user logins. Packaged drop-ins
for ssh.service and sshd@.service pull it in before sshd starts. It is not ordered
against ssh.socket, which starts before basic.target; Ubuntu's socket activates
ssh.service on a connection, and that service waits for key generation. Changes
to sshd configuration reload the SSH server only when it is active. When
/var/lib/ammonite-link/fingerprint is missing it generates an identity in that
root-only directory. ammonite-link-provision.service then moves it into the
primary account's ~/.ssh/ammonite-link, writing as that user, and deletes the
staged private key. An identity the account already has is kept. If no account
exists yet, the handover happens on a later boot. On every install the same
service enables lingering once for that account, and ammonite-linkd.service
starts its daemon at boot (see section 18).

The identity is separate from the SSH host key rather than derived from it. The
unprivileged daemon must hold its private key, and giving a user process access
to root's SSH host key, or reusing one key across protocols, would weaken both.
Identities are also per user. The two are bound at pairing, when each side sends
its SSH host key inside the authenticated channel.

Nothing is generated when the package is installed in a chroot, so images
contain no identity. Installing on a booted system starts these units. To regenerate, or before cloning an already booted machine:

    rm -rf /var/lib/ammonite-link            # as root
    rm ~/.ssh/ammonite-link/identity         # as the primary user

then reboot. Peers paired with the old identity must be unpaired and paired
again.

### Security edge cases

- Someone presses the button to suspend just as an unsolicited request arrives.
  Ignore presses in the first 2 seconds and apply the limits above.
- Remote management (IPMI, AMT, hypervisor ACPI power events, uinput) can fake
  a press. Reject virtual devices under /devices/virtual. Firmware-level
  injection cannot be told apart.
- A locked screen: the primary account may receive pairing requests while its
  own session is locked and accept with the physical power button or a PIN, as
  on the GDM login screen. Other accounts are refused.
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
- History: 200 entries, 100 MiB and 30 days by default, pinned entries exempt.
  Clear removes unpinned entries. Stored
  unencrypted with 0600 files in a 0700 directory under
  $XDG_DATA_HOME/ammonite-link/clipboard.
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
keys established at pairing. The daemon listens for pairing requests while
receiving them is enabled (the default on installed systems and the Live
image). With receiving off and no paired host, it listens on nothing.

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
daemon. Granting a normal shell is a separate per-host toggle, off by default.

## 13. Migration from ammonite-ssh-config

Data: keys, known_hosts, authorized_keys, backups, "# ammonite-mac" comments and
wake-hosts.json stay where they are. New Host fields are optional with
defaults. The first write keeps a copy of the old hosts file. 0.3.0 drops
unknown fields when it rewrites the file, so the two versions must not be
installed together.

Packaging, in one release:

    Package: ammonite-link
    Provides: ammonite-ssh-config (= VERSION)
    Breaks: ammonite-ssh-config (<< VERSION)
    Replaces: ammonite-ssh-config (<< VERSION)

plus a transitional ammonite-ssh-config package depending on ammonite-link,
which is what makes apt upgrade pull in the new name. ammonite-desktop then
depends on ammonite-link. A compatibility symlink /usr/bin/ammonite-ssh-config
and the --page option are kept for one cycle. The code stays in
webaugur/ammonite-ssh-config for now. The empty webaugur/ammonite-link
repository is reserved for a later move.

Epic #68 is closed and its open milestones moved under #80:

- #89, sync of keys and host configuration, including changed host keys after a
  reinstall. Pairing secrets and restricted per-peer keys are excluded, and
  sync must not spread pairing trust to other machines. Generated Host entries
  go in a managed include file and keep the "# ammonite-mac" comments that the
  Power menu Wake submenu reads.
- #90, ZeroTier: alternate addresses per host, usable by the SSH transport.
  This stays last.

## 14. Packaging and rollout

There is one package, ammonite-link, containing the UI, CLI, daemon, helper
and extension. It depends on lan-mouse, openssh-client, avahi-daemon and
pipewire-bin, and recommends freerdp3-sdl and gnome-remote-desktop.
ammonite-desktop depends on it and enables the extension by default. The
separate lan-mouse dependency added in #79 can stay or be dropped then.

The Live image gets it through ammonite-desktop with no injected files. No keys
are baked in. Discovery and pairing are on by default there through the package
default, with no Live-specific change.

No Ammonite package ships CopyQ. Tower5810 has a manual install (13.0.0), and
IndianaDell's bin/fix-indianadell.sh and bin/fix-desktop-integration.sh recreate
its autostart entry; bin/copyq.service also exists. Once the clipboard ships,
those scripts stop creating the autostart entry and disable it, copyq.service is
retired, and CopyQ is removed by hand. Its history is kept until David says
otherwise.

Order of work:

1. Unified host store, daemon skeleton and local clipboard (#81)
2. Discovery, pairing and the combined UI (#82)
3. Audio (#83)
4. Screen (#84)
5. Remote workspace (#85)
6. SSH transport (#86). The stream abstraction it needs is part of step 1.
7. Rename, migration, desktop and Live image (#87)
8. Key and config sync (#89), then ZeroTier (#90)

Host search (#91) runs alongside: the export is part of step 1 and doclog's
side follows when doclog is packaged.

## 15. Host search through doclog

### Current doclog provider (read-only survey, 2026-12-29)

- Provider: org.local.DoclogSearchProvider, object /org/local/DoclogSearchProvider,
  interface org.gnome.Shell.SearchProvider2, D-Bus activated, exits after 10 idle
  minutes. The .ini is in ~/.local/share/flatpak/exports/share/gnome-shell/search-providers
  because GNOME Shell scans only XDG_DATA_DIRS.
- Index: ~/.cache/doclog-search/fts.db, an SQLite FTS5 sidecar (tables hot, dirs,
  files) built read-only from ~/Documents/.doclog/doclog.db.
- Reindex: doclog-search-reindex.path watches doclog.db and its WAL and starts
  doclog-search-reindex.service.
- No plugin or extra-source mechanism. Every result is a path under ~/Documents
  and activation runs xdg-open. The source directory is not a git repository.
- SearchProvider2 itself has no secondary actions per result.

### Interface: host search export, version 1

doclog will ship as an Ammonite package replacing Ubuntu's search daemons.
Chain Link therefore has no search provider of its own. ammonite-linkd writes
one file and doclog's provider reads it. Neither side links against the other,
and doclog never reads ~/.ssh.

Path: $XDG_DATA_HOME/ammonite-link/search-hosts.json
(default ~/.local/share/ammonite-link/search-hosts.json). File 0600, directory 0700.

    {
      "format": "ammonite-link-search",
      "version": 1,
      "source": "ammonite-link",
      "records": [
        {
          "id": "3f2a...",
          "type": "host",
          "name": "Thumper",
          "description": "user@10.0.0.30:22 · Paired",
          "hostname": "thumper.local",
          "addresses": ["10.0.0.30"],
          "aliases": ["thumper"],
          "keywords": ["Thumper", "thumper.local", "10.0.0.30", "thumper"],
          "paired": true,
          "icon": "network-server-symbolic",
          "activate": ["ammonite-link", "--host", "3f2a..."]
        }
      ]
    }

Producer (ammonite-linkd):

- One record per saved or paired host and per concrete Host in ~/.ssh/config.
  Hosts that were only discovered are not exported.
- The file is replaced atomically (temporary file in the same directory, then
  rename) at daemon start and within about a second of a change in ~/.ssh.
  Unchanged content is not rewritten. The file stays after the daemon exits.
- hostname is the first non-IP address, or "" if there is none. keywords holds
  every searchable string, deduplicated. No keys, fingerprints or secrets.
- id is stable and matches [a-z0-9-]+.

Consumer (doclog, to be implemented there):

- Read the file directly and reload when its inode, mtime or size changes. A few
  dozen records need no FTS table and no reindex run.
- Ignore the file if format differs or version is greater than 1. Ignore unknown
  fields and unknown record types. A missing or invalid file means no hosts.
- Match case-insensitively: every search term must occur in some keyword. Keep
  dots in IP addresses so "10.0.0.3" works.
- Show host matches ahead of document matches, using name, description and icon.
- On activation run the activate argv directly, without a shell. Accept it only
  if argv[0] is "ammonite-link" (or /usr/bin/ammonite-link).
- SearchProvider2 has no per-result secondary actions. If doclog later offers
  them, an optional "actions" list can be added without a version bump.

Packaging: ammonite-link recommends ammonite-doclog (#92) and installs the
source manifest from doclog's design (#97) at
/usr/share/doclog/sources.d/ammonite-link.toml:

    name = "ammonite-link"
    data = "$XDG_DATA_HOME/ammonite-link/search-hosts.json"
    format = "ammonite-link-search"
    max_version = 1
    types = ["host"]
    activate = ["ammonite-link", "/usr/bin/ammonite-link"]
    placement = "before-files"

Chain Link works without doclog.

## 16. Implementation notes for #82

- Identity: a per-user X25519 key. The id is the first 128 bits of its
  fingerprint. The handshake mixes ephemeral and static Diffie-Hellman results
  and derives keys with HKDF-SHA256 over the transcript. Traffic uses
  AES-256-GCM. The PIN fallback uses SPAKE2.
- Default TCP port 47820 (IPv4). Another port is chosen if it is taken.
- Local API: com.webaugur.AmmoniteLink.Link1.Call(op, json) with signals
  Changed, Prompt and PromptDone. There is no accept operation.
- Helper: Probe, WaitForPress, HoldPinPrompt and Cancel. The helper writes the
  headless prompt to /dev/console, wall and the journal. A PIN goes only to
  /dev/console. The same ammonite-linkd.service runs with or without a desktop.
- Secrets: 0600 files in ~/.ssh/ammonite-link (0700). libsecret is not a
  dependency and headless machines have no unlocked keyring.
- The restricted key runs /usr/bin/ammonite-linkd --ssh-relay PEER, which
  reaches only that peer's authenticated channel. The SSH client side is #86.
- The authenticated channel carries one request per connection (ping, clip, input, focus).
- Input and clipboard sharing are implemented. Audio, screen, workspace and
  transport selection are shown disabled. RDP material is carried by the
  protocol but not produced yet.

## 17. Input implementation (#82)

- The computer that starts pairing controls the other. The controlled side
  authorizes the controller's Lan Mouse fingerprint; the controller adds a
  client on the right edge, or the first free one. The edge is set per host.
- After pairing, and whenever it changes, both sides exchange their Lan Mouse
  fingerprint, port and toggle over the authenticated channel ("input").
  Entries exist only while both toggles are on.
- ammonite-linkd starts ammonite-link-input.service while input is in use and
  stops it afterwards, unless the user had started Lan Mouse. It edits over IPC
  while Lan Mouse runs and edits config.toml while it is stopped.
- Managed entries are tagged by their hook command or an "ammonite-link:"
  description, because Lan Mouse drops unknown fields when it saves.
- Hooks run "ammonite-link ctl hook enter|leave HOST". Lan Mouse has hooks only
  on the controller, so focus is forwarded to the peer ("focus"). Status shows
  active_input and the InputFocus signal fires. The clipboard follows on entry
  and return.

## 18. Headless by default (#105)

David, 2026-12-29: assume headless, enable Link by default, accept any request
verified by the power button, and inject input through the kernel.

- ammonite-linkd.service is wanted by default.target and no longer tied to
  graphical-session.target. The primary account lingers on every install.
  Other accounts start it when their desktop starts.
- A power-button press accepts the request with no further confirmation.
  Sharing only by default, SSH shell opt-in and rate limits are unchanged.
- Input is offered whenever Lan Mouse is installed. lan-mouse 0.12.0-2 injects
  through /dev/uinput using a broker (lan-mouse-uinput.socket) that runs as its
  own system account and serves only the primary account. No user gets raw
  access to /dev/uinput.
- ammonite-link-input.service runs Lan Mouse in "receive" mode, with capture
  and its portal prompt off, unless this computer controls another from a
  desktop. The daemon restarts it when that changes. The uinput pointer is
  absolute and returns control when pushed back through its entry edge.
- If a peer refuses input, Lan Mouse deactivates the client and runs the
  "refused" hook. Six visits shorter than 0.4 s within 5 s count the same. The
  daemon removes the client for a minute, shows the reason in input_error and
  sends a notification. Toggling input, changing the edge or new input details
  from the peer retry at once.


## 19. Short-lived SSH certificates (0.5.0)

Per-machine SSH Certificate Authorities eliminate SSH passwords and TOFU prompts while allowing day-to-day connections over VPN:

- **CA keys:** Each machine generates root-owned ed25519 user and host CAs in `/etc/ammonite-link/ca/{user_ca,host_ca}` at first boot (`ammonite-link-keygen.service`) or lazily on first use in the privileged helper (`com.webaugur.AmmoniteLink.SshCa1` on `ammonite-link-powerkey`, restricted to the primary account via polkit / `headless.conf`).
- **Pairing stays LAN-only:** `First::Pair` accepts connections only from local networks (RFC1918, IPv6 ULA `fc00::/7`, link-local `fe80::/10`, on-link subnets, plus optional `lan_subnets=` in `/etc/ammonite-link/headless.conf`). Power-button acceptance grants mutual SSH shell access by default (reducible to sharing-only per host) and auto-generates `~/.ssh/id_ed25519` if missing.
- **Bootstrap & day-to-day certs:** On power-button acceptance, each side mints a 5-minute bootstrap cert pinned with `-O source-address=<peer LAN IP>` and a 24-hour normal user cert with principal `<peer_id>`. Normal certs carry **no** `source-address` by default so peers can connect over VPN; an optional per-host toggle (`ssh_restrict_ip`, CLI `ammonite-link ctl ssh-restrict HOST on|off`) adds `-O source-address=<peer IPs>` on renewal.
- **No plain authorized_keys:** `sshd_config.d/50-ammonite-link.conf` configures `TrustedUserCAKeys`, `AuthorizedPrincipalsFile /etc/ammonite-link/ssh/principals/%u`, `RevokedKeys /etc/ammonite-link/ssh/revoked_keys`, and `HostCertificate`. Each side adds a scoped `@cert-authority` line in `~/.ssh/known_hosts` and a managed `Host` block in `~/.ssh/config`.
- **Renewal & revocation:** `First::Open` accepts authenticated connections from any IP (including VPN). A background task renews user and host certs before expiry. Unpairing or revoking removes the principal and adds the peer's public key to the KRL (`RevokedKeys`) so unexpired certs fail immediately.
- **Password hardening:** After a passwordless cert login to a linked peer is verified (`ssh -o BatchMode=yes`), the helper installs `/etc/ssh/sshd_config.d/60-ammonite-link-nopass.conf` (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`), validated with `sshd -t` before `systemctl reload ssh`. Recovery: local console or `ammonite-link ctl ssh-passwords on`.

## Chain Link top-panel menu

The GNOME Shell extension adds a **Chain Link** menu to the top panel, with an item that opens the Chain Link app. It replaces the earlier Wake submenu. The list contains every host shown by `ammonite-link ctl hosts` and every computer discovered through Avahi as `_ammonite-link._tcp`. Entries are combined only when they share a Link identity or a recorded SSH host key (including hashed known_hosts entries), never merely because their names or IP addresses match. Each row says whether the computer is paired. The list refreshes when the menu opens and otherwise stays still.

Wake runs the existing background Wake-on-LAN retries and works for an unpaired computer when its MAC address is known. **Pair** starts the normal pairing process for an unpaired discovered computer.

Power down requires local confirmation and reports the result as a desktop notification. It is never offered for the local computer. It is enabled only for a paired computer with a current Link SSH user certificate. The daemon connects using that certificate with `BatchMode=yes`, public-key authentication only, and strict host-key checking. It requests `/usr/bin/ammonite-linkd --remote-poweroff <local-link-id>`. A restricted peer's existing forced relay recognizes only this exact additional request and uses the peer identity fixed by sshd; other relay traffic is unchanged.

On the receiving computer, the remote command calls `PowerOff` on the root helper `ammonite-link-powerkey`. The helper identifies the calling user from D-Bus and requires that user's root-owned principals file to list the peer. Unpairing removes that entry and therefore revokes this permission. The helper then runs only `/usr/bin/systemctl --no-ask-password --no-block poweroff` after a short delay so that the acknowledgement can return. No unrestricted sudo permission or broad polkit rule is added, and existing pairings need no migration after both computers are upgraded. The helper's test mode records the request without powering off.

Power-button pairing prompts use the `chain-link-power-prompt` CSS class, which draws a 3px red (#e01b24) border around that notification, its notification-list entry, the persistent overlay (also shown on the lock screen), and the app's pairing dialog. Other notifications are unchanged. The GDM greeter receives a standard freedesktop notification, and the extension is not enabled in the greeter, so that greeter notification cannot be given this border.

## Terminal profiles (Ptyxis)

The user daemon maintains one Ptyxis profile for each paired machine that has a managed SSH config block and a Chain Link SSH user certificate. The profile is labeled with 🔗, a space, and the machine name, for example **🔗 Thumper**, and runs `waypipe --no-gpu --ssh-bin /usr/lib/ammonite-link/waypipe-session ssh ammonite-link-<peer-id>`, which opens an interactive login shell through that machine's managed SSH entry and forwards Wayland windows. When forwarding is disabled, the profile runs `ssh ammonite-link-<peer-id>`. Enabling, disabling, pairing and removing hosts are reflected within about three seconds.

Ptyxis stores profile identifiers in `org.gnome.Ptyxis` `profile-uuids`; each profile uses the relocatable `org.gnome.Ptyxis.Profile` schema at `/org/gnome/Ptyxis/Profiles/<uuid>/`. Chain Link records the identifiers it owns in `~/.local/share/ammonite-link/ptyxis-profiles.json` (under `XDG_DATA_HOME`). It appends new identifiers and changes or removes only recorded ones. User profiles keep their relative order, and `default-profile-uuid` is never written. New profiles initially copy appearance settings from the default profile. Chain Link waits until Ptyxis has created its first local profile before adding remote profiles, so a remote machine does not become the default.

Ptyxis container providers are internal implementations for the local session and containers such as Podman; profiles are the external interface for adding entries to the new-tab menu. Ptyxis watches `profile-uuids` and updates its profile list without restarting.

The integration is enabled by default. `ammonite-link ctl ptyxis off` disables it and removes only Chain Link's profiles; `ammonite-link ctl ptyxis on` enables it again, and `ammonite-link ctl ptyxis` shows the current setting. If Ptyxis or its schemas are not installed, the daemon skips the integration.

## Automatic Wayland window forwarding (0.5.6, #128)

ammonite-link depends on waypipe, so both ends of a connection between upgraded Chain Link machines have it. The Ubuntu 26.04 package is waypipe 0.11.0-1build1 from universe. waypipe(1) documents that "one can run waypipe ssh without a command (and thereby open a login shell)".

The package installs an SSH wrapper at `/usr/lib/ammonite-link/bin/ssh`. `/etc/profile.d/ammonite-link-waypipe.sh` puts that directory first in PATH for login shells, `/usr/lib/environment.d/80-ammonite-link-waypipe.conf` does the same for systemd user sessions, and a fish vendor configuration covers fish. `/usr/bin/ssh` is not replaced.

An interactive invocation of the form `ssh <alias>`, optionally with `-t` or `--`, is forwarded, and so is `ssh <alias> <command...>` with the same optional `-t` or `--` (0.5.7). A remote command whose first word starts with `-`, or that is a git, rsync, scp or sftp protocol command, is left to ordinary SSH. Both standard input and standard output must be terminals, and the local session must have a Wayland display. The alias must exactly match an alias in a complete managed SSH block, the saved host must still be paired with SSH shell access, and its Chain Link user certificate must exist. The wrapper runs `ssh -G` without connecting. If the effective configuration differs from the managed destination, or specifies ProxyJump, ProxyCommand, BatchMode, a remote command, X11 forwarding, custom port forwards or no terminal, it uses ordinary SSH.

All other invocations execute `/usr/bin/ssh` with the original arguments. This includes unpaired and SSH-only hosts, scp, sftp, rsync, git, `-T`, BatchMode, jump hosts and redirected input. When standard input or output is not a terminal, the wrapper runs `/usr/bin/ssh` directly without starting the adapter. waypipe is always given an absolute SSH executable by the wrapper, which prevents recursive calls.

Both the wrapper and the Terminal profiles use the same adapter. Terminal profiles name the adapter by absolute path, so they work immediately after the daemon restarts, even if the desktop session has not yet picked up the new PATH.

The adapter sends a small POSIX shell program over the same SSH connection, so it also works when the remote machine has waypipe but an older Chain Link version. If waypipe is missing remotely, that program prints one line and starts the user's ordinary login shell. If waypipe is missing locally, the wrapper prints one line and starts ordinary SSH.

### Remote commands (0.5.7)

For `ssh <alias> <command...>`, waypipe runs the remote command directly instead of a login shell, and its generated ssh invocation has no `-t` and no `--login-shell`. The adapter recognizes that form too. It wraps the command in a small shell program that starts `waypipe --no-gpu ... server` around a shell running the command inside `dbus-run-session`, so the command sees the forwarded WAYLAND_DISPLAY and a private session bus, and DISPLAY is cleared. The command is passed as one shell string, as ssh itself does, so quoting behaves like ordinary ssh. If waypipe is missing remotely, the program prints one line and runs the command with the user's shell. The same wrapping applies when the user runs `waypipe ssh <alias> <command...>` and `ssh` resolves to the wrapper. The rewrite happens only for paired hosts.

### GPU buffers and --no-gpu

On Thumper, `waypipe ssh thumper gnome-text-editor` failed with GTK "Failed to open display". A GTK4 probe that calls `gtk_init_check()` and exits without creating a window reproduced it. The remote waypipe server on Thumper chose the NVIDIA TITAN Xp render node (`/dev/dri/renderD129`) and crashed with SIGSEGV inside `libnvidia-eglcore.so.580.196.11` while `vkDestroyInstance` unloaded the NVIDIA EGL driver, as soon as GTK bound `zwp_linux_dmabuf_v1`. The crash closed the forwarded display. `waypipe --no-gpu` and `waypipe --remote-node /dev/dri/renderD128` (the AMD render node) both let GTK open the display. Chain Link therefore starts waypipe with `--no-gpu` for the wrapper, the Terminal profiles and the remote server programs, which keeps forwarded clients on shared memory. The cost is more copying for large or animated windows.

### Single-instance applications and private D-Bus

GNOME applications commonly register on the session D-Bus. If the application is already running in the remote user's desktop, a second launch activates that instance and opens its window on the remote screen. The forwarded login shell therefore starts inside `dbus-run-session`, after waypipe has set WAYLAND_DISPLAY. D-Bus services activated on the private bus inherit the forwarded display. The forwarded shell also clears DISPLAY and sets XDG_SESSION_TYPE=wayland so applications choose the forwarded Wayland display instead of the remote X server. The private bus ends when the forwarded shell exits. If dbus-run-session is unavailable, the login shell still starts with the forwarded display.

Tradeoffs: the forwarded applications do not share the remote desktop's running applications, notifications, unlocked keyring, portals or other session services. Some of those services start again on the private bus, and some features, such as access to secrets already unlocked in the remote desktop session, may be unavailable or prompt again. Applications launched in the same forwarded shell still share that shell's private bus. This is not a security sandbox: the applications run as the same remote user and retain access to that user's files and system bus. Applications that use their own socket, launch through systemd user services, or explicitly reconnect to the remote session bus can still open on the remote screen. X11-only applications are not forwarded. Background applications close when the forwarded session ends.

When a forwarded or fallback session ends through waypipe, waypipe returns exit status 0 rather than the remote shell's exit status. Ordinary SSH connections retain their original exit status.

The feature is enabled by default. `ammonite-link ctl waypipe off` creates `~/.local/share/ammonite-link/waypipe-disabled` (under XDG_DATA_HOME) and changes Chain Link's Terminal profiles back to ordinary SSH; `ammonite-link ctl waypipe on` removes it and restores forwarding. The change applies to new connections. For one connection, run `/usr/bin/ssh <alias>` or `AMMONITE_LINK_WAYPIPE=0 ssh <alias>`.

## 20. Input capture prompts and Lan Mouse lifetime (0.5.8)

- GNOME 50's xdg-desktop-portal reports InputCapture interface version 1. Restore tokens and persist_mode belong to version 2 (CreateSession2 and Start), so the "Allow Remote Input Capturing" grant cannot be remembered. GNOME asks again for every new capture session. The goal is therefore one capture session per login.
- Each new Lan Mouse process, and each removal and re-addition of the controlled client, creates a new portal capture session. In 0.5.7 the daemon stopped Lan Mouse when it had not opened its socket within 8 seconds (at login on Tower it took longer), started it in "receive" mode before graphical-session.target and restarted it in "control" mode once the desktop was up, and removed a client for a minute when its peer refused input or the edge bounced, adding it back afterwards. Each of these produced another prompt.
- Now the daemon waits up to 60 seconds for Lan Mouse and never stops a unit that is still active and starting. While this computer controls another and the desktop session is not up yet, it does not start Lan Mouse, so the first start is already in control mode. A refusing or bouncing peer's client stays configured but is deactivated, and is activated again after the retry minute.
- Managed Lan Mouse clients and authorized-key descriptions are tagged with the paired machine's Chain Link peer id instead of the local host record id. Hooks accept either id, so older configs keep working until the daemon rewrites them.
- lan-mouse 0.12.0-3 reports a visit (enter hook) only after the peer acknowledges it, and ignores edge crossings for one second after a visit failed because the peer was not connected. Before, an unreachable peer made Lan Mouse enter and leave many times per second while the pointer rested on the edge.

## 21. Quiet forwarded sessions (0.5.8)

- The forwarded login shell and remote command run under dbus-run-session with `--dbus-daemon=/usr/lib/ammonite-link/dbus-daemon-quiet`. That wrapper appends the private dbus-daemon's stderr, and the stderr of the services it activates, to `$XDG_RUNTIME_DIR/ammonite-link/waypipe-<pid>.log` (or a private directory under TMPDIR). Logs older than a day are removed. The forwarded application's own stderr stays on the terminal.
- The forwarded session sets GTK_A11Y=none, GIO_USE_VFS=local (no gvfs, FUSE mounts, online accounts or volume monitors) and EGL_LOG_LEVEL=fatal (hides Mesa's "failed to get driver name for fd -1", which is expected with --no-gpu).

## 22. SSH folder sharing (0.5.9)

David asked on 2027-01-02: "add ssh file sharing when we pair. share the Documents folder or a Public folder or both."

- **Setting.** Each machine stores, for each paired peer, which of its own folders it offers that peer: `public`, `documents`, `both` or `none`. The default is `public`. It is stored in the host record's Link data (`share_offer`). The choice can be made in the pairing dialog of the Chain Link app ("Folders to share with it", default Public) on the machine that starts pairing, later in that host's settings page, or with `ammonite-link ctl share HOST public|documents|both|none`. `ammonite-link ctl share HOST` prints the local offer and what the peer offers. The machine that receives the pairing request accepts with its power button and never needs to click anything; it offers Public unless someone changes it later.
- **Folders.** Public is the XDG public share directory (`XDG_PUBLICSHARE_DIR` in `~/.config/user-dirs.dirs`, otherwise `~/Public`) and Documents is `XDG_DOCUMENTS_DIR` (otherwise `~/Documents`). The daemon reads `user-dirs.dirs` itself, the same way `xdg-user-dir` does, because xdg-user-dirs is not installed everywhere (it is missing on Thumper). The daemon creates the Public folder when it is missing, at startup and when Public is offered.
- **Sync.** The daemons exchange a new `share` request over the authenticated Link channel. The request carries the sender's offer and its two folder paths, and the reply carries the responder's. Each side stores what the peer offers (`share_peer_offer`, `share_peer_public`, `share_peer_documents`). The exchange runs at startup, every 30 seconds, and immediately after a local change, so a change reaches the other side within about 30 seconds, or at once if the changing side can reach it. A peer running an older Chain Link answers `unsupported`; nothing is stored and no bookmark appears for it.
- **Bookmarks.** On the accessing machine the daemon keeps one line per offered folder in `~/.config/gtk-3.0/bookmarks`, for example `sftp://ammonite-link-<peer>/home/user/Public 🔗 Thumper Public` and `sftp://ammonite-link-<peer>/home/user/Documents 🔗 Thumper Documents`. Ammonite Shell (the Nautilus 50 fork) reads and monitors exactly this file (`nautilus_bookmark_list_get_file`), and so do Nautilus and the GTK 3 file chooser. The URI uses the dedicated managed alias `ammonite-link-<peer>` from the managed SSH config block, and the remote path reported by the peer, percent-encoded. The owned URIs are recorded in `~/.local/share/ammonite-link/share-bookmarks.json`, like the owned Ptyxis profiles. Only lines whose URI is recorded there are relabeled or removed; every other line is kept byte for byte. If the user already bookmarked the same URI, Chain Link leaves that line alone and does not adopt it. Entries are removed when the peer offers `none`, when the offer no longer includes that folder, and when this machine unpairs. Unpairing is local, so the other machine removes its entries when it is unpaired there too. The file is replaced atomically and keeps its permissions; the file managers reload it through their file monitor.
- **Transport.** GVfs's sftp backend runs `ssh ... -s <host> sftp` through PATH and uses the user's `~/.ssh/config`, so the managed alias supplies the user, identity and Chain Link certificate. Verified in sandbox-gui with a copy of Tower's SSH config: `gio mount sftp://ammonite-link-<thumper>/` succeeded and listed Thumper's home directory without a password. GVfs has no terminal, and the Chain Link SSH wrapper runs `/usr/bin/ssh` directly when standard input or output is not a terminal, so the wrapper cannot start waypipe for SFTP. In the sandbox, PATH did not include the wrapper at all.
- **Access control.** The share choice controls what is offered in the user interface, not a security boundary. The 24-hour user certificate that pairing installs allows a full shell as the same user, so a paired machine can already read and write every file that user can, whatever the share setting says. A separate share-only principal, restricted to `internal-sftp` with `ChrootDirectory`, would only matter for peers whose shell access is turned off, and needs root-owned chroot directories and sshd Match blocks; it is left as a follow-up.


## 23. PipeWire audio sharing (0.5.10)

David asked on 2027-01-02 to build PipeWire audio linking (webaugur/ammonite#83).

- **Setting.** Audio is a local choice for each paired peer, off by default, stored as `audio_link` in the host record's Link data. Turn it on with `ammonite-link ctl audio HOST on|off` or `ammonite-link ctl set HOST audio on|off`, or with the Audio switch on the computer's page in Chain Link. `ammonite-link ctl audio HOST` reports `off`, `connecting` or `connected`, the last error, the forwarded socket and the latency. Each side decides for itself, so sound flows both ways when both sides turn it on. No pairing grant is needed.
- **Transport.** The daemon opens `ssh -N -L $XDG_RUNTIME_DIR/ammonite-link/audio-<peer>.sock:<peer runtime>/pulse/native ammonite-link-<peer>` with the Chain Link certificate (BatchMode, no control socket, ExitOnForwardFailure, ServerAliveInterval 15). It first asks the peer for its runtime directory with a short SSH command and accepts only a plain absolute path. The local socket is mode 0600.
- **Devices.** A small `pipewire -c` client loads `libpipewire-module-pulse-tunnel` twice from a generated config in the runtime directory: a sink `ammonite_link.<peer>.speakers` described as "🔗 <Peer> Speakers" and a source described as "🔗 <Peer> Microphone", stereo, 100 ms tunnel latency, reconnecting to the pulse server every 2 s. Nothing is written to the PipeWire configuration. Both tunnels carry `priority.session = 0`, so WirePlumber does not choose them as the default sink or source (pipewire-props(7): priority.session is "the priority for selecting this node as the default source or sink").
- **Local PipeWire only.** The tunnel client is started with `XDG_RUNTIME_DIR` and `PIPEWIRE_RUNTIME_DIR` set to this daemon's runtime directory, and with `PIPEWIRE_REMOTE`, `PULSE_SERVER` and `PULSE_RUNTIME_PATH` removed, so it always attaches to this machine's own PipeWire.
- **Lifetime.** A thread checks every 2 s. It reconnects with backoff (4 s up to 60 s) when the SSH connection or the tunnel client exits, and tears everything down when audio is turned off or the peer is unpaired. Child processes get PR_SET_PDEATHSIG so they do not outlive the daemon.
- **Requirements.** The peer needs pipewire-pulse listening on `$XDG_RUNTIME_DIR/pulse/native`, which is the default on the GNOME desktop.

## 24. Clipboard sharing and the shell extension (0.5.11)

David reported on 2027-01-02 that screenshots and text copied on Thumper did not appear on Tower5810's clipboard (webaugur/ammonite#140).

- **Path.** The GNOME Shell extension ammonite-link@webaugur.com watches the clipboard through St.Clipboard and reports copies to the daemon (Clipboard1.Add). The daemon sends them to every paired peer whose clipboard sharing is on and granted, over the authenticated Link channel. A received clip is stored in history and the daemon emits Clipboard1.Received; the extension reads it with Get and sets the clipboard.
- **Cause.** The transfer worked: Thumper's screenshot and texts were in Tower5810's clipboard history. On Tower5810 the extension was installed but not enabled (missing from the user's enabled-extensions, while the system dconf default includes it). Without it nothing applies received clips and nothing captures local copies. Mutter does not offer the data-control protocol, so a background daemon cannot do this itself, and Lan Mouse 0.12 has no clipboard support.
- **Fix.** Three seconds after start, on a desktop session and outside tests and the sandbox, ammonite-linkd checks org.gnome.shell enabled-extensions. If the extension is installed but not enabled, it calls org.gnome.Shell.Extensions EnableExtension once per user and records that in extension-enabled-once in its data directory, so a user who turns the extension off later is left alone and a message is logged instead.
- **Held clips.** A clip received while no extension is attached is kept as pending and its Received signal is sent when the extension attaches (AttachNotifier true).
- **Control.** ammonite-link ctl clipboard HOST [on|off] shows or sets the per-host clipboard toggle.
- **Limits.** Text up to 1 MiB, PNG or JPEG images up to 10 MiB.
