# Chain Link

Chain Link is packaged as **ammonite-link**. It is the host-sharing app growing out of ammonite-ssh-config. See [docs/DESIGN.md](docs/DESIGN.md).

- `daemon/`: ammonite-linkd, a user daemon on the session bus (com.webaugur.AmmoniteLink.Daemon).
- `extension/`: GNOME Shell 50 clipboard history and the **Chain Link** top-panel menu. Super+Shift+V opens clipboard history. The Chain Link menu lists configured and discovered machines, lets you wake them or power down paired machines, and opens the app.
- History is stored in `~/.local/share/ammonite-link/clipboard`. The host search export for doclog is `~/.local/share/ammonite-link/search-hosts.json`.
- `ammonite-link --host ID` opens the Hosts page with that host selected.

- `helper/`: ammonite-link-powerkey, the D-Bus activated root helper that waits for a power-button press.
- To pair, open Hosts and choose Pair. Compare the six-digit code and press the other computer's power button within 30 seconds.
- `ammonite-link ctl` lists the command-line controls. Headless machines are ready after first boot; see `/etc/ammonite-link/headless.conf` and docs/DESIGN.md.
- Pairing secrets live in `~/.ssh/ammonite-link/` (0600 files).

## Audio sharing over SSH

Turn on audio for a paired machine with `ammonite-link ctl audio HOST on`, or with the Audio switch on that computer's page in Chain Link. This computer then shows two stereo devices, **🔗 Thumper Speakers** and **🔗 Thumper Microphone**, which play sound on and record from Thumper through a PipeWire pulse tunnel over the Chain Link certificate SSH connection. Audio is off by default, each computer decides for itself, the link reconnects on its own, and the devices disappear when audio is turned off or the machines are unpaired. The tunnel devices are never picked as the default sink or source. `ammonite-link ctl audio HOST` shows the state. See [docs/DESIGN.md](docs/DESIGN.md) section 23.

## Folder sharing over SSH

Paired machines share folders over SFTP with the Chain Link certificate. Each machine offers its Public folder by default; it can offer Documents, both, or nothing instead. Choose this in the pairing dialog, on the computer's page in Chain Link, or with `ammonite-link ctl share HOST public|documents|both|none`. The folders a paired machine offers appear in the file manager sidebar as bookmarks such as **🔗 Thumper Public**, stored in `~/.config/gtk-3.0/bookmarks`. Chain Link manages only the bookmark lines it created. The share choice controls what is shown, not access: the pairing certificate already allows a full SSH login as the same user. See [docs/DESIGN.md](docs/DESIGN.md) section 22.

## Wayland windows over SSH

From a local Wayland desktop, run `ssh thumper` or open the **🔗 Thumper** profile in Terminal (Ptyxis), where Thumper is a paired machine. Graphical Wayland applications started in that login shell, or named directly as in `ssh thumper gnome-text-editor` from a terminal, appear on the local screen through waypipe, which ammonite-link installs as a dependency on both machines. File transfers, git, scripts and unpaired hosts use ordinary SSH.

Chain Link runs waypipe with `--no-gpu`, because waypipe 0.11.0's remote server can crash in the NVIDIA EGL/Vulkan driver when a GTK application uses GPU buffers; applications then use shared memory instead. Forwarding is on by default. Use `ammonite-link ctl waypipe off` to disable it and `ammonite-link ctl waypipe on` to enable it. For a single ordinary connection, use `/usr/bin/ssh thumper`. After upgrading, log out and back in so desktop terminals pick up the SSH wrapper. See [docs/DESIGN.md](docs/DESIGN.md) for details and the private D-Bus session's tradeoffs.

## SSH key management

SSH key manager for the Ammonite desktop, written in Rust with GTK4 and libadwaita.
It appears in the app grid as **Chain Link**.

## Features

- Create Ed25519 keys (default), RSA 4096 keys, or ECDSA P-256 keys, with an optional passphrase.
- Import private or public keys from a file or pasted text. Existing key files are never overwritten.
- List key names, types, SHA-256 fingerprints, and comments, and copy public keys.
- Rotate a key while keeping the previous key in the backup folder. The replacement keeps the same file name. If the old key is in the local authorized_keys, the app offers to replace it.
- Remove keys after confirmation. Removed keys are also moved to the backup folder.
- List, add, and remove entries in the local user's authorized_keys, preserving comments, options, and unrecognized lines.

The app uses OpenSSH's ssh-keygen. Passphrases are passed to it through a private Unix socket.
It does not change ~/.ssh/config and does not contact remote hosts.
Remote synchronization and ZeroTier integration are planned for later milestones.

## Build and run

    ./build-deb.sh
    cargo test --locked --offline
    ammonite-ssh-config --ssh-dir /path/to/directory

Tests use temporary directories only. The default directory is ~/.ssh.

## Hosts

The Hosts tab automatically looks for SSH servers announced through Avahi.
**Scan Network** scans the local private LAN for SSH on port 22 only when clicked.
**Add Host** saves a host manually in `~/.ssh/ammonite-hosts.json`.
Hosts already defined in `~/.ssh/config` are also shown; that file is not changed.

Select hosts to distribute an existing key or to regenerate and distribute a key.
Regeneration installs and verifies the new key on every selected host before
retiring the old key. If any host fails, the old key remains active and the
replacement is kept under a separate name.

The package installs `/etc/avahi/services/ammonite-ssh.service`, which announces
SSH on port 22 through Avahi when avahi-daemon is installed.

## Clipboard sharing (0.5.11)

Clipboard sharing needs the Chain Link GNOME Shell extension on both computers. If it is installed but not enabled, ammonite-linkd enables it once; log out and back in if it does not start right away. ammonite-link ctl clipboard HOST [on|off] shows or changes clipboard sharing for one paired computer.

## Chain Link menu (0.5.12)

Chain Link is the first item in the power menu, above Settings. Each paired machine row has a terminal button (icon only) next to Wake that opens Ptyxis with that machine's 🔗 profile. A paired machine saved by its IP address is listed by its name.
