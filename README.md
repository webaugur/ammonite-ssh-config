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
