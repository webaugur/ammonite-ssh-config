# ammonite-ssh-config

SSH key manager for the Ammonite desktop, written in Rust with GTK4 and libadwaita.
It appears in the app grid as **SSH Keys**.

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
