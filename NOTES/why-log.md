# Why log

- 2026-12-27 — Created the public webaugur/ammonite-ssh-config repository for milestone 1 of webaugur/ammonite#68. Used Rust, GTK4, and libadwaita, matching ammonite-chrome and the GNOME Human Interface Guidelines.
- 2026-12-27 — Used OpenSSH ssh-keygen with an SSH_ASKPASS callback over a private Unix socket so optional passphrases are not exposed in process arguments. Rotation keeps the original file name so existing ~/.ssh/config entries continue to work; the app never edits ~/.ssh/config. Rotated and removed keys are retained in ~/.ssh/ammonite-key-backups because recoverability is preferred on David's lab machines.
- 2026-12-27 — Corrected the authorized_keys test expectation: the fixture public key already included the comment "alice". The parser preserved that comment correctly.
