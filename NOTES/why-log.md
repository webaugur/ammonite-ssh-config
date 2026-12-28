# Why log

- 2026-12-27 — Created the public webaugur/ammonite-ssh-config repository for milestone 1 of webaugur/ammonite#68. Used Rust, GTK4, and libadwaita, matching ammonite-chrome and the GNOME Human Interface Guidelines.
- 2026-12-27 — Used OpenSSH ssh-keygen with an SSH_ASKPASS callback over a private Unix socket so optional passphrases are not exposed in process arguments. Rotation keeps the original file name so existing ~/.ssh/config entries continue to work; the app never edits ~/.ssh/config. Rotated and removed keys are retained in ~/.ssh/ammonite-key-backups because recoverability is preferred on David's lab machines.
- 2026-12-27 — Corrected the authorized_keys test expectation: the fixture public key already included the comment "alice". The parser preserved that comment correctly.

- 2026-12-27 — Published and verified ammonite-ssh-config 0.1.0-1 and ammonite-desktop 0.4.35-1 in APT gh-pages commit d24507214. All 135 previous .debs preserved (137 total). Live HTTP 200, SHA-256, and GPG checks passed. Five integration tests passed; isolated GUI test created a key and displayed both key lists. No local installation and no ISO rebuild.
