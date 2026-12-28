# Why log

- 2026-12-27 — Created the public webaugur/ammonite-ssh-config repository for milestone 1 of webaugur/ammonite#68. Used Rust, GTK4, and libadwaita, matching ammonite-chrome and the GNOME Human Interface Guidelines.
- 2026-12-27 — Used OpenSSH ssh-keygen with an SSH_ASKPASS callback over a private Unix socket so optional passphrases are not exposed in process arguments. Rotation keeps the original file name so existing ~/.ssh/config entries continue to work; the app never edits ~/.ssh/config. Rotated and removed keys are retained in ~/.ssh/ammonite-key-backups because recoverability is preferred on David's lab machines.
- 2026-12-27 — Corrected the authorized_keys test expectation: the fixture public key already included the comment "alice". The parser preserved that comment correctly.

- 2026-12-27 — Published and verified ammonite-ssh-config 0.1.0-1 and ammonite-desktop 0.4.35-1 in APT gh-pages commit d24507214. All 135 previous .debs preserved (137 total). Live HTTP 200, SHA-256, and GPG checks passed. Five integration tests passed; isolated GUI test created a key and displayed both key lists. No local installation and no ISO rebuild.
- 2026-12-27 — Added the Hosts tab for 0.2.0-1. David clarified that Avahi is the only automatic discovery; the LAN subnet scan runs only when the user clicks Scan Network, and hosts can also be added manually. OpenSSH on Ammonite did not advertise _ssh._tcp, so the package now ships an Avahi service file. Manual hosts are stored separately in ~/.ssh/ammonite-hosts.json to preserve ~/.ssh/config and the Wake submenu.
- 2026-12-27 — Redistributed rotation saves the replacement under a separate name and activates it only after every selected host verifies login with it. Connections are pinned to host keys checked against known_hosts; unknown or changed host keys require explicit user approval.
- 2026-12-27 — Limited host key retrieval to one key type per connection because default ssh-keyscan opens several unauthenticated connections and triggered OpenSSH PerSourcePenalties in the local sshd test.
- 2026-12-27 — Fixed removal of the previous remote key after rotation: use the activated key path, because the temporary replacement file no longer exists after activation.

- 2026-12-27 — Published and verified ammonite-ssh-config 0.2.0-1 (cebfa2a) and ammonite-desktop 0.4.36-1 (054786eed) in APT gh-pages commit ac6aafca8. All 137 previous .debs preserved (139 total). Live HTTP 200, SHA-256, and GPG checks passed. Eight integration tests passed, including distribution and rotation against a throwaway local sshd. Isolated GUI showed saved, SSH config, and Avahi hosts at 1366x768. No local installation and no ISO rebuild.

- 2026-12-28 — Fixed webaugur/ammonite-ssh-config#1 in 0.2.1-1: the Hosts checkbox callback held a mutable borrow of hosts_ui.selected while update_host_status borrowed it again, causing a RefCell panic and abort. Release the borrow before updating the status, and added a regression test.
