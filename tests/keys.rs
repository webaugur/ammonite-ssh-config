use ammonite_ssh_config::public_key;
use ammonite_ssh_config::store::{KeyType, Store};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn setup() -> (tempfile::TempDir, Store) {
    let t = tempfile::tempdir().unwrap();
    let s =
        Store::new(t.path().join("ssh")).with_askpass(env!("CARGO_BIN_EXE_ammonite-ssh-config"));
    (t, s)
}

fn mode(p: &std::path::Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn create_list_and_never_overwrite() {
    let (_t, s) = setup();
    assert!(s.list().unwrap().is_empty());
    let k = s
        .create("id_ed25519", KeyType::Ed25519, "lab key", "")
        .unwrap();
    assert_eq!(k.key_type, "ssh-ed25519");
    assert_eq!(k.comment, "lab key");
    assert!(k.fingerprint.starts_with("SHA256:"));
    assert!(!k.encrypted);
    assert_eq!(mode(s.dir()), 0o700);
    assert_eq!(mode(&s.dir().join("id_ed25519")), 0o600);

    let out = Command::new("/usr/bin/ssh-keygen")
        .args(["-lf"])
        .arg(s.dir().join("id_ed25519.pub"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains(&k.fingerprint));

    let before = fs::read(s.dir().join("id_ed25519")).unwrap();
    assert!(s.create("id_ed25519", KeyType::Ed25519, "", "").is_err());
    assert!(s
        .import("id_ed25519", k.public_key.as_ref().unwrap().as_bytes(), "")
        .is_err());
    assert!(before == fs::read(s.dir().join("id_ed25519")).unwrap());

    for bad in [
        "../escape",
        "config",
        "authorized_keys",
        "known_hosts",
        ".hidden",
        "a/b",
        "",
        "x.pub",
    ] {
        assert!(s.create(bad, KeyType::Ed25519, "", "").is_err(), "{bad}");
    }
    assert_eq!(s.list().unwrap().len(), 1);
}

#[test]
fn import_private_encrypted_and_public_keys() {
    let (t, s) = setup();
    let plain = s
        .create("plain", KeyType::Ed25519, "plain comment", "")
        .unwrap();
    let enc = s
        .create(
            "encrypted",
            KeyType::Ed25519,
            "encrypted comment",
            "test passphrase",
        )
        .unwrap();
    assert!(enc.encrypted);

    let private = fs::read(s.dir().join("plain")).unwrap();
    let imported = s.import("copy", &private, "").unwrap();
    assert_eq!(imported.fingerprint, plain.fingerprint);
    assert!(private == fs::read(s.dir().join("copy")).unwrap());

    let encrypted = fs::read(s.dir().join("encrypted")).unwrap();
    assert!(s.import("bad", &encrypted, "").is_err());
    assert!(s.import("bad", &encrypted, "wrong").is_err());
    assert!(!s.dir().join("bad").exists());
    let imported_enc = s
        .import("encrypted_copy", &encrypted, "test passphrase")
        .unwrap();
    assert_eq!(imported_enc.fingerprint, enc.fingerprint);
    assert!(encrypted == fs::read(s.dir().join("encrypted_copy")).unwrap());

    // Encrypted OpenSSH keys remain listable even without their .pub file.
    fs::remove_file(s.dir().join("encrypted.pub")).unwrap();
    assert_eq!(s.get("encrypted").unwrap().fingerprint, enc.fingerprint);

    let public = s
        .import(
            "public_only",
            plain.public_key.as_ref().unwrap().as_bytes(),
            "",
        )
        .unwrap();
    assert!(!public.has_private);
    assert_eq!(public.fingerprint, plain.fingerprint);

    let pem = t.path().join("legacy");
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "pem pass", "-f"])
        .arg(&pem)
        .status()
        .unwrap()
        .success());
    let legacy = s
        .import("legacy", &fs::read(&pem).unwrap(), "pem pass")
        .unwrap();
    assert_eq!(legacy.key_type, "ssh-rsa");
    assert!(legacy.encrypted);

    assert!(s.import("invalid", b"not a key", "").is_err());
}

#[test]
fn authorized_keys_preserve_other_lines() {
    let (_t, s) = setup();
    let a = s.create("a", KeyType::Ed25519, "alice", "").unwrap();
    let b = s.create("b", KeyType::EcdsaP256, "bob", "").unwrap();
    let pa = a.public_key.clone().unwrap();
    let pb = b.public_key.clone().unwrap();

    let mut original = Vec::new();
    original.extend_from_slice(b"# local access\r\n\r\nunknown future entry\n");
    original.extend_from_slice(b"\xff\xfe invalid utf8\n");
    let restricted = format!(
        "command=\"echo \\\"hi there\\\"\",no-pty {} restricted comment\r\n",
        pa
    );
    original.extend_from_slice(restricted.as_bytes());
    original.extend_from_slice(b"# no final newline");
    fs::write(s.authorized_path(), &original).unwrap();

    let list = s.authorized().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].key.comment, "alice restricted comment");
    assert!(list[0].key.options.contains("no-pty"));

    s.add_authorized(&pb).unwrap();
    assert!(s.add_authorized(&pb).is_err());
    assert!(s
        .add_authorized(&fs::read_to_string(s.dir().join("a")).unwrap())
        .is_err());
    let after = fs::read(s.authorized_path()).unwrap();
    assert!(after.starts_with(&original));
    assert_eq!(mode(&s.authorized_path()), 0o600);
    assert_eq!(mode(s.dir()), 0o700);

    let entries = s.authorized().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(s.remove_authorized(&entries[1], false).is_err());
    s.remove_authorized(&entries[1], true).unwrap();
    let mut expected = original.clone();
    expected.push(b'\n');
    assert_eq!(fs::read(s.authorized_path()).unwrap(), expected);
    assert!(s.remove_authorized(&entries[1], true).is_err());
}

#[test]
fn rotation_and_removal_keep_backups_and_leave_config() {
    let (_t, s) = setup();
    let a = s.create("a", KeyType::Ed25519, "rotate me", "").unwrap();
    let config = b"Host lab\n  HostName 192.0.2.1\n  IdentityFile ~/.ssh/a\n";
    fs::write(s.dir().join("config"), config).unwrap();
    let old_private = fs::read(s.dir().join("a")).unwrap();
    let old_pub = public_key::parse_single(a.public_key.as_ref().unwrap(), false).unwrap();
    let line = format!(
        "from=\"192.0.2.0/24\",no-pty {} custom comment\n# keep\n",
        format!("{} {}", old_pub.key_type, old_pub.data)
    );
    fs::write(s.authorized_path(), &line).unwrap();

    let r = s.rotate(&a, KeyType::Ed25519, "new pass", true).unwrap();
    assert!(r.authorized_updated);
    assert!(r.warning.is_none());
    let b = s.get("a").unwrap();
    assert_ne!(a.fingerprint, b.fingerprint);
    assert!(b.encrypted);
    assert_eq!(b.comment, "rotate me");
    assert!(old_private == fs::read(r.backup.join("a")).unwrap());
    assert!(r.backup.join("a.pub").exists());
    assert_eq!(mode(&r.backup), 0o700);
    assert_eq!(mode(&r.backup.join("a")), 0o600);

    let bp = public_key::parse_single(b.public_key.as_ref().unwrap(), false).unwrap();
    let expected = format!(
        "from=\"192.0.2.0/24\",no-pty {} {} custom comment\n# keep\n",
        bp.key_type, bp.data
    );
    assert_eq!(fs::read_to_string(s.authorized_path()).unwrap(), expected);

    // A stale view must not rotate or remove a different key.
    assert!(s.rotate(&a, KeyType::Ed25519, "", false).is_err());

    let r2 = s.rotate(&b, KeyType::Ed25519, "", false).unwrap();
    assert!(!r2.authorized_updated);
    assert_eq!(fs::read_to_string(s.authorized_path()).unwrap(), expected);

    let c = s.get("a").unwrap();
    assert!(s.remove(&c, false).is_err());
    assert!(s.dir().join("a").exists());
    let removed = s.remove(&c, true).unwrap();
    assert!(removed.join("a").exists());
    assert!(removed.join("a.pub").exists());
    assert!(s.list().unwrap().is_empty());
    assert_eq!(fs::read(s.dir().join("config")).unwrap(), config);
    assert_eq!(fs::read_to_string(s.authorized_path()).unwrap(), expected);
}

#[test]
fn symlinks_are_not_overwritten() {
    let (t, s) = setup();
    let a = s.create("a", KeyType::Ed25519, "", "").unwrap();
    let target = t.path().join("elsewhere");
    fs::write(&target, b"# untouched\n").unwrap();
    std::os::unix::fs::symlink(&target, s.authorized_path()).unwrap();
    assert!(s.add_authorized(a.public_key.as_ref().unwrap()).is_err());
    assert!(s.rotate(&a, KeyType::Ed25519, "", true).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"# untouched\n");
    assert_eq!(s.get("a").unwrap().fingerprint, a.fingerprint);

    std::os::unix::fs::symlink(t.path().join("missing"), s.dir().join("dangling")).unwrap();
    assert!(s.create("dangling", KeyType::Ed25519, "", "").is_err());
}
