use ammonite_ssh_config::hosts::{Host, Source, HOSTS_BACKUP, HOSTS_FILE};
use ammonite_ssh_config::link::{Audio, Link, Sharing, Transport};
use ammonite_ssh_config::store::Store;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const OLD: &str = r#"[{"name":"Thumper","address":"192.0.2.30","port":22,"user":"user","source":"Saved","identity":null,"host_key_alias":null,"mac":"f8:b1:56:cc:79:14"}]"#;

fn setup() -> (tempfile::TempDir, Store) {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("ssh");
    fs::create_dir(&d).unwrap();
    fs::write(d.join(HOSTS_FILE), OLD).unwrap();
    (t, Store::new(d))
}

#[test]
fn legacy_hosts_load_and_are_backed_up() {
    let (_t, s) = setup();
    let h = s.saved_hosts().unwrap().remove(0);
    assert!(h.link.is_none() && h.id.is_none());
    let id = h.stable_id();
    assert_eq!(fs::read_to_string(s.dir().join(HOSTS_FILE)).unwrap(), OLD);
    s.save_host(&Host::new("b", "192.0.2.31", 22, "user", Source::Saved))
        .unwrap();
    let b = s.dir().join(HOSTS_BACKUP);
    assert_eq!(fs::read_to_string(&b).unwrap(), OLD);
    assert_eq!(
        fs::metadata(&b).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let now = s.find_host(&id).unwrap().unwrap();
    assert_eq!(now.id.as_deref(), Some(id.as_str()));
    assert_eq!(now.mac, h.mac);
    s.remove_saved_host(&h).unwrap();
    assert!(s.find_host(&id).unwrap().is_none());
    assert_eq!(fs::read_to_string(&b).unwrap(), OLD);
}

#[test]
fn pairing_defaults_to_sharing_only() {
    let (_t, s) = setup();
    let h = s.saved_hosts().unwrap().remove(0);
    let l = Link::paired(
        "peer1",
        Sharing {
            input: true,
            clipboard: true,
            audio: Audio::Receive,
            ..Default::default()
        },
    );
    assert!(!l.ssh_shell_access && !l.sharing.screen);
    assert_eq!(l.transport, Transport::Auto);
    s.set_host_link(&h, Some(l.clone())).unwrap();
    assert_eq!(s.saved_hosts().unwrap()[0].link, Some(l));
    s.set_host_link(&h, None).unwrap();
    assert!(s.saved_hosts().unwrap()[0].link.is_none());
    let parsed: Link = serde_json::from_str(r#"{"peer_id":"x"}"#).unwrap();
    assert!(!parsed.ssh_shell_access);
}

#[test]
fn unknown_fields_survive() {
    let (_t, s) = setup();
    let j = r#"[{"id":"abc","name":"n","address":"h","port":22,"user":"u","source":"Saved","future":1,"link":{"peer_id":"p","later":true,"sharing":{"gpu":true}}}]"#;
    fs::write(s.dir().join(HOSTS_FILE), j).unwrap();
    s.save_host(&Host::new("b", "192.0.2.31", 22, "user", Source::Saved))
        .unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&fs::read(s.dir().join(HOSTS_FILE)).unwrap()).unwrap();
    assert_eq!(v[0]["future"], 1);
    assert_eq!(v[0]["link"]["later"], true);
    assert_eq!(v[0]["link"]["sharing"]["gpu"], true);
    assert_eq!(v[0]["id"], "abc");
}

#[test]
fn config_aliases_merge() {
    let (_t, s) = setup();
    fs::write(
        s.dir().join("config"),
        "Host thumper lab\n HostName 192.0.2.30\n User user\nHost other\n HostName 192.0.2.40\n",
    )
    .unwrap();
    let all = s.known_hosts_merged().unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].aliases, vec!["thumper", "lab"]);
    s.set_host_link(&all[1], Some(Link::paired("p", Sharing::default())))
        .unwrap();
    assert_eq!(s.all_saved_hosts().unwrap().len(), 2);
}
