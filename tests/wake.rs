use ammonite_ssh_config::hosts::{Host, Source};
use ammonite_ssh_config::mac_config;
use ammonite_ssh_config::store::Store;
use ammonite_ssh_config::wake::{self, Timing};
use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const OLD: &str = "f8:b1:56:cc:79:14";
const NEW: &str = "02:00:00:00:00:22";

fn setup() -> (tempfile::TempDir, Store) {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join(".ssh");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    (t, Store::new(dir))
}

#[test]
fn config_mac_preserves_content_and_is_valid_openssh() {
    let (_t, s) = setup();
    let cfg = s.dir().join("config");
    let original = "# keep this comment\nHost *\n    ServerAliveInterval 30\n\nHost thumper thumper.local\n    HostName 127.0.0.1\n    User alice # inline comment\n\nMatch all\n    ForwardAgent no\n";
    fs::write(&cfg, original).unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
    let h = s.configured_hosts().remove(0);
    wake::reconcile(&s, &h, Some("F8:B1:56:CC:79:14"), &mut |_, _| {
        panic!("unexpected prompt")
    })
    .unwrap();
    let expected = original.replace(
        "Host thumper thumper.local\n",
        "Host thumper thumper.local\n    # ammonite-mac f8:b1:56:cc:79:14\n",
    );
    assert_eq!(fs::read_to_string(&cfg).unwrap(), expected);
    assert_eq!(
        fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(wake::known_mac(&s, &h).as_deref(), Some(OLD));

    let out = Command::new("/usr/bin/ssh")
        .args(["-T", "-G", "-F"])
        .arg(&cfg)
        .arg("thumper")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("hostname 127.0.0.1"));

    let b = mac_config::read_blocks(&cfg, s.dir()).remove(0);
    assert_eq!(b.mac.as_deref(), Some(OLD));
}

#[test]
fn changed_hardware_requires_approval() {
    let (t, s) = setup();
    let cfg = s.dir().join("config");
    let original = format!("Host thumper\n  HostName 127.0.0.1\n  # ammonite-mac {OLD}\n");
    fs::write(&cfg, &original).unwrap();
    let h = s.configured_hosts().remove(0);

    let mut prompted = false;
    let err = wake::reconcile(&s, &h, Some(NEW), &mut |old, new| {
        prompted = true;
        assert_eq!((old, new), (OLD, NEW));
        false
    })
    .unwrap_err();
    assert!(prompted);
    assert!(err.contains("Hardware changed"));
    assert_eq!(fs::read_to_string(&cfg).unwrap(), original);

    wake::reconcile(&s, &h, Some(NEW), &mut |_, _| true).unwrap();
    assert_eq!(
        fs::read_to_string(&cfg).unwrap(),
        original.replace(OLD, NEW)
    );

    // Legacy Wake menu data is a fallback and migrates into SSH config.
    fs::write(&cfg, "Host legacy\n  HostName 127.0.0.2\n").unwrap();
    let state = t.path().join(".local/state/ammonite");
    fs::create_dir_all(&state).unwrap();
    fs::write(
        state.join("wake-hosts.json"),
        format!(r#"{{"by_id":{{"legacy":{{"mac":"{OLD}"}}}},"by_ip":{{}}}}"#),
    )
    .unwrap();
    let h = s.configured_hosts().remove(0);
    assert_eq!(wake::known_mac(&s, &h).as_deref(), Some(OLD));
    assert!(wake::reconcile(&s, &h, Some(NEW), &mut |_, _| false).is_err());
    assert!(!fs::read_to_string(&cfg).unwrap().contains("ammonite-mac"));
    wake::reconcile(&s, &h, Some(OLD), &mut |_, _| panic!("unexpected prompt")).unwrap();
    assert!(fs::read_to_string(&cfg).unwrap().contains(OLD));

    // Manually saved hosts retain an optional MAC.
    let mut saved = Host::new("manual", "127.0.0.3", 22, "bob", Source::Saved);
    saved.mac = Some(OLD.into());
    s.save_host(&saved).unwrap();
    assert_eq!(wake::known_mac(&s, &saved).as_deref(), Some(OLD));
    assert!(wake::reconcile(&s, &saved, Some(NEW), &mut |_, _| false).is_err());
    assert_eq!(s.saved_hosts().unwrap()[0].mac.as_deref(), Some(OLD));
    wake::reconcile(&s, &saved, Some(NEW), &mut |_, _| true).unwrap();
    assert_eq!(s.saved_hosts().unwrap()[0].mac.as_deref(), Some(NEW));
}

#[test]
fn wakes_delayed_local_listener_with_repeated_magic_packets() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let udp_addr = udp.local_addr().unwrap();

    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserved.local_addr().unwrap().port();
    drop(reserved);
    let host = Host::new("sleeping", "127.0.0.1", port, "alice", Source::Saved);

    let listener = Arc::new(Mutex::new(None));
    let mut bursts = 0;
    let mut progress = Vec::new();
    let mut worker = None;
    wake::ensure_awake(
        &host,
        Some(OLD),
        Timing {
            timeout: Duration::from_secs(5),
            poll: Duration::from_millis(30),
            retry: Duration::from_millis(100),
        },
        &mut || wake::reachable(&host),
        &mut |mac| {
            bursts += 1;
            wake::send_burst(mac, &[udp_addr], Duration::from_millis(1))?;
            if bursts == 2 {
                let l = listener.clone();
                worker = Some(std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(100));
                    *l.lock().unwrap() = Some(TcpListener::bind(("127.0.0.1", port)).unwrap());
                }));
            }
            Ok(())
        },
        &mut |p| progress.push(p.to_string()),
    )
    .unwrap();
    worker.unwrap().join().unwrap();
    assert!(bursts >= 2);
    assert_eq!(progress[0], "Waking sleeping…");

    let expected = [0xf8, 0xb1, 0x56, 0xcc, 0x79, 0x14];
    for _ in 0..5 * bursts {
        let mut buf = [0u8; 200];
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(n, 102);
        assert_eq!(&buf[..6], &[0xff; 6]);
        for i in 0..16 {
            assert_eq!(&buf[6 + i * 6..12 + i * 6], &expected);
        }
    }
}

#[test]
fn reports_missing_mac_and_wake_timeout() {
    let h = Host::new("sleeping", "127.0.0.1", 22, "alice", Source::Saved);
    let timing = Timing {
        timeout: Duration::from_millis(120),
        poll: Duration::from_millis(20),
        retry: Duration::from_millis(40),
    };
    let e = wake::ensure_awake(
        &h,
        None,
        timing,
        &mut || false,
        &mut |_| panic!("must not send"),
        &mut |_| {},
    )
    .unwrap_err();
    assert!(e.contains("no MAC address is saved"));

    let mut sends = 0;
    let e = wake::ensure_awake(
        &h,
        Some(OLD),
        timing,
        &mut || false,
        &mut |_| {
            sends += 1;
            Ok(())
        },
        &mut |_| {},
    )
    .unwrap_err();
    assert!(sends >= 2);
    assert!(e.contains(OLD) && e.contains("did not come online"));
}
