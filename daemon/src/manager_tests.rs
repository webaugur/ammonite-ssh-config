use super::*;
use crate::confirm::Probe;

#[derive(Default)]
struct Fake {
    pin: bool,
    headless: bool,
    tx: Mutex<Option<mpsc::Sender<Result<String>>>>,
    prompt: Mutex<String>,
    cancels: AtomicUsize,
}

impl Fake {
    fn press(&self) {
        self.tx
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .send(Ok("pressed".into()))
            .unwrap();
    }
}

impl Confirmer for Fake {
    fn probe(&self) -> Result<Probe> {
        Ok(Probe {
            headless: self.headless,
            button: !self.pin,
        })
    }
    fn start(
        &self,
        _: &str,
        secs: u32,
        _: bool,
        prompt: &str,
    ) -> Result<mpsc::Receiver<Result<String>>> {
        let (tx, rx) = mpsc::channel();
        let t2 = tx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs as u64));
            let _ = t2.send(Ok("timeout".into()));
        });
        *self.tx.lock().unwrap() = Some(tx);
        *self.prompt.lock().unwrap() = prompt.into();
        Ok(rx)
    }
    fn cancel(&self, _: &str) {
        self.cancels.fetch_add(1, Ordering::SeqCst);
    }
}

struct Node {
    _t: tempfile::TempDir,
    m: Arc<Manager>,
    f: Arc<Fake>,
    ev: Arc<Mutex<Vec<String>>>,
}

const HOSTKEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

fn node(name: &str, f: Fake, window: u32) -> Node {
    node_with(name, f, window, false)
}

fn node_with(name: &str, f: Fake, window: u32, mouse: bool) -> Node {
    let t = tempfile::tempdir().unwrap();
    let input = mouse.then(|| {
        let dir = t.path().join("lm");
        std::fs::create_dir(&dir).unwrap();
        let b = if name == "A" { "YWJj" } else { "ZGVm" };
        std::fs::write(dir.join("lan-mouse.pem"), format!("-----BEGIN CERTIFICATE-----\n{b}\n-----END CERTIFICATE-----")).unwrap();
        crate::input::Setup { dir, socket: t.path().join("s"), hook: "ammonite-link".into(), launch: crate::input::Launch::FileOnly }
    });
    let data = t.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(t.path().join("hk"), HOSTKEY).unwrap();
    let f = Arc::new(f);
    let ev: Arc<Mutex<Vec<String>>> = Arc::default();
    let e2 = ev.clone();
    let m = Manager::new(
        Config {
            store: Store::new(t.path().join(".ssh")),
            data,
            name: name.into(),
            host: name.into(),
            bind: "127.0.0.1:0".parse().unwrap(),
            loopback: true,
            avahi: None,
            confirmer: Some(f.clone()),
            window,
            default_on: DEFAULT_ON,
            relay: None,
            lan_mouse_cert: None,
            input,
            host_key: t.path().join("hk"),
            ca: None,
        },
        move |e| {
            let s = match e {
                Event::Changed | Event::Focus(_) => return,
                Event::Prompt(_) => "prompt".into(),
                Event::Notice(..) => "notice".into(),
                Event::MenuResult(m) => m,
                Event::PromptDone(_) => "done".into(),
                Event::Clip(_, d) => format!("clip {}", String::from_utf8_lossy(&d)),
            };
            e2.lock().unwrap().push(s);
        },
    );
    Node { _t: t, m, f, ev }
}

fn wait(n: &Node, state: &str) -> Pairing {
    for _ in 0..300 {
        if let Some(p) = n.m.status().pairing {
            if p.state == state {
                return p;
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("never reached {state}: {:?}", n.m.status().pairing);
}

fn start(a: &Node, b: &Node) -> (Pairing, Pairing) {
    a.m.pair(
        &format!("127.0.0.1:{}", b.m.status().port),
        vec!["clipboard".into()],
    )
    .unwrap();
    (wait(a, "waiting"), wait(b, "waiting"))
}

fn keys(n: &Node) -> String {
    std::fs::read_to_string(n.m.cfg.store.authorized_path()).unwrap_or_default()
}

#[test]
fn pair_sync_optin_unpair() {
    let (a, b) = (
        node("A", Fake::default(), 30),
        node("B", Fake::default(), 30),
    );
    let (pa, pb) = start(&a, &b);
    assert_eq!(pa.code, pb.code);
    assert!(pb.body.contains("power button") && pb.body.contains("Clipboard"));
    assert!(b.m.call("accept", &json!({"request": pb.request})).is_err());
    b.f.press();
    let (ha, hb) = (wait(&a, "paired").host_id, wait(&b, "paired").host_id);
    assert!(b.f.cancels.load(Ordering::SeqCst) > 0);
    assert_eq!(*b.ev.lock().unwrap(), ["prompt", "done"]);
    let (h, l) = b.m.by_host(&hb).unwrap();
    assert_eq!(l.fingerprint, a.m.status().fingerprint);
    assert!(l.sharing.clipboard && !l.ssh_shell_access);
    assert!(keys(&b).starts_with("restrict,command=\"/usr/bin/ammonite-linkd --ssh-relay "));
    assert!(h.host_key_alias.is_some());
    assert_eq!(
        a.m.call("ping", &json!({"host": ha})).unwrap()["reply"],
        "ok"
    );
    a.m.send_clip("text/plain", b"hello");
    for _ in 0..100 {
        if b.ev.lock().unwrap().len() == 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(b.ev.lock().unwrap()[2], "clip hello");
    b.m.set_feature(&hb, "clipboard", "off").unwrap();
    let (x, y) = a.m.by_host(&ha).unwrap();
    assert_eq!(
        a.m.request(&x, &y, "clip", "text/plain", Some(b"no"))
            .unwrap(),
        "off"
    );
    b.m.set_feature(&hb, "ssh", "on").unwrap();
    assert!(keys(&b).starts_with("ssh-ed25519 "));
    b.m.set_feature(&hb, "ssh", "off").unwrap();
    assert!(keys(&b).starts_with("restrict,"));
    b.m.unpair(&hb).unwrap();
    assert_eq!(keys(&b), "");
    assert!(b
        .m
        .identity()
        .unwrap()
        .1
        .get(l.secret_ref.as_ref().unwrap())
        .is_err());
    assert!(a.m.call("ping", &json!({"host": ha})).is_err());
}

#[test]
fn decline_block_and_busy() {
    let (a, b, c) = (
        node("A", Fake::default(), 30),
        node("B", Fake::default(), 30),
        node("C", Fake::default(), 30),
    );
    let (_, pb) = start(&a, &b);
    c.m.pair(
        &format!("127.0.0.1:{}", b.m.status().port),
        vec!["clipboard".into()],
    )
    .unwrap();
    assert!(wait(&c, "failed").message.contains("busy"));
    b.m.call("block", &json!({"request": pb.request})).unwrap();
    wait(&a, "declined");
    wait(&b, "declined");
    assert_eq!(b.m.status().blocked.len(), 1);
    assert!(b.m.paired().is_empty() && keys(&b).is_empty());
    a.m.pair(
        &format!("127.0.0.1:{}", b.m.status().port),
        vec!["clipboard".into()],
    )
    .unwrap();
    wait(&a, "failed");
}

#[test]
fn timeout_and_cancel() {
    let (a, b) = (
        node("A", Fake::default(), 30),
        node("B", Fake::default(), 1),
    );
    start(&a, &b);
    wait(&b, "timeout");
    wait(&a, "timeout");
    assert!(b.m.status().dropped == 0);
    a.m.pair(
        &format!("127.0.0.1:{}", b.m.status().port),
        vec!["clipboard".into()],
    )
    .unwrap();
    wait(&a, "failed");
    assert_eq!(b.m.status().dropped, 1);

    let (a, b) = (
        node("A", Fake::default(), 30),
        node("B", Fake::default(), 30),
    );
    let (pa, _) = start(&a, &b);
    a.m.call("cancel", &json!({"request": pa.request})).unwrap();
    wait(&b, "cancelled");
    assert!(b.f.cancels.load(Ordering::SeqCst) > 0);
}

#[test]
fn pin_fallback_headless() {
    let (a, b) = (
        node("A", Fake::default(), 30),
        node(
            "B",
            Fake {
                pin: true,
                headless: true,
                ..Default::default()
            },
            30,
        ),
    );
    let (pa, pb) = start(&a, &b);
    assert!(pa.pin.is_empty() && pa.method == "pin");
    assert!(b.f.prompt.lock().unwrap().contains(&pb.pin));
    a.m.call("pin", &json!({"request": pa.request, "pin": pb.pin}))
        .unwrap();
    wait(&a, "paired");
    wait(&b, "paired");
    for _ in 0..100 {
        if b.ev.lock().unwrap().iter().any(|e| e == "done") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(*b.ev.lock().unwrap(), vec!["prompt", "done"]);
}

#[test]
fn switches_and_scope() {
    let a = node("A", Fake::default(), 30);
    let s = a.m.status();
    assert!(s.sharing && s.receive && s.listening);
    a.m.call("receive", &json!({"on": false})).unwrap();
    assert!(!a.m.status().listening);
    a.m.call("sharing", &json!({"on": false})).unwrap();
    assert!(a.m.pair("127.0.0.1:9", vec!["clipboard".into()]).is_err());
    assert!(
        !on_lan("127.0.0.1".parse().unwrap(), false) && !on_lan("8.8.8.8".parse().unwrap(), false)
    );
    assert_eq!(
        lan_mouse_fingerprint("-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----")
            .unwrap()
            .len(),
        95
    );
}

#[test]
fn on_lan_normalizes_ipv4_mapped_addresses() {
    assert!(on_lan("::ffff:10.0.0.113".parse().unwrap(), false));
    assert!(!on_lan("::ffff:127.0.0.1".parse().unwrap(), false));
    assert!(on_lan("::ffff:127.0.0.1".parse().unwrap(), true));
    assert!(!on_lan("::ffff:10.0.0.113".parse().unwrap(), true));
    assert_eq!(
        peer_source(Some("::ffff:10.0.0.113".parse().unwrap())),
        "::ffff:10.0.0.113 (IPv4-mapped IPv6)"
    );
}

#[test]
fn input_follows_pairing() {
    let (a, b) = (node_with("A", Fake::default(), 30, true), node_with("B", Fake::default(), 30, true));
    a.m.pair(&format!("127.0.0.1:{}", b.m.status().port), vec!["input".into(), "clipboard".into()]).unwrap();
    wait(&b, "waiting");
    b.f.press();
    let (ha, hb) = (wait(&a, "paired").host_id, wait(&b, "paired").host_id);
    let cfg = |n: &Node| std::fs::read_to_string(n._t.path().join("lm/config.toml")).unwrap_or_default();
    let until = |f: &dyn Fn() -> bool| {
        for _ in 0..200 {
            if f() { return; }
            std::thread::sleep(Duration::from_millis(30));
        }
        panic!("CFG A: {:?} B: {:?}", cfg(&a), cfg(&b));
    };
    until(&|| cfg(&a).contains("ctl hook enter ") && cfg(&b).contains("ammonite-link:"));
    // Managed clients are tagged with the Chain Link peer id.
    assert!(!cfg(&a).contains(&format!("ctl hook enter {ha}")) || ha.len() != 32);
    assert!(cfg(&a).contains("right") && !cfg(&b).contains("clients"));
    a.m.call("set", &json!({"host": ha, "feature": "edge", "value": "top"})).unwrap();
    until(&|| cfg(&a).contains("top"));
    a.m.note_clip(Some(("text/plain", b"follow")));
    a.m.call("hook", &json!({"kind": "enter", "host": ha})).unwrap();
    assert_eq!(a.m.status().active_input, ha);
    until(&|| b.m.status().active_input == hb && b.ev.lock().unwrap().contains(&"clip follow".to_string()));
    a.m.call("hook", &json!({"kind": "leave", "host": ha})).unwrap();
    until(&|| b.m.status().active_input.is_empty());
    b.m.set_feature(&hb, "input", "off").unwrap();
    until(&|| !cfg(&b).contains("ammonite-link:") && !cfg(&a).contains("clients"));
    b.m.set_feature(&hb, "input", "on").unwrap();
    until(&|| cfg(&a).contains("clients"));
    a.m.call("hook", &json!({"kind": "refused", "host": ha})).unwrap();
    assert!(a.m.status().input_error.contains("can't accept"));
    assert!(a.ev.lock().unwrap().contains(&"notice".to_string()));
    // A refusing peer keeps its client, deactivated, so the portal session stays.
    until(&|| cfg(&a).contains("activate_on_startup = false"));
    a.m.call("hook", &json!({"kind": "enter", "host": ha})).unwrap();
    assert!(a.m.status().active_input.is_empty());
    a.m.set_feature(&ha, "input", "on").unwrap();
    assert!(a.m.status().input_error.is_empty());
    until(&|| cfg(&a).contains("clients"));
    for _ in 0..6 {
        a.m.call("hook", &json!({"kind": "enter", "host": ha})).unwrap();
        a.m.call("hook", &json!({"kind": "leave", "host": ha})).unwrap();
    }
    assert!(!a.m.status().input_error.is_empty());
    until(&|| cfg(&a).contains("activate_on_startup = false"));
    a.m.unpair(&ha).unwrap();
    until(&|| !cfg(&a).contains("clients"));
}

#[test]
fn pair_exchanges_certs_renews_and_revokes() {
    use crate::ca_client::LocalCa;
    use ammonite_ssh_config::ca::{inspect_cert, CaPaths};

    let ta = tempfile::tempdir().unwrap();
    let tb = tempfile::tempdir().unwrap();
    let ca_a = CaPaths::under(ta.path());
    let ca_b = CaPaths::under(tb.path());

    // Generate dummy host keys so sign_host_key succeeds
    for ca in [&ca_a, &ca_b] {
        std::fs::create_dir_all(ca.host_key_priv.parent().unwrap()).unwrap();
        let st = std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&ca.host_key_priv)
            .status()
            .unwrap();
        assert!(st.success());
    }

    let make = |t: &tempfile::TempDir, name: &str, ca: CaPaths| -> (Arc<Manager>, Arc<Fake>) {
        let data = t.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let f = Arc::new(Fake::default());
        let hk = ca.host_key_pub.clone();
        let m = Manager::new(
            Config {
                store: Store::new(t.path().join(".ssh")),
                data,
                name: name.into(),
                host: format!("{name}.local"),
                bind: ([127, 0, 0, 1], 0).into(),
                loopback: true,
                avahi: None,
                confirmer: Some(f.clone()),
                window: 10,
                default_on: true,
                relay: None,
                lan_mouse_cert: None,
                input: None,
                host_key: hk,
                ca: Some(Arc::new(LocalCa(ca))),
            },
            |_| {},
        );
        (m, f)
    };

    let (ma, _fa) = make(&ta, "Tower", ca_a.clone());
    let (mb, fb) = make(&tb, "Thumper", ca_b.clone());
    let port_b = mb.status().port;
    let _req = ma
        .pair(&format!("127.0.0.1:{port_b}"), vec!["clipboard".into()])
        .unwrap();
    for _ in 0..100 {
        if fb.tx.lock().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    fb.press();
    for _ in 0..150 {
        if ma.status().pairing.as_ref().is_some_and(|p| p.state == "paired")
            && mb.status().pairing.as_ref().is_some_and(|p| p.state == "paired")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(ma.status().pairing.unwrap().state, "paired");
    assert_eq!(mb.status().pairing.unwrap().state, "paired");

    let ha = ma.cfg.store.all_saved_hosts().unwrap().remove(0);
    let la = ha.link.clone().unwrap();
    assert!(la.ssh_shell_access, "power-button pairing grants SSH shell by default");
    assert!(!la.ssh_restrict_ip, "IP restriction is off by default");
    assert!(la.cert_valid_until > 0, "received initial 24h cert");
    let cert_p = ammonite_ssh_config::ca::user_cert_path(ma.cfg.store.dir(), &la.peer_id).unwrap();
    let initial_cert = inspect_cert(&std::fs::read_to_string(&cert_p).unwrap()).unwrap();
    assert!(!initial_cert.critical_options.contains_key("source-address"));

    let check_principal_lists = || {
        let host_cert =
            inspect_cert(&std::fs::read_to_string(ca_b.host_cert_path()).unwrap()).unwrap();
        let config = std::fs::read_to_string(ma.cfg.store.dir().join("config")).unwrap();
        let begin = format!("# BEGIN ammonite-link {}", la.peer_id);
        let host_line = config
            .lines()
            .skip_while(|line| *line != begin)
            .nth(1)
            .unwrap();
        let aliases: Vec<String> = host_line
            .strip_prefix("Host ")
            .unwrap()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        assert_eq!(aliases, host_cert.principals);
        for n in [
            "thumper",
            "Thumper",
            "thumper.local",
            "Thumper.local",
            "127.0.0.1",
        ] {
            assert!(aliases.iter().any(|a| a == n), "missing {n}: {aliases:?}");
        }
        assert!(aliases.contains(&format!("ammonite-link-{}", la.peer_id)));
        let known = std::fs::read_to_string(ma.cfg.store.dir().join("known_hosts")).unwrap();
        let tag = format!("ammonite-link-ca:{}", la.peer_id);
        let line = known.lines().find(|l| l.ends_with(&tag)).unwrap();
        let patterns: Vec<&str> = line.split_whitespace().nth(1).unwrap().split(',').collect();
        for n in &aliases {
            assert!(
                patterns.iter().any(|p| p.eq_ignore_ascii_case(n)),
                "{n} missing from {line}"
            );
        }
        for p in patterns {
            assert!(aliases.iter().any(|n| n.eq_ignore_ascii_case(p)));
        }
        aliases
    };
    check_principal_lists();

    // A custom client alias becomes part of the host certificate and stays there.
    {
        let path = ma.cfg.store.dir().join("config");
        let old = std::fs::read_to_string(&path).unwrap();
        let nl = char::from(10);
        let custom = format!("Host rabbit-alias{nl}    HostName thumper.local{nl}{nl}");
        std::fs::write(&path, format!("{custom}{old}")).unwrap();
        ma.renew_cert_for_host(&ha.stable_id()).unwrap();
        assert!(check_principal_lists().contains(&"rabbit-alias".to_string()));
        ma.renew_cert_for_host(&ha.stable_id()).unwrap();
        assert!(check_principal_lists().contains(&"rabbit-alias".to_string()));
        let listed = ma.listed_hosts().unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert!(listed[0].link.is_some());
    }

    // Enable IP restriction on B for peer A, then renew from A -> renewed cert has source-address!
    let hb = mb.cfg.store.all_saved_hosts().unwrap().remove(0);
    mb.call(
        "set",
        &json!({"host": hb.stable_id(), "feature": "ssh-restrict", "value": "on"}),
    )
    .unwrap();
    let new_until = ma.renew_cert_for_host(&ha.stable_id()).unwrap();
    assert!(new_until >= la.cert_valid_until);
    let renewed_cert = inspect_cert(&std::fs::read_to_string(&cert_p).unwrap()).unwrap();
    assert!(renewed_cert.serial > initial_cert.serial);
    assert!(renewed_cert.critical_options.contains_key("source-address"));

    ma.assert_ptyxis_pairing_lifecycle(&ha.stable_id(), &la.peer_id);

    // Revoke on B -> renewal from A fails and KRL is populated
    mb.call("cert_revoke", &json!({"host": hb.stable_id()})).unwrap();
    assert!(ma.renew_cert_for_host(&ha.stable_id()).is_err());
}

#[test]
fn failed_certificate_pairing_rolls_back_on_both_sides() {
    use crate::ca_client::{CaClient, LocalCa};
    use ammonite_ssh_config::ca::{CaPaths, CaPublicKeys, SignedCert, UserSignRequest};

    struct Fault {
        inner: LocalCa,
        fail: std::sync::atomic::AtomicBool,
    }
    impl CaClient for Fault {
        fn ensure_ca(&self) -> Result<CaPublicKeys> {
            self.inner.ensure_ca()
        }
        fn sign_user_key(&self, req: &UserSignRequest) -> Result<SignedCert> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("Cannot create test CA: simulated failure".into());
            }
            self.inner.sign_user_key(req)
        }
        fn sign_host_key(&self, p: &[String], v: u64) -> Result<SignedCert> {
            self.inner.sign_host_key(p, v)
        }
        fn set_peer_access(
            &self,
            peer: &str,
            user: &str,
            shell: bool,
            enabled: bool,
            revoke: Option<&str>,
        ) -> Result<()> {
            self.inner
                .set_peer_access(peer, user, shell, enabled, revoke)
        }
        fn set_password_auth(&self, enabled: bool) -> Result<()> {
            self.inner.set_password_auth(enabled)
        }
        fn passwords_disabled(&self) -> Result<bool> {
            self.inner.passwords_disabled()
        }
    }

    for failing_side in [0usize, 1usize] {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let mut cas = Vec::new();
        let mut nodes = Vec::new();
        for (i, t) in dirs.iter().enumerate() {
            let paths = CaPaths::under(t.path());
            std::fs::create_dir_all(paths.host_key_priv.parent().unwrap()).unwrap();
            let st = std::process::Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&paths.host_key_priv)
                .status()
                .unwrap();
            assert!(st.success());
            let ca = Arc::new(Fault {
                inner: LocalCa(paths.clone()),
                fail: std::sync::atomic::AtomicBool::new(i == failing_side),
            });
            let f = Arc::new(Fake::default());
            let data = t.path().join("data");
            std::fs::create_dir_all(&data).unwrap();
            let m = Manager::new(
                Config {
                    store: Store::new(t.path().join(".ssh")),
                    data,
                    name: format!("N{i}"),
                    host: format!("N{i}"),
                    bind: ([127, 0, 0, 1], 0).into(),
                    loopback: true,
                    avahi: None,
                    confirmer: Some(f.clone()),
                    window: 10,
                    default_on: true,
                    relay: None,
                    lan_mouse_cert: None,
                    input: None,
                    host_key: paths.host_key_pub.clone(),
                    ca: Some(ca.clone()),
                },
                |_| {},
            );
            cas.push((ca, paths));
            nodes.push((m, f));
        }

        let pair = || {
            *nodes[1].1.tx.lock().unwrap() = None;
            nodes[0]
                .0
                .pair(
                    &format!("127.0.0.1:{}", nodes[1].0.status().port),
                    vec!["clipboard".into()],
                )
                .unwrap();
            for _ in 0..200 {
                if nodes[1].1.tx.lock().unwrap().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            nodes[1].1.press();
        };
        let wait_state = |wanted: &str| {
            for _ in 0..300 {
                if nodes.iter().all(|(m, _)| {
                    m.status()
                        .pairing
                        .as_ref()
                        .is_some_and(|p| p.state == wanted)
                }) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
            panic!(
                "side {failing_side}: expected {wanted}: {:?}",
                nodes
                    .iter()
                    .map(|(m, _)| m.status().pairing)
                    .collect::<Vec<_>>()
            );
        };

        pair();
        wait_state("failed");
        for i in 0..2 {
            assert!(nodes[i].0.paired().is_empty(), "side {i} kept a pairing");
            assert!(
                nodes[i].0.cfg.store.saved_hosts().unwrap().is_empty(),
                "side {i} kept a host entry"
            );
            let principals = std::fs::read_to_string(
                cas[i]
                    .1
                    .principals_file(&ammonite_ssh_config::hosts::local_user())
                    .unwrap(),
            )
            .unwrap_or_default();
            assert!(
                !principals.contains("ammonite-link:"),
                "side {i} kept SSH access: {principals}"
            );
        }

        // A retry must work: rollback does not revoke the user's SSH key.
        cas[failing_side]
            .0
            .fail
            .store(false, std::sync::atomic::Ordering::SeqCst);
        pair();
        wait_state("paired");
        for (m, _) in &nodes {
            assert_eq!(m.paired().len(), 1);
        }
    }
}

#[test]
fn initiator_decline_and_block_end_pairing() {
    for op in ["decline", "block"] {
        let a = node("A", Fake::default(), 30);
        let b = node("B", Fake::default(), 30);
        let (pa, _) = start(&a, &b);
        a.m.call(op, &json!({"request": pa.request})).unwrap();
        wait(&a, "cancelled");
        let pb = wait(&b, "declined");
        assert!(!pb.active());
        assert!(a.m.paired().is_empty() && b.m.paired().is_empty());
        let blocked = !a.m.lock().set.blocked.is_empty();
        assert_eq!(blocked, op == "block");
    }
}
