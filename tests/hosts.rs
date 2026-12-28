use ammonite_ssh_config::discovery::{parse_avahi, Lan};
use ammonite_ssh_config::hosts::{Host, Source};
use ammonite_ssh_config::remote::{self, Action, HostCheck, Interaction, Trust};
use ammonite_ssh_config::store::{KeyType, Store};
use std::fs;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zeroize::Zeroizing;

struct Server {
    child: Option<Child>,
    root: PathBuf,
    port: u16,
}

impl Server {
    fn start(root: PathBuf) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut s = Self {
            child: None,
            root,
            port,
        };
        s.launch();
        s
    }

    fn launch(&mut self) {
        let r = &self.root;
        let config = format!(
            "ListenAddress 127.0.0.1\nPort {}\nHostKey {}/hostkey\nPidFile {}/sshd.pid\nAuthorizedKeysFile {}/remote/.ssh/authorized_keys\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nForceCommand {}/force\n",
            self.port,
            r.display(),
            r.display(),
            r.display(),
            r.display()
        );
        fs::write(r.join("sshd_config"), config).unwrap();
        let log = fs::File::create(r.join("sshd.log")).unwrap();
        self.child = Some(
            Command::new("/usr/sbin/sshd")
                .args(["-D", "-e", "-f"])
                .arg(r.join("sshd_config"))
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .unwrap(),
        );
        for _ in 0..100 {
            if fs::read_to_string(r.join("sshd.log"))
                .unwrap_or_default()
                .contains("Server listening")
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "test sshd did not start: {}",
            fs::read_to_string(r.join("sshd.log")).unwrap_or_default()
        );
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Default)]
struct Answers {
    accept: bool,
    seen: Vec<Trust>,
    passwords: usize,
}

impl Interaction for Answers {
    fn trust(&mut self, check: &HostCheck) -> bool {
        self.seen.push(check.trust);
        self.accept
    }
    fn password(&mut self, _host: &Host) -> Option<Zeroizing<String>> {
        self.passwords += 1;
        None
    }
}

fn keygen(path: &PathBuf) {
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .status()
        .unwrap()
        .success());
}

#[test]
fn saved_and_configured_hosts() {
    let t = tempfile::tempdir().unwrap();
    let s = Store::new(t.path().join("ssh"));
    fs::create_dir_all(s.dir().join("conf.d")).unwrap();
    let config = "Include conf.d/*\nHost lab alias\n  HostName 192.0.2.10\n  User alice\n  Port 2200\nHost *\n  User fallback\n  Port 22\n";
    fs::write(s.dir().join("config"), config).unwrap();
    fs::write(
        s.dir().join("conf.d/extra"),
        "Host extra\n HostName=extra.local\n",
    )
    .unwrap();

    let h = Host::new("Manual", "192.0.2.20", 22, "bob", Source::Saved);
    s.save_host(&h).unwrap();
    assert!(s.save_host(&h).is_err());
    let all = s.all_saved_hosts().unwrap();
    assert_eq!(all.len(), 3); // lab and alias refer to the same endpoint.
    let lab = all.iter().find(|h| h.name == "lab").unwrap();
    assert_eq!(
        (lab.address.as_str(), lab.port, lab.user.as_str()),
        ("192.0.2.10", 2200, "alice")
    );
    let extra = all.iter().find(|h| h.name == "extra").unwrap();
    assert_eq!(extra.user, "fallback");

    for bad in ["-oProxyCommand=bad", "host name", "host;id", ""] {
        assert!(Host::new("x", bad, 22, "bob", Source::Saved)
            .validate()
            .is_err());
    }
    s.remove_saved_host(&h).unwrap();
    assert!(s.saved_hosts().unwrap().is_empty());
    assert_eq!(fs::read_to_string(s.dir().join("config")).unwrap(), config);
}

#[test]
fn avahi_results_are_limited_to_lan() {
    let lans = vec![Lan {
        interface: "enp0s25".into(),
        ip: Ipv4Addr::new(10, 0, 0, 113),
        prefix: 24,
    }];
    let text = concat!(
        "=;enp0s25;IPv4;Lab\\032Server;_ssh._tcp;local;lab.local;10.0.0.30;22;\n",
        "=;enp0s25;IPv4;Lab\\032Server;_sftp-ssh._tcp;local;lab.local;10.0.0.30;22;\n",
        "=;ztqtiwvfuj;IPv4;Overlay;_ssh._tcp;local;o.local;10.69.13.2;22;\n",
        "=;enp0s25;IPv6;Other;_ssh._tcp;local;o.local;fd00::1;22;\n",
        "+;enp0s25;IPv4;Unresolved;_ssh._tcp;local\n"
    );
    let hosts = parse_avahi(text, &lans);
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].name, "Lab Server");
    assert_eq!(hosts[0].address, "10.0.0.30");

    let large = Lan {
        interface: "enp0s25".into(),
        ip: Ipv4Addr::new(10, 0, 0, 113),
        prefix: 16,
    };
    assert_eq!(large.scan_addresses().len(), 254);
}

#[test]
fn distribute_rotate_and_reject_changed_host_keys() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    fs::create_dir_all(root.join("remote/.ssh")).unwrap();
    fs::set_permissions(root.join("remote/.ssh"), fs::Permissions::from_mode(0o700)).unwrap();
    keygen(&root.join("hostkey"));
    let force = root.join("force");
    fs::write(
        &force,
        format!(
            "#!/bin/sh\nexport HOME='{}'\nexec /bin/sh -c \"$SSH_ORIGINAL_COMMAND\"\n",
            root.join("remote").display()
        ),
    )
    .unwrap();
    fs::set_permissions(&force, fs::Permissions::from_mode(0o755)).unwrap();

    let s = Store::new(root.join("local")).with_askpass(env!("CARGO_BIN_EXE_ammonite-ssh-config"));
    let old = s.create("id_ed25519", KeyType::Ed25519, "old", "").unwrap();
    let other = s
        .create("other", KeyType::Ed25519, "other", "other pass")
        .unwrap();
    let remote_file = root.join("remote/.ssh/authorized_keys");
    let prefix = "# keep this comment\r\nunknown remote line\n";
    let initial = format!(
        "{}{}{}\n",
        prefix,
        "no-agent-forwarding ",
        old.public_key.as_ref().unwrap()
    );
    fs::write(&remote_file, &initial).unwrap();

    let mut server = Server::start(root.clone());
    let user = std::env::var("USER").unwrap();
    let host = Host::new("test", "127.0.0.1", server.port, &user, Source::Saved);

    // Declining an unknown host must not change anything.
    let mut no = Answers::default();
    let r = remote::run(
        &s,
        &other,
        "other pass",
        std::slice::from_ref(&host),
        Action::Distribute,
        &mut no,
    )
    .unwrap();
    assert!(!r.success);
    assert_eq!(no.seen, vec![Trust::Unknown]);
    assert_eq!(fs::read_to_string(&remote_file).unwrap(), initial);
    assert!(!s.dir().join("known_hosts").exists());

    let mut yes = Answers {
        accept: true,
        ..Default::default()
    };
    let r = remote::run(
        &s,
        &other,
        "other pass",
        std::slice::from_ref(&host),
        Action::Distribute,
        &mut yes,
    )
    .unwrap();
    assert!(r.success, "{:?}", r);
    let distributed = fs::read_to_string(&remote_file).unwrap();
    assert!(distributed.starts_with(&initial));
    assert!(distributed.contains(other.public_key.as_ref().unwrap()));

    // One unreachable host: keep the old key everywhere.
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dead = Host::new("dead", "127.0.0.1", dead_port, &user, Source::Saved);
    let r = remote::run(
        &s,
        &old,
        "",
        &[host.clone(), dead],
        Action::Regenerate {
            new_passphrase: Zeroizing::new(String::new()),
            swap_local_authorized: false,
        },
        &mut yes,
    )
    .unwrap();
    assert!(!r.success);
    assert_eq!(r.results.len(), 2);
    assert!(r.results[0].ok, "{:?}", r);
    assert!(!r.results[1].ok);
    assert_eq!(s.get("id_ed25519").unwrap(), old);
    assert!(fs::read_to_string(&remote_file)
        .unwrap()
        .contains(old.public_key.as_ref().unwrap()));

    // Successful rotation.
    let r = remote::run(
        &s,
        &old,
        "",
        std::slice::from_ref(&host),
        Action::Regenerate {
            new_passphrase: Zeroizing::new("new pass".into()),
            swap_local_authorized: false,
        },
        &mut yes,
    )
    .unwrap();
    assert!(r.success, "{:?}", r);
    let new = s.get("id_ed25519").unwrap();
    assert_ne!(new.fingerprint, old.fingerprint);
    assert!(new.encrypted);
    let rotated = fs::read_to_string(&remote_file).unwrap();
    assert!(rotated.starts_with(prefix));
    assert!(!rotated.contains(old.public_key.as_ref().unwrap()));
    assert!(rotated.contains(&format!(
        "no-agent-forwarding {}",
        new.public_key.as_ref().unwrap()
    )));
    assert!(rotated.contains(other.public_key.as_ref().unwrap()));
    assert!(fs::read_dir(s.dir().join("ammonite-key-backups"))
        .unwrap()
        .next()
        .is_some());

    // Reinstalled server: changed host key requires explicit acceptance.
    server.stop();
    fs::remove_file(root.join("hostkey")).unwrap();
    fs::remove_file(root.join("hostkey.pub")).unwrap();
    keygen(&root.join("hostkey"));
    server.launch();
    let known_before = fs::read(s.dir().join("known_hosts")).unwrap();
    let mut reject = Answers::default();
    let r = remote::run(
        &s,
        &new,
        "new pass",
        std::slice::from_ref(&host),
        Action::Distribute,
        &mut reject,
    )
    .unwrap();
    assert!(!r.success);
    assert_eq!(reject.seen, vec![Trust::Changed]);
    assert_eq!(fs::read(s.dir().join("known_hosts")).unwrap(), known_before);

    let check = remote::check_host(&s, &host).unwrap();
    assert_eq!(check.trust, Trust::Changed);
    assert_ne!(check.old[0].fingerprint, check.pinned.fingerprint);
    remote::accept_host(&s, &check).unwrap();
    assert_eq!(remote::check_host(&s, &host).unwrap().trust, Trust::Trusted);
}
