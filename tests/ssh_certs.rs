//! Integration test using two unprivileged, sandboxed sshd instances on high
//! loopback ports (never touching /etc or the system sshd).
use ammonite_ssh_config::ca::{
    ensure_user_ed25519, inspect_cert, set_known_hosts_ca, write_user_cert, CaPaths,
    UserSignRequest, BOOTSTRAP_VALIDITY_SECS, NORMAL_VALIDITY_SECS,
};
use ammonite_ssh_config::hosts::local_user;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct SshdGuard {
    child: Child,
}

impl Drop for SshdGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn gen_host_key(ca: &CaPaths) {
    fs::create_dir_all(ca.host_key_priv.parent().unwrap()).unwrap();
    let st = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&ca.host_key_priv)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "ssh-keygen host key failed");
}

fn start_sshd(root: &Path, ca: &CaPaths) -> (u16, SshdGuard) {
    let port = free_port();
    let cfg_path = root.join("sshd_config");
    let pid_path = root.join("sshd.pid");
    let cfg = format!(
        "Port {port}\n\
         ListenAddress 127.0.0.1\n\
         PidFile {pid}\n\
         UsePAM no\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         PubkeyAuthentication yes\n\
         AuthorizedKeysFile none\n\
         StrictModes no\n\
         HostKey {hk}\n\
         HostCertificate {hc}\n\
         TrustedUserCAKeys {uca}\n\
         AuthorizedPrincipalsFile {pdir}/%u\n\
         RevokedKeys {krl}\n",
        pid = pid_path.display(),
        hk = ca.host_key_priv.display(),
        hc = ca.host_cert_path().display(),
        uca = ca.trusted_user_ca_keys().display(),
        pdir = ca.principals_dir().display(),
        krl = ca.krl_path().display(),
    );
    fs::write(&cfg_path, cfg).unwrap();

    let child = Command::new("/usr/sbin/sshd")
        .args(["-D", "-e", "-f"])
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sshd");
    let guard = SshdGuard { child };

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return (port, guard);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("sandboxed sshd on port {port} did not become ready");
}

fn run_ssh(
    port: u16,
    user: &str,
    priv_key: &Path,
    cert: &Path,
    known_hosts: &Path,
    cmd: &str,
) -> (bool, String, String) {
    let tmp_home = known_hosts.parent().and_then(|p| p.parent()).unwrap_or(known_hosts);
    let out = Command::new("/usr/bin/ssh")
        .env("HOME", tmp_home)
        .env_remove("SSH_AUTH_SOCK")
        .args([
            "-F",
            "/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
        ])
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
        .args(["-o"])
        .arg(format!("CertificateFile={}", cert.display()))
        .args(["-i"])
        .arg(priv_key)
        .args(["-p", &port.to_string()])
        .arg(format!("{user}@127.0.0.1"))
        .arg(cmd)
        .stdin(Stdio::null())
        .output()
        .expect("run ssh");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
    )
}

#[test]
fn two_sshd_mutual_cert_login_source_address_expiry_renewal_and_krl() {
    if !Path::new("/usr/sbin/sshd").exists() {
        eprintln!("skipping: /usr/sbin/sshd not found");
        return;
    }

    let user = local_user();
    let t = tempfile::tempdir().unwrap();
    let root_a = t.path().join("a");
    let root_b = t.path().join("b");
    let ca_a = CaPaths::under(&root_a);
    let ca_b = CaPaths::under(&root_b);

    let pubs_a = ca_a.ensure_ca().unwrap();
    let pubs_b = ca_b.ensure_ca().unwrap();
    gen_host_key(&ca_a);
    gen_host_key(&ca_b);

    ca_a.sign_host_key(&["127.0.0.1".into(), "localhost".into()], NORMAL_VALIDITY_SECS)
        .unwrap();
    ca_b.sign_host_key(&["127.0.0.1".into(), "localhost".into()], NORMAL_VALIDITY_SECS)
        .unwrap();

    let ssh_a = root_a.join("home/.ssh");
    let ssh_b = root_b.join("home/.ssh");
    let (priv_a, pub_a) = ensure_user_ed25519(&ssh_a).unwrap();
    let (priv_b, pub_b) = ensure_user_ed25519(&ssh_b).unwrap();

    // Scoped @cert-authority in known_hosts for both sides (no TOFU!)
    set_known_hosts_ca(
        &ssh_a,
        "peer-b",
        &["127.0.0.1".into(), "[127.0.0.1]:*".into()],
        Some(&pubs_b.host_ca_pub),
    )
    .unwrap();
    set_known_hosts_ca(
        &ssh_b,
        "peer-a",
        &["127.0.0.1".into(), "[127.0.0.1]:*".into()],
        Some(&pubs_a.host_ca_pub),
    )
    .unwrap();

    // Authorize principals on both sides (zero plain authorized_keys!)
    ca_b.set_peer_access("peer-a", &user, true, true, None).unwrap();
    ca_a.set_peer_access("peer-b", &user, true, true, None).unwrap();

    let (port_a, _guard_a) = start_sshd(&root_a, &ca_a);
    let (port_b, _guard_b) = start_sshd(&root_b, &ca_b);

    // 1. Mutual passwordless cert login (normal 24h cert, no source-address)
    let cert_a_on_b = ca_b
        .sign_user_key(&UserSignRequest {
            peer_id: "peer-a".into(),
            pubkey: pub_a.clone(),
            validity_secs: NORMAL_VALIDITY_SECS,
            source_addresses: vec![],
            forced_command: None,
        })
        .unwrap();
    let cert_a_path = write_user_cert(&ssh_a, "peer-b", &cert_a_on_b.cert).unwrap();

    let cert_b_on_a = ca_a
        .sign_user_key(&UserSignRequest {
            peer_id: "peer-b".into(),
            pubkey: pub_b.clone(),
            validity_secs: NORMAL_VALIDITY_SECS,
            source_addresses: vec![],
            forced_command: None,
        })
        .unwrap();
    let cert_b_path = write_user_cert(&ssh_b, "peer-a", &cert_b_on_a.cert).unwrap();

    let (ok1, out1, err1) = run_ssh(
        port_b,
        &user,
        &priv_a,
        &cert_a_path,
        &ssh_a.join("known_hosts"),
        "echo ok-a-to-b",
    );
    assert!(ok1 && out1 == "ok-a-to-b", "A->B cert login failed: out={out1} err={err1}");

    let (ok2, out2, err2) = run_ssh(
        port_a,
        &user,
        &priv_b,
        &cert_b_path,
        &ssh_b.join("known_hosts"),
        "echo ok-b-to-a",
    );
    assert!(ok2 && out2 == "ok-b-to-a", "B->A cert login failed: out={out2} err={err2}");

    // 2. source-address enforcement: wrong IP rejected, matching bootstrap IP accepted
    let bad_src = ca_b
        .sign_user_key(&UserSignRequest {
            peer_id: "peer-a".into(),
            pubkey: pub_a.clone(),
            validity_secs: BOOTSTRAP_VALIDITY_SECS,
            source_addresses: vec!["192.0.2.1".into()],
            forced_command: None,
        })
        .unwrap();
    let bad_src_path = write_user_cert(&ssh_a, "peer-b", &bad_src.cert).unwrap();
    let (ok_bad, _, _) = run_ssh(
        port_b,
        &user,
        &priv_a,
        &bad_src_path,
        &ssh_a.join("known_hosts"),
        "echo should-fail",
    );
    assert!(!ok_bad, "cert with non-matching source-address should be rejected");

    let good_boot = ca_b
        .sign_user_key(&UserSignRequest {
            peer_id: "peer-a".into(),
            pubkey: pub_a.clone(),
            validity_secs: BOOTSTRAP_VALIDITY_SECS,
            source_addresses: vec!["127.0.0.1".into()],
            forced_command: None,
        })
        .unwrap();
    let good_boot_path = write_user_cert(&ssh_a, "peer-b", &good_boot.cert).unwrap();
    let (ok_boot, out_boot, err_boot) = run_ssh(
        port_b,
        &user,
        &priv_a,
        &good_boot_path,
        &ssh_a.join("known_hosts"),
        "echo ok-boot",
    );
    assert!(ok_boot && out_boot == "ok-boot", "matching bootstrap source-address failed: {err_boot}");

    // 3. Expired certificate is rejected
    let exp_dir = tempfile::tempdir().unwrap();
    let exp_pub = exp_dir.path().join("u.pub");
    fs::write(&exp_pub, format!("{pub_a}\n")).unwrap();
    let st = Command::new("/usr/bin/ssh-keygen")
        .args([
            "-q",
            "-s",
            &ca_b.user_ca().to_string_lossy(),
            "-I",
            "ammonite-link:peer-a",
            "-n",
            "peer-a",
            "-z",
            "999",
            "-V",
            "-5m:-1m",
            &exp_pub.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    let exp_cert = fs::read_to_string(exp_dir.path().join("u-cert.pub")).unwrap();
    let exp_path = write_user_cert(&ssh_a, "peer-b", &exp_cert).unwrap();
    let (ok_exp, _, _) = run_ssh(
        port_b,
        &user,
        &priv_a,
        &exp_path,
        &ssh_a.join("known_hosts"),
        "echo should-fail-expired",
    );
    assert!(!ok_exp, "expired certificate should be rejected");

    // 4. Renewal issues a fresh valid cert with higher serial that succeeds
    let renewed = ca_b
        .sign_user_key(&UserSignRequest {
            peer_id: "peer-a".into(),
            pubkey: pub_a.clone(),
            validity_secs: NORMAL_VALIDITY_SECS,
            source_addresses: vec![],
            forced_command: None,
        })
        .unwrap();
    assert!(inspect_cert(&renewed.cert).unwrap().serial > cert_a_on_b.serial);
    let renewed_path = write_user_cert(&ssh_a, "peer-b", &renewed.cert).unwrap();
    let (ok_ren, out_ren, err_ren) = run_ssh(
        port_b,
        &user,
        &priv_a,
        &renewed_path,
        &ssh_a.join("known_hosts"),
        "echo ok-renewed",
    );
    assert!(ok_ren && out_ren == "ok-renewed", "renewed cert login failed: {err_ren}");

    // 5. Revocation (principal removal + KRL) immediately blocks the unexpired renewed cert
    ca_b.set_peer_access("peer-a", &user, false, false, Some(&pub_a))
        .unwrap();
    let (ok_rev, _, _) = run_ssh(
        port_b,
        &user,
        &priv_a,
        &renewed_path,
        &ssh_a.join("known_hosts"),
        "echo should-fail-revoked",
    );
    assert!(!ok_rev, "revoked peer cert must be rejected immediately");
}
