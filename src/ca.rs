//! Per-machine SSH Certificate Authority, KRL revocation, sshd drop-ins,
//! OpenSSH certificate parsing, and user-side cert/config management.
use crate::link::valid_id;
use crate::public_key;
use crate::Result;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_CA_DIR: &str = "/etc/ammonite-link/ca";
pub const DEFAULT_SSH_DIR: &str = "/etc/ammonite-link/ssh";
pub const DEFAULT_SSHD_DROPIN_DIR: &str = "/etc/ssh/sshd_config.d";
pub const DEFAULT_HOST_KEY_PRIV: &str = "/etc/ssh/ssh_host_ed25519_key";
pub const DEFAULT_HOST_KEY_PUB: &str = "/etc/ssh/ssh_host_ed25519_key.pub";

pub const DROPIN_MAIN: &str = "50-ammonite-link.conf";
pub const DROPIN_NOPASS: &str = "60-ammonite-link-nopass.conf";

pub const BOOTSTRAP_VALIDITY_SECS: u64 = 5 * 60;
pub const NORMAL_VALIDITY_SECS: u64 = 24 * 60 * 60;
pub const RENEW_BEFORE_SECS: u64 = 6 * 60 * 60;
pub const MAX_USER_VALIDITY_SECS: u64 = 48 * 60 * 60;
pub const MAX_HOST_VALIDITY_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaPublicKeys {
    pub user_ca_pub: String,
    pub host_ca_pub: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCert {
    pub cert: String,
    pub serial: u64,
    pub valid_until: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    pub cert_type: u32,
    pub serial: u64,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub critical_options: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct UserSignRequest {
    pub peer_id: String,
    pub pubkey: String,
    pub validity_secs: u64,
    pub source_addresses: Vec<String>,
    pub forced_command: Option<String>,
}

#[derive(Clone, Debug)]
pub struct SshConfigEntry {
    pub aliases: Vec<String>,
    pub hostname: String,
    pub user: String,
    pub port: u16,
    pub identity_file: PathBuf,
    pub certificate_file: PathBuf,
}

#[derive(Clone, Debug)]
pub struct CaPaths {
    pub ca_dir: PathBuf,
    pub ssh_dir: PathBuf,
    pub sshd_dropin_dir: PathBuf,
    pub host_key_priv: PathBuf,
    pub host_key_pub: PathBuf,
    pub reload_sshd: bool,
}

/// Reload only a running SSH server. A socket-activated server is inactive
/// until a connection arrives, and reads the current configuration when it starts.
fn reload_active_sshd_with(mut run: impl FnMut(&[&str]) -> Option<(bool, String)>) {
    let mut seen: Vec<String> = Vec::new();
    for unit in ["ssh.service", "sshd.service"] {
        let Some((true, info)) = run(&[
            "show",
            "--no-pager",
            "--property=Id,LoadState,ActiveState",
            unit,
        ]) else {
            continue;
        };
        let prop = |name: &str| {
            info.lines()
                .find_map(|l| l.strip_prefix(name))
                .unwrap_or("")
                .trim()
        };
        let id = prop("Id=");
        if prop("LoadState=") != "loaded" || id.is_empty() || seen.iter().any(|s| s == id) {
            continue;
        }
        seen.push(id.to_string());
        if matches!(prop("ActiveState="), "active" | "reloading") {
            // Does nothing if the service stops between the check and this call.
            run(&["--no-ask-password", "try-reload-or-restart", id]);
            return;
        }
    }
}

impl CaPaths {
    pub fn system() -> Self {
        Self {
            ca_dir: PathBuf::from(DEFAULT_CA_DIR),
            ssh_dir: PathBuf::from(DEFAULT_SSH_DIR),
            sshd_dropin_dir: PathBuf::from(DEFAULT_SSHD_DROPIN_DIR),
            host_key_priv: PathBuf::from(DEFAULT_HOST_KEY_PRIV),
            host_key_pub: PathBuf::from(DEFAULT_HOST_KEY_PUB),
            reload_sshd: true,
        }
    }

    pub fn under(root: &Path) -> Self {
        Self {
            ca_dir: root.join("etc/ammonite-link/ca"),
            ssh_dir: root.join("etc/ammonite-link/ssh"),
            sshd_dropin_dir: root.join("etc/ssh/sshd_config.d"),
            host_key_priv: root.join("etc/ssh/ssh_host_ed25519_key"),
            host_key_pub: root.join("etc/ssh/ssh_host_ed25519_key.pub"),
            reload_sshd: false,
        }
    }

    pub fn user_ca(&self) -> PathBuf {
        self.ca_dir.join("user_ca")
    }

    pub fn user_ca_pub(&self) -> PathBuf {
        self.ca_dir.join("user_ca.pub")
    }

    pub fn host_ca(&self) -> PathBuf {
        self.ca_dir.join("host_ca")
    }

    pub fn host_ca_pub(&self) -> PathBuf {
        self.ca_dir.join("host_ca.pub")
    }

    pub fn trusted_user_ca_keys(&self) -> PathBuf {
        self.ssh_dir.join("trusted_user_ca_keys")
    }

    pub fn principals_dir(&self) -> PathBuf {
        self.ssh_dir.join("principals")
    }

    pub fn principals_file(&self, local_user: &str) -> Result<PathBuf> {
        validate_user(local_user)?;
        Ok(self.principals_dir().join(local_user))
    }

    pub fn krl_path(&self) -> PathBuf {
        self.ssh_dir.join("revoked_keys")
    }

    pub fn host_cert_path(&self) -> PathBuf {
        self.ssh_dir.join("host_ed25519-cert.pub")
    }

    pub fn main_dropin(&self) -> PathBuf {
        self.sshd_dropin_dir.join(DROPIN_MAIN)
    }

    pub fn nopass_dropin(&self) -> PathBuf {
        self.sshd_dropin_dir.join(DROPIN_NOPASS)
    }

    pub fn passwords_disabled(&self) -> bool {
        self.nopass_dropin().exists()
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ensure_dir(p: &Path, mode: u32) -> Result<()> {
    if !p.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(p)
            .map_err(|e| format!("Cannot create {}: {e}", p.display()))?;
    }
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Cannot chmod {}: {e}", p.display()))
}

fn atomic_write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().ok_or("Missing parent directory.")?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".ammonite-link-")
        .tempfile_in(parent)
        .map_err(|e| format!("Cannot create temp file in {}: {e}", parent.display()))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| format!("Cannot set permissions: {e}"))?;
    tmp.write_all(data)
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("Cannot sync {}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("Cannot save {}: {}", path.display(), e.error))?;
    Ok(())
}

pub fn validate_user(u: &str) -> Result<()> {
    if u.is_empty()
        || u.len() > 64
        || u.starts_with('-')
        || u.contains("..")
        || !u
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("Invalid local username.".into());
    }
    Ok(())
}

pub fn validate_source_address(addr: &str) -> Result<String> {
    let s = addr.trim();
    if s.is_empty() {
        return Err("Empty source address.".into());
    }
    if let Some((ip, pfx)) = s.split_once('/') {
        let parsed: IpAddr = ip
            .parse()
            .map_err(|_| format!("Invalid source IP: {s}"))?;
        let p: u8 = pfx
            .parse()
            .map_err(|_| format!("Invalid source CIDR prefix: {s}"))?;
        let max = match parsed {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if p > max {
            return Err(format!("CIDR prefix out of range: {s}"));
        }
        Ok(format!("{parsed}/{p}"))
    } else {
        let parsed: IpAddr = s
            .parse()
            .map_err(|_| format!("Invalid source IP: {s}"))?;
        Ok(parsed.to_string())
    }
}

pub fn validate_principal(p: &str) -> Result<()> {
    if p.is_empty()
        || p.len() > 253
        || p.starts_with('-')
        || p.contains(',')
        || p.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("Invalid certificate principal: {p}"));
    }
    Ok(())
}

pub fn relay_command(peer_id: &str) -> String {
    format!("/usr/bin/ammonite-linkd --ssh-relay {peer_id}")
}

fn run_ssh_keygen(args: &[String]) -> Result<()> {
    let out = Command::new("/usr/bin/ssh-keygen")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("ssh-keygen: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            "ssh-keygen failed.".into()
        } else {
            format!("ssh-keygen failed: {err}")
        });
    }
    Ok(())
}

fn generate_ed25519(path: &Path, comment: &str) -> Result<()> {
    run_ssh_keygen(&[
        "-q".into(),
        "-t".into(),
        "ed25519".into(),
        "-N".into(),
        String::new(),
        "-C".into(),
        comment.into(),
        "-f".into(),
        path.to_string_lossy().into(),
    ])?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Cannot chmod {}: {e}", path.display()))?;
    let pub_p = PathBuf::from(format!("{}.pub", path.display()));
    if pub_p.exists() {
        let _ = fs::set_permissions(&pub_p, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

impl CaPaths {
    pub fn ensure_ca(&self) -> Result<CaPublicKeys> {
        ensure_dir(&self.ca_dir, 0o700)?;
        ensure_dir(&self.ssh_dir, 0o755)?;
        ensure_dir(&self.principals_dir(), 0o755)?;
        ensure_dir(&self.sshd_dropin_dir, 0o755)?;

        if !self.user_ca().exists() || !self.user_ca_pub().exists() {
            let _ = fs::remove_file(self.user_ca());
            let _ = fs::remove_file(self.user_ca_pub());
            generate_ed25519(&self.user_ca(), "ammonite-link-user-ca")?;
        }
        if !self.host_ca().exists() || !self.host_ca_pub().exists() {
            let _ = fs::remove_file(self.host_ca());
            let _ = fs::remove_file(self.host_ca_pub());
            generate_ed25519(&self.host_ca(), "ammonite-link-host-ca")?;
        }

        let user_ca_pub = fs::read_to_string(self.user_ca_pub())
            .map_err(|e| format!("Cannot read user CA public key: {e}"))?
            .trim()
            .to_string();
        let host_ca_pub = fs::read_to_string(self.host_ca_pub())
            .map_err(|e| format!("Cannot read host CA public key: {e}"))?
            .trim()
            .to_string();

        // TrustedUserCAKeys always trusts this machine's own user CA so this
        // machine gates all renewals for paired peers.
        atomic_write(
            &self.trusted_user_ca_keys(),
            format!("{user_ca_pub}\n").as_bytes(),
            0o644,
        )?;

        if !self.krl_path().exists() {
            let tmp = tempfile::Builder::new()
                .prefix(".ammonite-krl-")
                .tempfile_in(&self.ssh_dir)
                .map_err(|e| format!("Cannot create KRL temp file: {e}"))?;
            let krl_tmp = tmp.path().to_path_buf();
            drop(tmp);
            run_ssh_keygen(&[
                "-q".into(),
                "-k".into(),
                "-f".into(),
                krl_tmp.to_string_lossy().into(),
            ])?;
            fs::set_permissions(&krl_tmp, fs::Permissions::from_mode(0o644))
                .map_err(|e| format!("Cannot chmod KRL: {e}"))?;
            fs::rename(&krl_tmp, self.krl_path())
                .map_err(|e| format!("Cannot install KRL: {e}"))?;
        }

        Ok(CaPublicKeys {
            user_ca_pub,
            host_ca_pub,
        })
    }

    fn next_serial(&self) -> Result<u64> {
        let p = self.ca_dir.join("serial");
        let cur = fs::read_to_string(&p)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let next = cur.saturating_add(1).max(1);
        atomic_write(&p, format!("{next}\n").as_bytes(), 0o600)?;
        Ok(next)
    }

    pub fn sign_user_key(&self, req: &UserSignRequest) -> Result<SignedCert> {
        if !valid_id(&req.peer_id) {
            return Err("Invalid peer id.".into());
        }
        if req.validity_secs == 0 || req.validity_secs > MAX_USER_VALIDITY_SECS {
            return Err("Certificate validity out of allowed range.".into());
        }
        let parsed = public_key::parse_single(&req.pubkey, false)?;
        if parsed.key_type != "ssh-ed25519" {
            return Err("Only ssh-ed25519 user keys can be signed.".into());
        }
        let mut sources = Vec::new();
        for a in &req.source_addresses {
            let v = validate_source_address(a)?;
            if !sources.contains(&v) {
                sources.push(v);
            }
        }
        if let Some(cmd) = &req.forced_command {
            let expected = relay_command(&req.peer_id);
            if cmd != &expected {
                return Err("Unsupported forced command.".into());
            }
        }

        self.ensure_ca()?;
        let serial = self.next_serial()?;
        let dir = tempfile::Builder::new()
            .prefix("ammonite-sign-")
            .tempdir()
            .map_err(|e| format!("Cannot create signing directory: {e}"))?;
        let pub_path = dir.path().join("user.pub");
        let cert_path = dir.path().join("user-cert.pub");
        fs::write(&pub_path, format!("{} {}\n", parsed.key_type, parsed.data))
            .map_err(|e| format!("Cannot write key for signing: {e}"))?;

        let mut args = vec![
            "-q".into(),
            "-s".into(),
            self.user_ca().to_string_lossy().into(),
            "-I".into(),
            format!("ammonite-link:{}", req.peer_id),
            "-n".into(),
            req.peer_id.clone(),
            "-z".into(),
            serial.to_string(),
            "-V".into(),
            format!("-1m:+{}s", req.validity_secs),
        ];
        if !sources.is_empty() {
            args.push("-O".into());
            args.push(format!("source-address={}", sources.join(",")));
        }
        if let Some(cmd) = &req.forced_command {
            args.push("-O".into());
            args.push(format!("force-command={cmd}"));
            for opt in [
                "no-pty",
                "no-port-forwarding",
                "no-agent-forwarding",
                "no-x11-forwarding",
            ] {
                args.push("-O".into());
                args.push(opt.into());
            }
        }
        args.push(pub_path.to_string_lossy().into());
        run_ssh_keygen(&args)?;

        let cert = fs::read_to_string(&cert_path)
            .map_err(|e| format!("Cannot read signed certificate: {e}"))?
            .trim()
            .to_string();
        let info = inspect_cert(&cert)?;
        Ok(SignedCert {
            cert,
            serial: info.serial,
            valid_until: info.valid_before,
        })
    }

    pub fn sign_host_key(&self, principals: &[String], validity_secs: u64) -> Result<SignedCert> {
        if principals.is_empty() {
            return Err("At least one host principal is required.".into());
        }
        if validity_secs == 0 || validity_secs > MAX_HOST_VALIDITY_SECS {
            return Err("Host certificate validity out of allowed range.".into());
        }
        let mut clean = Vec::new();
        for p in principals {
            let t = p.trim();
            validate_principal(t)?;
            if !clean.iter().any(|x| x == t) {
                clean.push(t.to_string());
            }
        }
        self.ensure_ca()?;
        if !self.host_key_pub.exists() {
            return Err(format!(
                "Host public key {} is missing.",
                self.host_key_pub.display()
            ));
        }
        let hk = fs::read_to_string(&self.host_key_pub)
            .map_err(|e| format!("Cannot read host public key: {e}"))?;
        let parsed = public_key::parse_single(&hk, false)?;

        let serial = self.next_serial()?;
        let dir = tempfile::Builder::new()
            .prefix("ammonite-hsign-")
            .tempdir()
            .map_err(|e| format!("Cannot create host signing directory: {e}"))?;
        let pub_path = dir.path().join("host.pub");
        let cert_path = dir.path().join("host-cert.pub");
        fs::write(&pub_path, format!("{} {}\n", parsed.key_type, parsed.data))
            .map_err(|e| format!("Cannot write host key for signing: {e}"))?;

        run_ssh_keygen(&[
            "-q".into(),
            "-s".into(),
            self.host_ca().to_string_lossy().into(),
            "-h".into(),
            "-I".into(),
            "ammonite-link-host".into(),
            "-n".into(),
            clean.join(","),
            "-z".into(),
            serial.to_string(),
            "-V".into(),
            format!("-1m:+{}s", validity_secs),
            pub_path.to_string_lossy().into(),
        ])?;

        let cert = fs::read_to_string(&cert_path)
            .map_err(|e| format!("Cannot read signed host certificate: {e}"))?
            .trim()
            .to_string();
        atomic_write(&self.host_cert_path(), format!("{cert}\n").as_bytes(), 0o644)?;
        self.write_main_dropin_and_reload()?;
        let info = inspect_cert(&cert)?;
        Ok(SignedCert {
            cert,
            serial: info.serial,
            valid_until: info.valid_before,
        })
    }

    pub fn revoke_pubkey(&self, pubkey: &str) -> Result<()> {
        let parsed = public_key::parse_single(pubkey, false)?;
        self.ensure_ca()?;
        let dir = tempfile::Builder::new()
            .prefix("ammonite-krl-")
            .tempdir()
            .map_err(|e| format!("Cannot create KRL temp dir: {e}"))?;
        let pub_path = dir.path().join("revoke.pub");
        fs::write(&pub_path, format!("{} {}\n", parsed.key_type, parsed.data))
            .map_err(|e| format!("Cannot write revoked key: {e}"))?;

        let krl_tmp = dir.path().join("revoked_keys");
        if self.krl_path().exists() {
            fs::copy(self.krl_path(), &krl_tmp)
                .map_err(|e| format!("Cannot copy KRL: {e}"))?;
            run_ssh_keygen(&[
                "-q".into(),
                "-k".into(),
                "-u".into(),
                "-f".into(),
                krl_tmp.to_string_lossy().into(),
                pub_path.to_string_lossy().into(),
            ])?;
        } else {
            run_ssh_keygen(&[
                "-q".into(),
                "-k".into(),
                "-f".into(),
                krl_tmp.to_string_lossy().into(),
                pub_path.to_string_lossy().into(),
            ])?;
        }
        let bytes = fs::read(&krl_tmp).map_err(|e| format!("Cannot read updated KRL: {e}"))?;
        atomic_write(&self.krl_path(), &bytes, 0o644)
    }

    pub fn set_peer_access(
        &self,
        peer_id: &str,
        local_user: &str,
        shell: bool,
        enabled: bool,
        revoke_pubkey: Option<&str>,
    ) -> Result<()> {
        if !valid_id(peer_id) {
            return Err("Invalid peer id.".into());
        }
        self.ensure_ca()?;
        let pf = self.principals_file(local_user)?;
        let existing = fs::read_to_string(&pf).unwrap_or_default();
        let marker = format!("# ammonite-link:{peer_id}");
        let mut lines: Vec<String> = existing
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.ends_with(&marker) && t != peer_id
            })
            .map(|l| l.to_string())
            .collect();
        if enabled {
            if shell {
                lines.push(format!("{peer_id} {marker}"));
            } else {
                let cmd = relay_command(peer_id);
                lines.push(format!(
                    "restrict,command=\"{cmd}\" {peer_id} {marker}"
                ));
            }
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        atomic_write(&pf, out.as_bytes(), 0o644)?;
        if !enabled {
            if let Some(pk) = revoke_pubkey.filter(|s| !s.trim().is_empty()) {
                self.revoke_pubkey(pk)?;
            }
        }
        self.write_main_dropin_and_reload()
    }

    pub fn render_main_dropin(&self) -> String {
        let mut s = String::from("# Managed by Chain Link\n");
        s.push_str(&format!(
            "TrustedUserCAKeys {}\n",
            self.trusted_user_ca_keys().display()
        ));
        s.push_str(&format!(
            "AuthorizedPrincipalsFile {}/%u\n",
            self.principals_dir().display()
        ));
        s.push_str(&format!("RevokedKeys {}\n", self.krl_path().display()));
        if self.host_key_priv.exists() && self.host_cert_path().exists() {
            s.push_str(&format!("HostKey {}\n", self.host_key_priv.display()));
            s.push_str(&format!(
                "HostCertificate {}\n",
                self.host_cert_path().display()
            ));
        }
        s
    }

    fn write_main_dropin_and_reload(&self) -> Result<()> {
        let path = self.main_dropin();
        let prev = fs::read(&path).ok();
        atomic_write(&path, self.render_main_dropin().as_bytes(), 0o644)?;
        if let Err(e) = self.validate_and_reload_sshd() {
            match prev {
                Some(b) => {
                    let _ = atomic_write(&path, &b, 0o644);
                }
                None => {
                    let _ = fs::remove_file(&path);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn set_password_auth(&self, enabled: bool) -> Result<()> {
        ensure_dir(&self.sshd_dropin_dir, 0o755)?;
        let path = self.nopass_dropin();
        let prev = fs::read(&path).ok();
        if enabled {
            if path.exists() {
                fs::remove_file(&path)
                    .map_err(|e| format!("Cannot remove {}: {e}", path.display()))?;
            }
        } else {
            let body = concat!(
                "# Managed by Chain Link.\n",
                "# Recovery: log in at the local console, or run: ammonite-link ctl ssh-passwords on\n",
                "PasswordAuthentication no\n",
                "KbdInteractiveAuthentication no\n",
            );
            atomic_write(&path, body.as_bytes(), 0o644)?;
        }
        if let Err(e) = self.validate_and_reload_sshd() {
            match prev {
                Some(b) => {
                    let _ = atomic_write(&path, &b, 0o644);
                }
                None => {
                    let _ = fs::remove_file(&path);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    fn validate_and_reload_sshd(&self) -> Result<()> {
        if !self.reload_sshd {
            return Ok(());
        }
        let check = Command::new("/usr/sbin/sshd")
            .arg("-t")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Cannot run sshd -t: {e}"))?;
        if !check.status.success() {
            let err = String::from_utf8_lossy(&check.stderr).trim().to_string();
            return Err(format!("sshd -t rejected configuration: {err}"));
        }
        reload_active_sshd_with(|args| {
            Command::new("/usr/bin/systemctl")
                .args(args)
                .stdin(Stdio::null())
                .output()
                .ok()
                .map(|o| {
                    (
                        o.status.success(),
                        String::from_utf8_lossy(&o.stdout).into_owned(),
                    )
                })
        });
        Ok(())
    }
}

/// Parse an OpenSSH ed25519 certificate (user or host) without spawning ssh-keygen.
pub fn inspect_cert(cert_line: &str) -> Result<CertInfo> {
    let mut parts = cert_line.split_whitespace();
    let kind = parts.next().ok_or("Empty certificate.")?;
    if kind != "ssh-ed25519-cert-v01@openssh.com" {
        return Err(format!("Unsupported certificate type: {kind}"));
    }
    let b64 = parts.next().ok_or("Missing certificate body.")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "Invalid certificate base64.")?;
    let mut r = WireReader(&raw);
    let inner_type = r.str()?;
    if inner_type != kind {
        return Err("Certificate type mismatch.".into());
    }
    let _nonce = r.bytes()?;
    let _pubkey = r.bytes()?;
    let serial = r.u64()?;
    let cert_type = r.u32()?;
    let key_id = r.str()?.to_string();
    let p_bytes = r.bytes()?;
    let mut pr = WireReader(p_bytes);
    let mut principals = Vec::new();
    while !pr.0.is_empty() {
        principals.push(pr.str()?.to_string());
    }
    let valid_after = r.u64()?;
    let valid_before = r.u64()?;
    let c_bytes = r.bytes()?;
    let mut cr = WireReader(c_bytes);
    let mut critical_options = BTreeMap::new();
    while !cr.0.is_empty() {
        let name = cr.str()?.to_string();
        let data = cr.bytes()?;
        let val = if data.is_empty() {
            String::new()
        } else {
            let mut dr = WireReader(data);
            dr.str().unwrap_or("").to_string()
        };
        critical_options.insert(name, val);
    }
    Ok(CertInfo {
        cert_type,
        serial,
        key_id,
        principals,
        valid_after,
        valid_before,
        critical_options,
    })
}

struct WireReader<'a>(&'a [u8]);

impl<'a> WireReader<'a> {
    fn u32(&mut self) -> Result<u32> {
        if self.0.len() < 4 {
            return Err("Truncated certificate.".into());
        }
        let v = u32::from_be_bytes(self.0[..4].try_into().unwrap());
        self.0 = &self.0[4..];
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64> {
        if self.0.len() < 8 {
            return Err("Truncated certificate.".into());
        }
        let v = u64::from_be_bytes(self.0[..8].try_into().unwrap());
        self.0 = &self.0[8..];
        Ok(v)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        if self.0.len() < len {
            return Err("Truncated certificate field.".into());
        }
        let out = &self.0[..len];
        self.0 = &self.0[len..];
        Ok(out)
    }

    fn str(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| "Invalid UTF-8 in certificate.".into())
    }
}

/// Ensure ~/.ssh/id_ed25519 exists; generate it with empty passphrase if missing.
pub fn ensure_user_ed25519(ssh_dir: &Path) -> Result<(PathBuf, String)> {
    ensure_dir(ssh_dir, 0o700)?;
    let priv_path = ssh_dir.join("id_ed25519");
    let pub_path = ssh_dir.join("id_ed25519.pub");
    if !priv_path.exists() {
        generate_ed25519(&priv_path, "ammonite-link")?;
    } else if !pub_path.exists() {
        let out = Command::new("/usr/bin/ssh-keygen")
            .args(["-y", "-f"])
            .arg(&priv_path)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("ssh-keygen -y: {e}"))?;
        if !out.status.success() {
            return Err("Cannot derive public key for id_ed25519.".into());
        }
        atomic_write(&pub_path, &out.stdout, 0o644)?;
    }
    let pub_str = fs::read_to_string(&pub_path)
        .map_err(|e| format!("Cannot read {}: {e}", pub_path.display()))?;
    let parsed = public_key::parse_single(&pub_str, false)?;
    Ok((priv_path, format!("{} {}", parsed.key_type, parsed.data)))
}

pub fn user_cert_path(ssh_dir: &Path, peer_id: &str) -> Result<PathBuf> {
    if !valid_id(peer_id) {
        return Err("Invalid peer id.".into());
    }
    Ok(ssh_dir
        .join("ammonite-link")
        .join("certs")
        .join(format!("{peer_id}-cert.pub")))
}

pub fn write_user_cert(ssh_dir: &Path, peer_id: &str, cert: &str) -> Result<PathBuf> {
    let p = user_cert_path(ssh_dir, peer_id)?;
    let parent = p.parent().ok_or("Missing cert dir.")?;
    ensure_dir(ssh_dir.join("ammonite-link").as_path(), 0o700)?;
    ensure_dir(parent, 0o700)?;
    atomic_write(&p, format!("{}\n", cert.trim()).as_bytes(), 0o600)?;
    Ok(p)
}

pub fn remove_user_cert(ssh_dir: &Path, peer_id: &str) -> Result<()> {
    let p = user_cert_path(ssh_dir, peer_id)?;
    match fs::remove_file(&p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// Manage a scoped @cert-authority line in ~/.ssh/known_hosts for a paired peer.
pub fn set_known_hosts_ca(
    ssh_dir: &Path,
    peer_id: &str,
    patterns: &[String],
    host_ca_pub: Option<&str>,
) -> Result<()> {
    if !valid_id(peer_id) {
        return Err("Invalid peer id.".into());
    }
    ensure_dir(ssh_dir, 0o700)?;
    let kh = ssh_dir.join("known_hosts");
    let existing = fs::read_to_string(&kh).unwrap_or_default();
    let tag = format!("ammonite-link-ca:{peer_id}");
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.contains(&tag))
        .map(|l| l.to_string())
        .collect();
    if let Some(ca_pub) = host_ca_pub.filter(|s| !s.trim().is_empty()) {
        let parsed = public_key::parse_single(ca_pub, false)?;
        let mut clean: Vec<String> = Vec::new();
        for p in patterns {
            let t = p.trim();
            if !t.is_empty()
                && !t.contains(',')
                && !t.chars().any(|c| c.is_whitespace() || c.is_control())
                && !clean.iter().any(|x| x.eq_ignore_ascii_case(t))
            {
                clean.push(t.to_string());
            }
        }
        if !clean.is_empty() {
            lines.push(format!(
                "@cert-authority {} {} {} {}",
                clean.join(","),
                parsed.key_type,
                parsed.data,
                tag
            ));
        }
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    atomic_write(&kh, out.as_bytes(), 0o600)
}

/// Manage a '# BEGIN ammonite-link <peer_id>' block in ~/.ssh/config.
pub fn set_ssh_config_host(
    ssh_dir: &Path,
    peer_id: &str,
    entry: Option<&SshConfigEntry>,
) -> Result<()> {
    if !valid_id(peer_id) {
        return Err("Invalid peer id.".into());
    }
    ensure_dir(ssh_dir, 0o700)?;
    let cfg = ssh_dir.join("config");
    let existing = fs::read_to_string(&cfg).unwrap_or_default();
    let begin = format!("# BEGIN ammonite-link {peer_id}");
    let end = format!("# END ammonite-link {peer_id}");

    let mut kept = Vec::new();
    let mut skipping = false;
    let mut mac_comments = Vec::new();
    for line in existing.lines() {
        if line.trim() == begin {
            skipping = true;
            continue;
        }
        if skipping {
            if line.trim() == end {
                skipping = false;
            } else if crate::mac_config::parse_mac_comment(line).is_some() {
                mac_comments.push(line.to_string());
            }
            continue;
        }
        kept.push(line.to_string());
    }
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    if let Some(e) = entry {
        let aliases: Vec<String> = e
            .aliases
            .iter()
            .map(|a| a.trim())
            .filter(|a| !a.is_empty() && !a.chars().any(|c| c.is_whitespace() || c.is_control()))
            .map(|a| a.to_string())
            .collect();
        if !aliases.is_empty() {
            if !kept.is_empty() {
                kept.push(String::new());
            }
            kept.push(begin);
            kept.push(format!("Host {}", aliases.join(" ")));
            kept.extend(mac_comments);
            kept.push(format!("    HostName {}", e.hostname));
            kept.push(format!("    User {}", e.user));
            if e.port != 22 {
                kept.push(format!("    Port {}", e.port));
            }
            kept.push(format!("    IdentityFile {}", e.identity_file.display()));
            kept.push(format!(
                "    CertificateFile {}",
                e.certificate_file.display()
            ));
            kept.push("    IdentitiesOnly yes".into());
            kept.push(end);
        }
    }

    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    atomic_write(&cfg, out.as_bytes(), 0o600)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpNet {
    V4(Ipv4Addr, u8),
    V6(Ipv6Addr, u8),
}

impl IpNet {
    pub fn parse(s: &str) -> Option<Self> {
        let (ip, pfx) = s.trim().split_once('/')?;
        let p: u8 = pfx.parse().ok()?;
        match ip.parse::<IpAddr>().ok()? {
            IpAddr::V4(v) if p <= 32 => Some(IpNet::V4(v, p)),
            IpAddr::V6(v) if p <= 128 => Some(IpNet::V6(v, p)),
            _ => None,
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (IpNet::V4(net, p), IpAddr::V4(addr)) => {
                let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpNet::V6(net, p), IpAddr::V6(addr)) => {
                let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

/// Parse optional 'lan_subnets=CIDR,CIDR' from /etc/ammonite-link/headless.conf.
pub fn configured_lan_subnets(conf: &str) -> Vec<IpNet> {
    conf.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('#') {
                return None;
            }
            l.split_once('=')
        })
        .filter(|(k, _)| k.trim() == "lan_subnets")
        .flat_map(|(_, v)| v.split(','))
        .filter_map(IpNet::parse)
        .collect()
}

/// True if ip is allowed to initiate a pairing / power-button request.
pub fn is_lan_ip(ip: IpAddr, loopback: bool, conf: &str) -> bool {
    let ip = ip.to_canonical();
    if loopback {
        return ip.is_loopback();
    }
    let extra = configured_lan_subnets(conf);
    if extra.iter().any(|n| n.contains(ip)) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || crate::discovery::lan_interfaces()
                    .unwrap_or_default()
                    .iter()
                    .any(|l| l.contains(v4))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

/// Open a file with O_NOFOLLOW check for tests; kept internal.
#[allow(dead_code)]
fn _touch(p: &Path) -> Result<()> {
    OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .open(p)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_inspect_and_options() {
        let t = tempfile::tempdir().unwrap();
        let ca = CaPaths::under(t.path());
        let pubs = ca.ensure_ca().unwrap();
        assert!(pubs.user_ca_pub.starts_with("ssh-ed25519 "));
        assert!(pubs.host_ca_pub.starts_with("ssh-ed25519 "));

        let ssh = t.path().join("home/.ssh");
        let (_, user_pub) = ensure_user_ed25519(&ssh).unwrap();

        // Bootstrap cert with source-address
        let boot = ca
            .sign_user_key(&UserSignRequest {
                peer_id: "peer-abc123".into(),
                pubkey: user_pub.clone(),
                validity_secs: BOOTSTRAP_VALIDITY_SECS,
                source_addresses: vec!["10.0.0.30".into()],
                forced_command: None,
            })
            .unwrap();
        let info = inspect_cert(&boot.cert).unwrap();
        assert_eq!(info.cert_type, 1);
        assert_eq!(info.principals, vec!["peer-abc123"]);
        assert_eq!(
            info.critical_options.get("source-address").map(String::as_str),
            Some("10.0.0.30")
        );
        assert!(!info.critical_options.contains_key("force-command"));
        assert!(info.valid_before > info.valid_after);
        assert!(info.valid_before - info.valid_after <= BOOTSTRAP_VALIDITY_SECS + 120);

        // Normal cert without source-address (VPN-friendly default)
        let norm = ca
            .sign_user_key(&UserSignRequest {
                peer_id: "peer-abc123".into(),
                pubkey: user_pub.clone(),
                validity_secs: NORMAL_VALIDITY_SECS,
                source_addresses: vec![],
                forced_command: None,
            })
            .unwrap();
        let ninfo = inspect_cert(&norm.cert).unwrap();
        assert!(!ninfo.critical_options.contains_key("source-address"));
        assert!(ninfo.serial > info.serial);

        // Sharing-only cert with forced-command
        let restricted = ca
            .sign_user_key(&UserSignRequest {
                peer_id: "peer-abc123".into(),
                pubkey: user_pub.clone(),
                validity_secs: NORMAL_VALIDITY_SECS,
                source_addresses: vec![],
                forced_command: Some(relay_command("peer-abc123")),
            })
            .unwrap();
        let rinfo = inspect_cert(&restricted.cert).unwrap();
        assert_eq!(
            rinfo.critical_options.get("force-command").map(String::as_str),
            Some("/usr/bin/ammonite-linkd --ssh-relay peer-abc123")
        );

        // Arbitrary forced-command is rejected
        assert!(ca
            .sign_user_key(&UserSignRequest {
                peer_id: "peer-abc123".into(),
                pubkey: user_pub,
                validity_secs: 600,
                source_addresses: vec![],
                forced_command: Some("/bin/sh".into()),
            })
            .is_err());
    }

    #[test]
    fn principals_krl_dropins_and_config() {
        let t = tempfile::tempdir().unwrap();
        let ca = CaPaths::under(t.path());
        ca.ensure_ca().unwrap();

        let ssh = t.path().join("home/.ssh");
        let (priv_p, user_pub) = ensure_user_ed25519(&ssh).unwrap();

        ca.set_peer_access("peer1", "user", true, true, None).unwrap();
        let pf = fs::read_to_string(ca.principals_file("user").unwrap()).unwrap();
        assert!(pf.contains("peer1 # ammonite-link:peer1"));
        assert!(!pf.contains("force-command"));

        ca.set_peer_access("peer1", "user", false, true, None).unwrap();
        let pf2 = fs::read_to_string(ca.principals_file("user").unwrap()).unwrap();
        assert!(pf2.contains("restrict,command=\"/usr/bin/ammonite-linkd --ssh-relay peer1\" peer1"));

        ca.set_peer_access("peer1", "user", false, false, Some(&user_pub))
            .unwrap();
        let pf3 = fs::read_to_string(ca.principals_file("user").unwrap()).unwrap();
        assert!(!pf3.contains("peer1"));
        assert!(ca.krl_path().metadata().unwrap().len() > 0);

        // Password disable & re-enable
        assert!(!ca.passwords_disabled());
        ca.set_password_auth(false).unwrap();
        assert!(ca.passwords_disabled());
        let np = fs::read_to_string(ca.nopass_dropin()).unwrap();
        assert!(np.contains("PasswordAuthentication no"));
        ca.set_password_auth(true).unwrap();
        assert!(!ca.passwords_disabled());

        // User ~/.ssh/config and known_hosts @cert-authority
        let cert_p = write_user_cert(&ssh, "peer1", "ssh-ed25519-cert-v01@openssh.com AAAA").unwrap();
        set_ssh_config_host(
            &ssh,
            "peer1",
            Some(&SshConfigEntry {
                aliases: vec!["thumper".into(), "10.0.0.30".into()],
                hostname: "10.0.0.30".into(),
                user: "user".into(),
                port: 22,
                identity_file: priv_p,
                certificate_file: cert_p,
            }),
        )
        .unwrap();
        let cfg = fs::read_to_string(ssh.join("config")).unwrap();
        assert!(cfg.contains("Host thumper 10.0.0.30"));
        assert!(cfg.contains("CertificateFile "));
        // Rewriting a managed block must retain Wake-on-LAN metadata.
        let path = ssh.join("config");
        let current = fs::read_to_string(&path).unwrap();
        let mac = "    # ammonite-mac f8:b1:56:cc:79:14";
        let mut lines: Vec<String> = current.lines().map(str::to_string).collect();
        let end = lines.iter().position(|l| l == "# END ammonite-link peer1").unwrap();
        lines.insert(end, mac.to_string());
        fs::write(&path, lines.join(&char::from(10).to_string()) + &char::from(10).to_string()).unwrap();
        set_ssh_config_host(
            &ssh,
            "peer1",
            Some(&SshConfigEntry {
                aliases: vec!["thumper".into(), "Thumper".into()],
                hostname: "10.0.0.30".into(),
                user: "user".into(),
                port: 22,
                identity_file: ssh.join("id_ed25519"),
                certificate_file: user_cert_path(&ssh, "peer1").unwrap(),
            }),
        ).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains(mac));
        set_ssh_config_host(&ssh, "peer1", None).unwrap();
        let cfg2 = fs::read_to_string(ssh.join("config")).unwrap();
        assert!(!cfg2.contains("thumper"));
    }

    #[test]
    fn lan_ip_rules_and_custom_subnets() {
        assert!(is_lan_ip("10.0.0.30".parse().unwrap(), false, ""));
        assert!(is_lan_ip("192.168.1.5".parse().unwrap(), false, ""));
        assert!(is_lan_ip("fd12:3456::1".parse().unwrap(), false, ""));
        assert!(is_lan_ip("fe80::1".parse().unwrap(), false, ""));
        assert!(!is_lan_ip("8.8.8.8".parse().unwrap(), false, ""));
        assert!(is_lan_ip(
            "100.64.1.5".parse().unwrap(),
            false,
            "lan_subnets=100.64.0.0/10\n"
        ));
    }
    #[test]
    fn ipv4_mapped_ipv6_uses_ipv4_lan_rules() {
        for ip in ["::ffff:10.0.0.113", "::ffff:192.168.1.5", "::ffff:169.254.1.2"] {
            assert!(is_lan_ip(ip.parse().unwrap(), false, ""), "{ip}");
        }
        for ip in ["::ffff:8.8.8.8", "::ffff:127.0.0.1", "2001:db8::1"] {
            assert!(!is_lan_ip(ip.parse().unwrap(), false, ""), "{ip}");
        }
        assert!(is_lan_ip("::ffff:100.64.1.5".parse().unwrap(), false, "lan_subnets=100.64.0.0/10\n"));
        assert!(is_lan_ip("::ffff:127.0.0.1".parse().unwrap(), true, ""));
        assert!(!is_lan_ip("::ffff:10.0.0.113".parse().unwrap(), true, ""));
    }
}

#[cfg(test)]
mod ssh_reload_tests {
    use super::reload_active_sshd_with;

    fn calls(ssh: &str, sshd: &str) -> Vec<String> {
        let mut reloads = Vec::new();
        reload_active_sshd_with(|args| {
            if args[0] == "show" {
                let info = if args[3] == "ssh.service" { ssh } else { sshd };
                return Some((true, info.to_string()));
            }
            reloads.push(args.join(" "));
            Some((true, String::new()))
        });
        reloads
    }

    #[test]
    fn reloads_only_running_ssh_server() {
        let inactive = "Id=ssh.service\nLoadState=loaded\nActiveState=inactive\n";
        let active = "Id=ssh.service\nLoadState=loaded\nActiveState=active\n";
        let missing = "Id=ssh.service\nLoadState=not-found\nActiveState=inactive\n";
        let other = "Id=sshd.service\nLoadState=loaded\nActiveState=active\n";
        assert!(calls(inactive, inactive).is_empty());
        assert_eq!(
            calls(active, active),
            vec!["--no-ask-password try-reload-or-restart ssh.service"]
        );
        assert_eq!(
            calls(missing, other),
            vec!["--no-ask-password try-reload-or-restart sshd.service"]
        );
    }

    #[test]
    fn keygen_does_not_order_itself_before_ssh_socket() {
        let unit = include_str!("../data/ammonite-link-keygen.service");
        let before: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("Before="))
            .flat_map(str::split_whitespace)
            .collect();
        assert!(!before.iter().any(|u| u.ends_with(".socket")));
        for service in ["ssh.service", "sshd.service", "sshd@.service"] {
            assert!(before.contains(&service));
        }
    }
}
