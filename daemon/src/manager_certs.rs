//! SSH certificate provisioning, renewal, revocation, config writing and password hardening.
use super::Manager;
use crate::proto::CertExchange;
use crate::Result;
use ammonite_ssh_config::ca::{
    self, now_unix, relay_command, SshConfigEntry, UserSignRequest, BOOTSTRAP_VALIDITY_SECS,
    NORMAL_VALIDITY_SECS, RENEW_BEFORE_SECS,
};
use ammonite_ssh_config::hosts::{local_user, Host};
use ammonite_ssh_config::link::Link;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct RenewReq {
    pub user_pubkey: String,
    pub addresses: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct RenewReply {
    pub cert: String,
    pub serial: u64,
    pub valid_until: u64,
    pub host_ca_pub: Option<String>,
}

impl Manager {
    pub(super) fn local_addresses(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(lans) = ammonite_ssh_config::discovery::lan_interfaces() {
            for l in lans {
                let s = l.ip.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        if self.cfg.loopback && !out.iter().any(|x| x == "127.0.0.1") {
            out.push("127.0.0.1".into());
        }
        out
    }

    pub(super) fn local_host_principals(&self, peer_id_hint: Option<&str>) -> Vec<String> {
        let mut p = Vec::new();
        let mut push = |s: String| {
            let t = s.trim();
            if !t.is_empty() && !p.iter().any(|x: &String| x.eq_ignore_ascii_case(t)) {
                p.push(t.to_string());
            }
        };
        if !self.cfg.host.is_empty() {
            push(self.cfg.host.clone());
            if !self.cfg.host.contains('.') {
                push(format!("{}.local", self.cfg.host));
            }
        }
        if !self.cfg.name.is_empty()
            && self
                .cfg
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            push(self.cfg.name.to_ascii_lowercase());
        }
        for a in self.local_addresses() {
            push(a);
        }
        if let Some(id) = peer_id_hint {
            push(format!("ammonite-link-{id}"));
        }
        drop(push);
        if p.is_empty() {
            p.push("localhost".into());
        }
        p
    }

    /// Ensure local ~/.ssh/id_ed25519 exists and return (priv_path, pubkey).
    pub(super) fn ensure_user_key(&self) -> Result<(std::path::PathBuf, String)> {
        ca::ensure_user_ed25519(self.cfg.store.dir())
    }

    /// Sign our own host key if CA is available.
    pub(super) fn refresh_local_host_cert(&self) {
        let Some(ca) = &self.cfg.ca else { return };
        let my_id = self
            .identity()
            .ok()
            .map(|(id, _)| crate::crypto::id_of(&id.public()));
        let principals = self.local_host_principals(my_id.as_deref());
        let _ = ca.sign_host_key(&principals, NORMAL_VALIDITY_SECS);
    }

    /// Mint bootstrap (5m, LAN IP-pinned) + normal (24h, VPN-friendly unless restricted) certs for a peer.
    pub(super) fn mint_certs_for_peer(
        &self,
        peer_id: &str,
        peer_user_pubkey: &str,
        peer_ip: IpAddr,
        shell: bool,
        restrict_ip: bool,
        peer_addrs: &[String],
    ) -> Result<CertExchange> {
        let Some(ca) = &self.cfg.ca else {
            return Ok(CertExchange::default());
        };
        let forced = if shell {
            None
        } else {
            Some(relay_command(peer_id))
        };
        // Short-lived bootstrap cert ALWAYS pins to the peer's LAN IP.
        let boot = ca.sign_user_key(&UserSignRequest {
            peer_id: peer_id.into(),
            pubkey: peer_user_pubkey.into(),
            validity_secs: BOOTSTRAP_VALIDITY_SECS,
            source_addresses: vec![peer_ip.to_string()],
            forced_command: forced.clone(),
        })?;
        // Normal 24h cert: no source-address by default (VPN-friendly);
        // pinned only when per-host ssh_restrict_ip is enabled.
        let sources = if restrict_ip {
            let mut s = vec![peer_ip.to_string()];
            for a in peer_addrs {
                if a.parse::<IpAddr>().is_ok() && !s.contains(a) {
                    s.push(a.clone());
                }
            }
            s
        } else {
            Vec::new()
        };
        let norm = ca.sign_user_key(&UserSignRequest {
            peer_id: peer_id.into(),
            pubkey: peer_user_pubkey.into(),
            validity_secs: NORMAL_VALIDITY_SECS,
            source_addresses: sources,
            forced_command: forced,
        })?;
        Ok(CertExchange {
            bootstrap_cert: Some(boot.cert),
            cert: Some(norm.cert),
            serial: norm.serial,
            valid_until: norm.valid_until,
        })
    }

    /// Install a peer-signed user cert, @cert-authority known_hosts entry, and ~/.ssh/config Host block.
    pub(super) fn install_peer_cert_and_config(
        &self,
        h: &Host,
        l: &Link,
        cert_text: &str,
        host_ca_pub: Option<&str>,
    ) -> Result<()> {
        let dir = self.cfg.store.dir();
        let (priv_path, _) = self.ensure_user_key()?;
        let cert_path = ca::write_user_cert(dir, &l.peer_id, cert_text)?;

        let mut patterns = Vec::new();
        let mut add = |s: &str| {
            let t = s.trim();
            if !t.is_empty() && !patterns.iter().any(|x: &String| x.eq_ignore_ascii_case(t)) {
                patterns.push(t.to_string());
            }
        };
        add(&h.address);
        if !l.peer_host.is_empty() {
            add(&l.peer_host);
            if !l.peer_host.contains('.') {
                add(&format!("{}.local", l.peer_host));
            }
        }
        for a in &h.addresses {
            add(a);
        }
        for a in &h.aliases {
            add(a);
        }
        if let Some(alias) = &l.ssh_host_alias {
            add(alias);
        }
        if let Some(ca_pub) = host_ca_pub {
            ca::set_known_hosts_ca(dir, &l.peer_id, &patterns, Some(ca_pub))?;
        }

        let mut aliases = Vec::new();
        let mut add_alias = |s: &str| {
            let t = s.trim();
            if !t.is_empty()
                && !t.chars().any(|c| c.is_whitespace() || c.is_control())
                && !aliases.iter().any(|x: &String| x.eq_ignore_ascii_case(t))
            {
                aliases.push(t.to_string());
            }
        };
        let slug: String = h
            .name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
            .collect();
        let slug = slug.trim_matches('-');
        if !slug.is_empty() {
            add_alias(slug);
        }
        if !l.peer_host.is_empty() {
            add_alias(&l.peer_host);
            if !l.peer_host.contains('.') {
                add_alias(&format!("{}.local", l.peer_host));
            }
        }
        add_alias(&h.address);
        for a in &h.addresses {
            add_alias(a);
        }

        ca::set_ssh_config_host(
            dir,
            &l.peer_id,
            Some(&SshConfigEntry {
                aliases,
                hostname: h.address.clone(),
                user: h.user.clone(),
                port: h.port,
                identity_file: priv_path,
                certificate_file: cert_path,
            }),
        )
    }

    /// Handle an incoming cert_renew request from an already-authenticated paired peer.
    pub(super) fn handle_cert_renew(
        &self,
        peer_id: &str,
        from: Option<IpAddr>,
        payload: &str,
    ) -> Result<String> {
        let Some((h, l)) = self.by_peer(peer_id) else {
            return Err("unpaired".into());
        };
        let Some(ca) = &self.cfg.ca else {
            return Err("no-ca".into());
        };
        let req: RenewReq = serde_json::from_str(payload).map_err(|_| "bad-request")?;
        let pubkey = if req.user_pubkey.trim().is_empty() {
            l.peer_ssh_key
                .clone()
                .ok_or_else(|| "no-key".to_string())?
        } else {
            req.user_pubkey
        };

        // Update peer addresses if new ones were reported.
        let mut addrs = h.addresses.clone();
        if !addrs.contains(&h.address) {
            addrs.push(h.address.clone());
        }
        for a in &req.addresses {
            if a.parse::<IpAddr>().is_ok() && !addrs.contains(a) {
                addrs.push(a.clone());
            }
        }
        if let Some(ip) = from {
            let s = ip.to_string();
            if !addrs.contains(&s) {
                addrs.push(s);
            }
        }

        let sources = if l.ssh_restrict_ip {
            addrs
                .iter()
                .filter(|a| a.parse::<IpAddr>().is_ok())
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let forced = if l.ssh_shell_access {
            None
        } else {
            Some(relay_command(peer_id))
        };
        let signed = ca.sign_user_key(&UserSignRequest {
            peer_id: peer_id.into(),
            pubkey: pubkey.clone(),
            validity_secs: NORMAL_VALIDITY_SECS,
            source_addresses: sources,
            forced_command: forced,
        })?;
        // Ensure principal entry matches current shell setting.
        let _ = ca.set_peer_access(peer_id, &local_user(), l.ssh_shell_access, true, None);
        self.refresh_local_host_cert();
        let host_ca_pub = ca.ensure_ca().ok().map(|k| k.host_ca_pub);

        // Remember latest user pubkey & addresses for KRL / future renewals.
        let hid = h.stable_id();
        let _ = self.cfg.store.update_host(&hid, |host| {
            host.addresses = addrs.clone();
            if let Some(link) = host.link.as_mut() {
                link.peer_ssh_key = Some(pubkey.clone());
            }
            Ok(())
        });

        serde_json::to_string(&RenewReply {
            cert: signed.cert,
            serial: signed.serial,
            valid_until: signed.valid_until,
            host_ca_pub,
        })
        .map_err(|e| e.to_string())
    }

    /// Ask a paired peer over the authenticated Link channel to renew our user certificate.
    pub fn renew_cert_for_host(&self, host_id: &str) -> Result<u64> {
        let (h, l) = self.by_host(host_id)?;
        let (_, user_pub) = self.ensure_user_key()?;
        let req = RenewReq {
            user_pubkey: user_pub,
            addresses: self.local_addresses(),
        };
        let payload = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        let raw = self.request(&h, &l, "cert_renew", &payload, None)?;
        let reply: RenewReply =
            serde_json::from_str(&raw).map_err(|_| format!("Certificate renewal failed: {raw}"))?;
        let info = ca::inspect_cert(&reply.cert)?;
        let ca_pub = reply.host_ca_pub.as_deref().or(l.peer_host_ca.as_deref());
        self.install_peer_cert_and_config(&h, &l, &reply.cert, ca_pub)?;
        self.cfg.store.update_host(&h.stable_id(), |host| {
            if let Some(link) = host.link.as_mut() {
                link.cert_valid_until = info.valid_before;
                link.cert_serial = info.serial;
                if let Some(hc) = &reply.host_ca_pub {
                    link.peer_host_ca = Some(hc.clone());
                }
            }
            Ok(())
        })?;
        self.changed();
        Ok(info.valid_before)
    }

    /// Verify a passwordless certificate SSH login to a peer; if it succeeds,
    /// mark ssh_cert_verified and disable password auth on this machine via the CA helper.
    pub(super) fn verify_cert_login_and_harden(self: &Arc<Self>, host_id: String) {
        let m = self.clone();
        std::thread::spawn(move || {
            let Ok((h, l)) = m.by_host(&host_id) else {
                return;
            };
            let dir = m.cfg.store.dir();
            let priv_p = dir.join("id_ed25519");
            let Ok(cert_p) = ca::user_cert_path(dir, &l.peer_id) else {
                return;
            };
            if !priv_p.exists() || !cert_p.exists() {
                return;
            }
            let kh = dir.join("known_hosts");
            let ok = Command::new("/usr/bin/ssh")
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "PasswordAuthentication=no",
                    "-o",
                    "KbdInteractiveAuthentication=no",
                    "-o",
                    "ConnectTimeout=5",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                ])
                .arg(format!("UserKnownHostsFile={}", kh.display()))
                .args(["-o"])
                .arg(format!("CertificateFile={}", cert_p.display()))
                .args(["-i"])
                .arg(&priv_p)
                .args(["-p", &h.port.to_string()])
                .arg(format!("{}@{}", h.user, h.address))
                .arg("true")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                let _ = m.cfg.store.update_host(&host_id, |host| {
                    if let Some(link) = host.link.as_mut() {
                        link.ssh_cert_verified = true;
                    }
                    Ok(())
                });
                if let Some(ca) = &m.cfg.ca {
                    let _ = ca.set_password_auth(false);
                }
                m.changed();
            }
        });
    }

    /// Background thread that renews certificates before expiry while paired.
    pub(super) fn start_cert_renewer(self: &Arc<Self>) {
        let m = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(600));
            let now = now_unix();
            for (h, l) in m.paired() {
                if l.cert_valid_until > 0 && l.cert_valid_until <= now + RENEW_BEFORE_SECS {
                    let _ = m.renew_cert_for_host(&h.stable_id());
                }
            }
            if !m.paired().is_empty() {
                m.refresh_local_host_cert();
            }
        });
    }
}
