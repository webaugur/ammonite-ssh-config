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
    /// All names and addresses certified for the requesting host.
    pub host_principals: Vec<String>,
    /// Local SSH aliases the requester uses for the answering host.
    pub requested_aliases: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct RenewReply {
    pub cert: String,
    pub serial: u64,
    pub valid_until: u64,
    pub host_ca_pub: Option<String>,
    pub host_principals: Vec<String>,
}

const MAX_HOST_NAMES: usize = 128;

pub(super) fn valid_host_name(t: &str) -> bool {
    if t.parse::<IpAddr>().is_ok() {
        return true;
    }
    !t.is_empty()
        && t.len() <= 253
        && !t.starts_with(['-', '.'])
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

pub(super) fn add_name(out: &mut Vec<String>, name: &str) {
    let t = name.trim();
    if valid_host_name(t) && out.len() < MAX_HOST_NAMES && !out.iter().any(|x| x == t) {
        out.push(t.to_string());
    }
}

fn clean_names(names: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for n in names {
        add_name(&mut out, n);
    }
    out
}

fn add_host_names(out: &mut Vec<String>, host: &str) {
    let host = host.trim().trim_end_matches('.');
    if !valid_host_name(host) || host.parse::<IpAddr>().is_ok() {
        return;
    }
    let short = host.split('.').next().unwrap_or("");
    for n in [short.to_ascii_lowercase(), short.to_string()] {
        add_name(out, &n);
    }
    for n in [short.to_ascii_lowercase(), short.to_string()] {
        add_name(out, &format!("{n}.local"));
    }
    if host.contains('.') {
        add_name(out, &host.to_ascii_lowercase());
        add_name(out, host);
    }
}

fn stored_names(l: &Link, key: &str) -> Vec<String> {
    l.extra
        .get(key)
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_default()
}

fn fqdns_from_hosts(text: &str, short: &str) -> Vec<String> {
    let mut out = Vec::new();
    if short.is_empty() {
        return out;
    }
    for line in text.lines() {
        let f: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if f.len() < 2 {
            continue;
        }
        let names = &f[1..];
        if names.iter().any(|n| {
            n.eq_ignore_ascii_case(short)
                || n.split('.')
                    .next()
                    .is_some_and(|x| x.eq_ignore_ascii_case(short))
        }) {
            for n in names {
                if n.contains('.')
                    && !n.to_ascii_lowercase().ends_with(".local")
                    && n.split('.')
                        .next()
                        .is_some_and(|x| x.eq_ignore_ascii_case(short))
                {
                    add_name(&mut out, n);
                }
            }
        }
    }
    out
}

fn certificate_addresses(json: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return out;
    };
    for i in v.as_array().into_iter().flatten() {
        let Some(name) = i["ifname"].as_str() else {
            continue;
        };
        if name == "lo"
            || [
                "docker", "virbr", "br-", "veth", "podman", "cni", "flannel", "vxlan",
            ]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        let up = i["flags"]
            .as_array()
            .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP")));
        if !up || i["operstate"].as_str() == Some("DOWN") {
            continue;
        }
        for a in i["addr_info"].as_array().into_iter().flatten() {
            if ["temporary", "tentative", "dadfailed", "deprecated"]
                .iter()
                .any(|k| a[*k].as_bool() == Some(true))
            {
                continue;
            }
            let Some(ip) = a["local"].as_str().and_then(|x| x.parse::<IpAddr>().ok()) else {
                continue;
            };
            let link_local = match ip {
                IpAddr::V4(x) => x.is_link_local(),
                IpAddr::V6(x) => (x.segments()[0] & 0xffc0) == 0xfe80,
            };
            if !link_local && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                add_name(&mut out, &ip.to_string());
            }
        }
    }
    out
}

fn contains_name(names: &[String], n: &str) -> bool {
    names.iter().any(|x| x.eq_ignore_ascii_case(n))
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

    fn my_link_id(&self) -> Option<String> {
        self.identity()
            .ok()
            .map(|(id, _)| crate::crypto::id_of(&id.public()))
    }

    pub(super) fn local_host_principals(&self, peer_id_hint: Option<&str>) -> Vec<String> {
        let mut p = Vec::new();
        add_host_names(&mut p, &self.cfg.host);
        let short = self.cfg.host.split('.').next().unwrap_or("");
        if !self.cfg.loopback {
            let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
            for n in fqdns_from_hosts(&hosts, short) {
                add_name(&mut p, &n);
            }
            let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            for line in resolv.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() == 2 && f[0] == "domain" && !short.is_empty() {
                    add_name(&mut p, &format!("{}.{}", short.to_ascii_lowercase(), f[1]));
                }
            }
        }
        if valid_host_name(&self.cfg.name) && self.cfg.name.parse::<IpAddr>().is_err() {
            add_name(&mut p, &self.cfg.name.to_ascii_lowercase());
            add_name(&mut p, &self.cfg.name);
        }
        for a in self.local_addresses() {
            add_name(&mut p, &a);
        }
        // The lab also connects over IPv6 and private VPN interfaces.
        if !self.cfg.loopback {
            if let Ok(json) = ammonite_ssh_config::discovery::run_bounded(
                Command::new("/usr/bin/ip").args(["-j", "addr", "show"]),
                Duration::from_secs(3),
            ) {
                for a in certificate_addresses(&json) {
                    add_name(&mut p, &a);
                }
            }
        }
        if let Some(id) = peer_id_hint {
            add_name(&mut p, &format!("ammonite-link-{id}"));
        }

        let paired = self.paired();
        let other: Vec<String> = paired
            .iter()
            .flat_map(|(_, l)| stored_names(l, "host_principals"))
            .collect();
        if !self.cfg.loopback {
            let base = p.clone();
            for group in self.cfg.store.config_alias_groups() {
                if group.iter().any(|n| contains_name(&base, n))
                    && !group.iter().any(|n| contains_name(&other, n))
                {
                    for n in group {
                        if n.parse::<IpAddr>().is_err() {
                            add_name(&mut p, &n);
                        }
                    }
                }
            }
        }
        for (_, l) in &paired {
            for n in stored_names(l, "requested_host_principals") {
                if !contains_name(&other, &n) {
                    add_name(&mut p, &n);
                }
            }
        }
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
        let my_id = self.my_link_id();
        let principals = self.local_host_principals(my_id.as_deref());
        if let Err(e) = ca.sign_host_key(&principals, NORMAL_VALIDITY_SECS) {
            eprintln!("WARN: Cannot renew the SSH host certificate: {e}");
        }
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

    /// SSH config aliases associated with a paired peer by its host key or by
    /// names that the authenticated peer advertised.
    fn configured_peer_aliases(&self, h: &Host, l: &Link) -> Vec<String> {
        let advertised = stored_names(l, "host_principals");
        if advertised.is_empty() {
            return Vec::new();
        }
        // Keep sending previously accepted aliases so the peer retains them.
        let found = self.ssh_aliases_for_peer(h, &advertised);
        clean_names(&found)
    }

    fn peer_principals(&self, h: &Host, l: &Link) -> Vec<String> {
        let advertised = clean_names(&stored_names(l, "host_principals"));
        let mut p = Vec::new();
        if !advertised.is_empty() {
            p = advertised;
        } else {
            // Compatibility with peers that predate principal exchange.
            add_host_names(&mut p, &l.peer_host);
            add_host_names(&mut p, &h.name);
            add_name(&mut p, &h.address);
            for a in h.addresses.iter().chain(h.aliases.iter()) {
                add_name(&mut p, a);
            }
            if let Some(a) = &l.ssh_host_alias {
                add_name(&mut p, a);
            }
        }
        p
    }

    /// Save the authoritative list received from an authenticated peer.
    fn remember_peer_principals(
        &self,
        h: &Host,
        names: &[String],
        from: Option<IpAddr>,
    ) -> Result<Host> {
        let names = clean_names(names);
        if names.is_empty() {
            return Ok(h.clone());
        }
        let Some(l) = &h.link else {
            return Ok(h.clone());
        };
        if stored_names(l, "host_principals") == names {
            return Ok(h.clone());
        }
        self.cfg.store.update_host(&h.stable_id(), |host| {
            apply_peer_principals(host, &names, from);
            Ok(())
        })
    }

    fn write_peer_ssh_entries(&self, h: &Host, l: &Link, host_ca_pub: Option<&str>) -> Result<()> {
        let dir = self.cfg.store.dir();
        let (priv_path, _) = self.ensure_user_key()?;
        let cert_path = ca::user_cert_path(dir, &l.peer_id)?;
        if !cert_path.exists() {
            return Ok(());
        }
        let patterns = self.peer_principals(h, l);
        // Avoid rewriting files on every periodic synchronization.
        let config_before = std::fs::read(dir.join("config")).ok();
        let known_before = std::fs::read(dir.join("known_hosts")).ok();
        let expected_host = format!("Host {}", patterns.join(" "));
        let begin = format!("# BEGIN ammonite-link {}", l.peer_id);
        let config_text =
            String::from_utf8_lossy(config_before.as_deref().unwrap_or(&[])).to_string();
        let mut lines = config_text.lines();
        let mut block = Vec::new();
        let mut inside = false;
        for line in lines.by_ref() {
            if line == begin {
                inside = true;
                continue;
            }
            if inside {
                if line == format!("# END ammonite-link {}", l.peer_id) {
                    break;
                }
                if ammonite_ssh_config::mac_config::parse_mac_comment(line).is_none() {
                    block.push(line.trim().to_string());
                }
            }
        }
        let mut expected = vec![
            expected_host,
            format!("HostName {}", h.address),
            format!("User {}", h.user),
        ];
        if h.port != 22 {
            expected.push(format!("Port {}", h.port));
        }
        expected.push(format!("IdentityFile {}", priv_path.display()));
        expected.push(format!("CertificateFile {}", cert_path.display()));
        expected.push("IdentitiesOnly yes".into());

        let ca_pub = host_ca_pub.or(l.peer_host_ca.as_deref());
        if let Some(ca_pub) = ca_pub {
            let tag = format!("ammonite-link-ca:{}", l.peer_id);
            let known = String::from_utf8_lossy(known_before.as_deref().unwrap_or(&[]));
            let existing = known
                .lines()
                .find(|line| line.split_whitespace().last() == Some(tag.as_str()))
                .unwrap_or("");
            let f: Vec<&str> = existing.split_whitespace().collect();
            let key: Vec<&str> = ca_pub.split_whitespace().collect();
            let current: Vec<&str> = f.get(1).map(|x| x.split(',').collect()).unwrap_or_default();
            let wanted_owned = known_patterns(&patterns);
            let same_names = current.len() == wanted_owned.len()
                && current
                    .iter()
                    .zip(wanted_owned.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b));
            let same_key = key.len() >= 2 && f.len() >= 4 && f[2] == key[0] && f[3] == key[1];
            if !(same_names && same_key) {
                ca::set_known_hosts_ca(dir, &l.peer_id, &wanted_owned, Some(ca_pub))?;
            }
        }
        if block == expected {
            return Ok(());
        }
        ca::set_ssh_config_host(
            dir,
            &l.peer_id,
            Some(&SshConfigEntry {
                aliases: patterns,
                hostname: h.address.clone(),
                user: h.user.clone(),
                port: h.port,
                identity_file: priv_path,
                certificate_file: cert_path,
            }),
        )
    }

    /// Install a peer-signed user cert, @cert-authority known_hosts entry, and ~/.ssh/config Host block.
    pub(super) fn install_peer_cert_and_config(
        &self,
        h: &Host,
        l: &Link,
        cert_text: &str,
        host_ca_pub: Option<&str>,
    ) -> Result<()> {
        ca::write_user_cert(self.cfg.store.dir(), &l.peer_id, cert_text)?;
        self.write_peer_ssh_entries(h, l, host_ca_pub)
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
        if !req.host_principals.is_empty() {
            let requested: Vec<String> = clean_names(&req.requested_aliases)
                .into_iter()
                .filter(|n| n.parse::<IpAddr>().is_err())
                .collect();
            if stored_names(&l, "requested_host_principals") != requested {
                self.cfg.store.update_host(&h.stable_id(), |host| {
                    if let Some(link) = host.link.as_mut() {
                        link.extra.insert(
                            "requested_host_principals".into(),
                            serde_json::json!(requested),
                        );
                    }
                    Ok(())
                })?;
            }
        }
        self.refresh_local_host_cert();
        let host_ca_pub = ca.ensure_ca().ok().map(|k| k.host_ca_pub);

        // Remember latest user pubkey & addresses for KRL / future renewals.
        let hid = h.stable_id();
        let incoming = clean_names(&req.host_principals);
        let saved = self.cfg.store.update_host(&hid, |host| {
            if incoming.is_empty() {
                host.addresses = addrs.clone();
            } else {
                apply_peer_principals(host, &incoming, from);
            }
            if let Some(link) = host.link.as_mut() {
                link.peer_ssh_key = Some(pubkey.clone());
            }
            Ok(())
        })?;
        if !incoming.is_empty() {
            if let Some(saved_link) = saved.link.as_ref() {
                self.write_peer_ssh_entries(&saved, saved_link, None)?;
            }
            if saved != h {
                self.changed();
            }
        }
        let host_principals = self.local_host_principals(self.my_link_id().as_deref());

        serde_json::to_string(&RenewReply {
            cert: signed.cert,
            serial: signed.serial,
            valid_until: signed.valid_until,
            host_ca_pub,
            host_principals,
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
            host_principals: self.local_host_principals(self.my_link_id().as_deref()),
            requested_aliases: self.configured_peer_aliases(&h, &l),
        };
        let payload = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        let raw = self.request(&h, &l, "cert_renew", &payload, None)?;
        let reply: RenewReply =
            serde_json::from_str(&raw).map_err(|_| format!("Certificate renewal failed: {raw}"))?;
        let info = ca::inspect_cert(&reply.cert)?;
        let ca_pub = reply.host_ca_pub.as_deref().or(l.peer_host_ca.as_deref());
        let old_link = l.clone();
        let h = self.remember_peer_principals(&h, &reply.host_principals, None)?;
        let l = h.link.clone().ok_or("This host is no longer paired.")?;
        self.install_peer_cert_and_config(&h, &l, &reply.cert, ca_pub)?;
        // Upgrade path: the first exchange reveals the peer's names, which lets
        // us discover additional SSH aliases on this computer.
        if stored_names(&old_link, "host_principals").is_empty()
            && !stored_names(&l, "host_principals").is_empty()
            && self
                .configured_peer_aliases(&h, &l)
                .iter()
                .any(|n| !stored_names(&l, "host_principals").contains(n))
        {
            return self.renew_cert_for_host(&h.stable_id());
        }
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
        let m = Arc::downgrade(self);
        std::thread::spawn(move || {
            let Some(initial) = m.upgrade() else { return };
            // Loopback test managers keep the original periodic schedule.
            let loopback = initial.cfg.loopback;
            drop(initial);
            let mut previous: Option<Vec<String>> = None;
            let mut pending: std::collections::HashSet<String> = Default::default();
            let mut attempted: std::collections::HashMap<String, Vec<String>> = Default::default();
            let mut elapsed: u64 = 0;
            let mut last_periodic: u64 = 0;
            let mut retries: u64 = 0;
            let mut first = !loopback;
            loop {
                let step = if loopback {
                    600
                } else if first {
                    5
                } else {
                    30
                };
                std::thread::sleep(Duration::from_secs(step));
                let Some(m) = m.upgrade() else { return };
                elapsed += step;
                retries += step;
                let now = now_unix();
                let paired = m.paired();
                let current = m.local_host_principals(m.my_link_id().as_deref());
                let changed = !loopback && previous.as_ref() != Some(&current);
                let periodic = loopback || elapsed.saturating_sub(last_periodic) >= 600;
                if !paired.is_empty() && (changed || periodic) {
                    m.refresh_local_host_cert();
                }
                if changed {
                    for (_, l) in &paired {
                        pending.insert(l.peer_id.clone());
                    }
                }
                if !loopback {
                    previous = Some(current);
                }
                let retry = changed || retries >= 120;
                for (h, l) in &paired {
                    let extras = if loopback {
                        Vec::new()
                    } else {
                        m.configured_peer_aliases(h, l)
                    };
                    let known = stored_names(&l, "host_principals");
                    let new_alias = extras.iter().any(|n| !known.contains(n))
                        && attempted.get(&l.peer_id) != Some(&extras);
                    let expiring =
                        l.cert_valid_until > 0 && l.cert_valid_until <= now + RENEW_BEFORE_SECS;
                    let due = pending.contains(&l.peer_id) && retry;
                    if due || new_alias || (periodic && expiring) {
                        attempted.insert(l.peer_id.clone(), extras);
                        if m.renew_cert_for_host(&h.stable_id()).is_ok() {
                            pending.remove(&l.peer_id);
                        } else if !loopback {
                            pending.insert(l.peer_id.clone());
                        }
                    }
                }
                if retry {
                    retries = 0;
                }
                if periodic {
                    last_periodic = elapsed;
                }
                first = false;
            }
        });
    }
}

fn known_patterns(patterns: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in patterns {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(p)) {
            out.push(p.clone());
        }
    }
    out
}

pub(super) fn apply_peer_principals(host: &mut Host, names: &[String], from: Option<IpAddr>) {
    let Some(link) = host.link.as_mut() else {
        return;
    };
    let previous = stored_names(link, "host_principals");
    let ips: Vec<String> = names
        .iter()
        .filter(|n| n.parse::<IpAddr>().is_ok())
        .cloned()
        .collect();
    if !ips.is_empty() {
        if host.address.parse::<IpAddr>().is_ok() && !ips.contains(&host.address) {
            let source = from
                .map(|ip| ip.to_canonical().to_string())
                .filter(|ip| ips.contains(ip));
            host.address = source
                .or_else(|| {
                    ips.iter()
                        .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
                        .cloned()
                })
                .unwrap_or_else(|| ips[0].clone());
        }
        host.addresses = ips;
    }
    host.aliases
        .retain(|a| !previous.contains(a) && !names.contains(a));
    for n in names {
        if !host.aliases.contains(n) {
            host.aliases.push(n.clone());
        }
    }
    link.extra
        .insert("host_principals".into(), serde_json::json!(names));
}

#[cfg(test)]
mod principal_tests {
    use super::*;

    #[test]
    fn host_names_keep_original_and_lowercase_forms() {
        let mut p = Vec::new();
        add_host_names(&mut p, "Thumper");
        assert_eq!(p, ["thumper", "Thumper", "thumper.local", "Thumper.local"]);
        let mut p = Vec::new();
        add_host_names(&mut p, "Thumper.example.org");
        assert!(p.contains(&"thumper".to_string()));
        assert!(p.contains(&"Thumper.example.org".to_string()));
        let mut p = Vec::new();
        add_host_names(&mut p, "10.0.0.30");
        assert!(p.is_empty());
        assert_eq!(
            fqdns_from_hosts(
                "127.0.1.1 Thumper.example.org Thumper\n10.0.0.1 other.example.org\n",
                "Thumper"
            ),
            ["Thumper.example.org"]
        );
    }

    #[test]
    fn certificate_addresses_include_lan_vpn_and_stable_ipv6() {
        let json = serde_json::json!([
            {"ifname":"lo","flags":["UP"],"addr_info":[{"local":"127.0.0.1"}]},
            {"ifname":"enp0s25","flags":["UP"],"addr_info":[
                {"local":"10.0.0.30"},
                {"local":"2001:db8::30"},
                {"local":"2001:db8::99","temporary":true},
                {"local":"fe80::1"}
            ]},
            {"ifname":"zt123","flags":["UP"],"addr_info":[{"local":"fd00::30"}]},
            {"ifname":"docker0","flags":["UP"],"addr_info":[{"local":"172.17.0.1"}]},
            {"ifname":"wlan0","flags":["UP"],"operstate":"DOWN","addr_info":[{"local":"192.0.2.1"}]}
        ]);
        assert_eq!(
            certificate_addresses(&json.to_string()),
            ["10.0.0.30", "2001:db8::30", "fd00::30"]
        );
        assert_eq!(
            clean_names(&[
                "ok".into(),
                "*".into(),
                "!bad".into(),
                "a,b".into(),
                "a b".into()
            ]),
            ["ok"]
        );
    }

    #[test]
    fn changed_peer_addresses_replace_old_addresses() {
        let mut h = Host::new(
            "Thumper",
            "10.0.0.30",
            22,
            "user",
            ammonite_ssh_config::hosts::Source::Saved,
        );
        h.link = Some(Link::default());
        h.aliases.push("custom".into());
        apply_peer_principals(&mut h, &["thumper".into(), "10.0.0.30".into()], None);
        apply_peer_principals(&mut h, &["thumper".into(), "10.0.0.31".into()], None);
        assert_eq!(h.address, "10.0.0.31");
        assert_eq!(h.addresses, ["10.0.0.31"]);
        assert_eq!(h.aliases, ["custom", "thumper", "10.0.0.31"]);
    }
}
