//! Data and actions for the Chain Link top-panel menu.
use super::*;
use gio::prelude::*;
use ammonite_ssh_config::ca;
use std::collections::BTreeSet;

#[derive(Clone, Default)]
struct Machine {
    id: String,
    hosts: Vec<Host>,
    keys: BTreeSet<String>,
    link_id: String,
    peer: Option<Peer>,
    local: bool,
}

pub(super) const POWEROFF_ACK: &str = "chain-link: poweroff accepted";

fn pub_key(s: &str) -> Option<String> {
    let f: Vec<&str> = s.split_whitespace().collect();
    if f.len() >= 2 {
        Some(format!("{} {}", f[0], f[1]))
    } else {
        None
    }
}

struct Known {
    hosts: String,
    key: String,
}

fn known_hosts(dir: &std::path::Path) -> Vec<Known> {
    let text = std::fs::read_to_string(dir.join("known_hosts")).unwrap_or_default();
    let mut out = Vec::new();
    let mut revoked = BTreeSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() || f[0].starts_with('#') {
            continue;
        }
        if f[0] == "@revoked" {
            if f.len() >= 4 {
                revoked.insert(format!("{} {}", f[2], f[3]));
            }
            continue;
        }
        if f[0].starts_with('@') || f.len() < 3 {
            continue;
        }
        out.push(Known {
            hosts: f[0].to_string(),
            key: format!("{} {}", f[1], f[2]),
        });
    }
    out.retain(|k| !revoked.contains(&k.key));
    out
}

fn host_matches(pattern: &str, name: &str) -> bool {
    if let Some(h) = pattern.strip_prefix("|1|") {
        use base64::Engine;
        use hmac::{Hmac, Mac};
        let f: Vec<&str> = h.split('|').collect();
        if f.len() != 2 {
            return false;
        }
        let b = base64::engine::general_purpose::STANDARD;
        let (Ok(salt), Ok(want)) = (b.decode(f[0]), b.decode(f[1])) else {
            return false;
        };
        return Hmac::<sha1::Sha1>::new_from_slice(&salt)
            .map(|mut m| {
                m.update(name.as_bytes());
                m.verify_slice(&want).is_ok()
            })
            .unwrap_or(false);
    }
    pattern
        .split(',')
        .any(|p| !p.starts_with('!') && p.eq_ignore_ascii_case(name))
}

fn keys_for(known: &[Known], h: &Host) -> Vec<String> {
    let mut names = vec![h.known_name()];
    if h.host_key_alias.is_none() {
        let suffix = |a: &str| {
            if h.port == 22 {
                a.to_ascii_lowercase()
            } else {
                format!("[{}]:{}", a.to_ascii_lowercase(), h.port)
            }
        };
        for a in h.aliases.iter().chain(h.addresses.iter()) {
            names.push(suffix(a));
        }
        names.push(suffix(&h.name));
    }
    if let Some(l) = &h.link {
        if let Some(a) = &l.ssh_host_alias {
            names.push(a.clone());
        }
        names.push(format!("ammonite-link-{}", l.peer_id));
    }
    names.sort();
    names.dedup();
    known
        .iter()
        .filter(|k| names.iter().any(|n| host_matches(&k.hosts, n)))
        .map(|k| format!("key:{}", k.key))
        .collect()
}

fn same(a: &Machine, b: &Machine) -> bool {
    if !a.link_id.is_empty() && !b.link_id.is_empty() && a.link_id != b.link_id {
        return false;
    }
    a.keys.intersection(&b.keys).next().is_some()
}

fn merge(a: &mut Machine, b: Machine) {
    a.hosts.extend(b.hosts);
    a.keys.extend(b.keys);
    if a.link_id.is_empty() {
        a.link_id = b.link_id;
    }
    if a.peer.is_none() {
        a.peer = b.peer;
    }
    a.local |= b.local;
}

fn add(list: &mut Vec<Machine>, mut m: Machine) {
    // Prefer linking an advertised identity to all matching groups.
    let mut i = 0;
    while i < list.len() {
        if same(&list[i], &m) {
            let mut old = list.remove(i);
            merge(&mut old, m);
            m = old;
        } else {
            i += 1;
        }
    }
    list.push(m);
}

fn cert_state(dir: &std::path::Path, l: &Link) -> std::result::Result<PathBuf, String> {
    let p = ca::user_cert_path(dir, &l.peer_id).map_err(|_| "No Link SSH certificate.".to_string())?;
    let text = std::fs::read_to_string(&p)
        .map_err(|_| "No Link SSH certificate for this machine.".to_string())?;
    if !dir.join("id_ed25519").is_file() {
        return Err("The local SSH key is missing.".into());
    }
    let c = ca::inspect_cert(&text).map_err(|_| "The Link SSH certificate is invalid.".to_string())?;
    let now = ca::now_unix();
    if c.cert_type != 1 || !c.principals.contains(&l.peer_id) {
        return Err("The Link SSH certificate is not valid for this machine.".into());
    }
    if now < c.valid_after {
        return Err("The Link SSH certificate is not valid yet.".into());
    }
    if now >= c.valid_before {
        return Err("The Link SSH certificate has expired.".into());
    }
    Ok(p)
}

impl Machine {
    fn paired(&self) -> Option<&Host> {
        self.hosts.iter().find(|h| h.link.is_some())
    }
    fn primary(&self) -> &Host {
        self.paired().unwrap_or(&self.hosts[0])
    }
    fn power_reason(&self, dir: &std::path::Path) -> String {
        if self.local {
            return "This is the local machine.".into();
        }
        match self.paired().and_then(|h| h.link.as_ref()) {
            None => "Pair this machine to power it down.".into(),
            Some(l) => cert_state(dir, l).err().unwrap_or_default(),
        }
    }
}

fn local_host(h: &Host, local_addrs: &[String], names: &[String]) -> bool {
    let a = h.address.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if a == "localhost"
        || a.parse::<IpAddr>()
            .map(|i| i.to_canonical().is_loopback() || i.is_unspecified())
            .unwrap_or(false)
    {
        return true;
    }
    local_addrs.iter().any(|x| x.eq_ignore_ascii_case(&a))
        || names.iter().any(|n| {
            let n = n.trim_end_matches('.').to_ascii_lowercase();
            !n.is_empty() && (a == n || a == format!("{n}.local"))
        })
}

pub(super) fn power_command(h: &Host, l: &Link, dir: &std::path::Path, local_id: &str) -> Result<std::process::Command> {
    use std::process::{Command, Stdio};
    h.validate()?;
    if !valid_id(local_id) {
        return Err("Local Link identity is unavailable.".into());
    }
    let cert = cert_state(dir, l)?;
    let mut c = Command::new("/usr/bin/ssh");
    c.args([
        "-F", "/dev/null",
        "-T",
        "-o", "BatchMode=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "PreferredAuthentications=publickey",
        "-o", "ConnectTimeout=5",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "IdentityAgent=none",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-o",
    ])
    .arg(format!("UserKnownHostsFile={}", ssh_quote(&dir.join("known_hosts").to_string_lossy())))
    .args(["-o"])
    .arg(format!("CertificateFile={}", ssh_quote(&cert.to_string_lossy())))
    .args(["-i"])
    .arg(dir.join("id_ed25519"))
    .args(["-l", &h.user, "-p", &h.port.to_string()]);
    if let Some(a) = h.host_key_alias.as_ref().or(l.ssh_host_alias.as_ref()) {
        c.arg("-o").arg(format!("HostKeyAlias={a}"));
    }
    c.arg(&h.address)
        .arg(format!("/usr/bin/ammonite-linkd --remote-poweroff {local_id}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(c)
}

fn ssh_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn run_limited(mut c: std::process::Command, secs: u64) -> Result<std::process::Output> {
    use std::io::Read;
    let mut child = c.spawn().map_err(|e| format!("Cannot start SSH: {e}"))?;
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let to = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let te = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });
    let end = Instant::now() + Duration::from_secs(secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("The remote machine did not answer in time.".into());
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e.to_string());
            }
        }
    };
    Ok(std::process::Output {
        status,
        stdout: to.join().unwrap_or_default(),
        stderr: te.join().unwrap_or_default(),
    })
}

static WAKING: std::sync::OnceLock<Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();

fn host_conflicts(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    let akeys: Vec<&str> = a.iter().filter_map(|k| k.strip_prefix("key:")).collect();
    let bkeys: Vec<&str> = b.iter().filter_map(|k| k.strip_prefix("key:")).collect();
    akeys.iter().any(|x| {
        let kind = x.split_whitespace().next();
        let same_kind: Vec<&str> = bkeys
            .iter()
            .copied()
            .filter(|y| y.split_whitespace().next() == kind)
            .collect();
        !same_kind.is_empty() && !same_kind.iter().any(|y| akeys.contains(y))
    })
}

fn advertised_names(h: &Host) -> Vec<String> {
    h.link
        .as_ref()
        .and_then(|l| l.extra.get("host_principals"))
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_default()
}

struct HostGroup {
    hosts: Vec<Host>,
    keys: BTreeSet<String>,
    link_id: String,
    local: bool,
}

impl HostGroup {
    fn new(h: Host, known: &[Known]) -> Self {
        let mut keys: BTreeSet<String> = keys_for(known, &h).into_iter().collect();
        let link_id = h
            .link
            .as_ref()
            .map(|l| l.peer_id.clone())
            .unwrap_or_default();
        if !link_id.is_empty() {
            keys.insert(format!("link:{link_id}"));
        }
        Self {
            hosts: vec![h],
            keys,
            link_id,
            local: false,
        }
    }

    fn compatible(&self, b: &Self) -> bool {
        (self.link_id.is_empty() || b.link_id.is_empty() || self.link_id == b.link_id)
            && !host_conflicts(&self.keys, &b.keys)
    }

    fn related(&self, b: &Self, groups: &[Vec<String>]) -> bool {
        if !self.compatible(b) {
            return false;
        }
        if self.keys.intersection(&b.keys).next().is_some() || (self.local && b.local) {
            return true;
        }
        self.hosts.iter().any(|x| {
            b.hosts.iter().any(|y| {
                let explicit = groups
                    .iter()
                    .any(|g| g.iter().any(|n| n == &x.name) && g.iter().any(|n| n == &y.name))
                    && x.port == y.port
                    && x.user == y.user;
                if explicit {
                    return true;
                }
                let adv_x = advertised_names(x);
                let adv_y = advertised_names(y);
                (x.port == y.port)
                    && ((!adv_x.is_empty()
                        && adv_x.iter().any(|n| {
                            n.eq_ignore_ascii_case(&y.name) || n.eq_ignore_ascii_case(&y.address)
                        }))
                        || (!adv_y.is_empty()
                            && adv_y.iter().any(|n| {
                                n.eq_ignore_ascii_case(&x.name)
                                    || n.eq_ignore_ascii_case(&x.address)
                            })))
            })
        })
    }
}

fn group_hosts(mut pending: Vec<HostGroup>, groups: &[Vec<String>]) -> Vec<HostGroup> {
    let mut changed = true;
    while changed {
        changed = false;
        'outer: for i in 0..pending.len() {
            for j in i + 1..pending.len() {
                if pending[i].related(&pending[j], groups) {
                    let b = pending.remove(j);
                    let a = &mut pending[i];
                    a.hosts.extend(b.hosts);
                    a.keys.extend(b.keys);
                    a.local |= b.local;
                    if a.link_id.is_empty() {
                        a.link_id = b.link_id;
                    }
                    changed = true;
                    break 'outer;
                }
            }
        }
    }
    pending
}

impl Manager {
    /// One entry per machine for "ammonite-link ctl hosts".
    pub fn listed_hosts(&self) -> Result<Vec<Host>> {
        let hosts = self.cfg.store.known_hosts_merged()?;
        let known = known_hosts(self.cfg.store.dir());
        let addrs = self.local_addresses();
        let names = vec![self.cfg.host.clone()];
        let mut local_keys = BTreeSet::new();
        if let Some(k) = std::fs::read_to_string(&self.cfg.host_key)
            .ok()
            .as_deref()
            .and_then(pub_key)
        {
            local_keys.insert(format!("key:{k}"));
        }
        let groups = hosts
            .into_iter()
            .map(|h| {
                let mut g = HostGroup::new(h, &known);
                g.local = g.hosts[0].link.is_none()
                    && (local_host(&g.hosts[0], &addrs, &names)
                        || g.keys.intersection(&local_keys).next().is_some());
                g
            })
            .collect();
        let grouped = group_hosts(groups, &self.cfg.store.config_alias_groups());
        Ok(grouped
            .into_iter()
            .map(|g| {
                let primary = g
                    .hosts
                    .iter()
                    .find(|h| h.link.is_some())
                    .or_else(|| g.hosts.iter().find(|h| h.source != Source::Config))
                    .unwrap_or(&g.hosts[0])
                    .clone();
                let mut out = primary;
                for h in &g.hosts {
                    for n in std::iter::once(&h.name).chain(h.aliases.iter()) {
                        if n != &out.name && !out.aliases.contains(n) {
                            out.aliases.push(n.clone());
                        }
                    }
                    for a in std::iter::once(&h.address).chain(h.addresses.iter()) {
                        if !out.addresses.contains(a) {
                            out.addresses.push(a.clone());
                        }
                    }
                }
                out
            })
            .collect())
    }

    pub(super) fn ssh_aliases_for_peer(&self, h: &Host, advertised: &[String]) -> Vec<String> {
        let known = known_hosts(self.cfg.store.dir());
        let mut base = h.clone();
        if let Some(l) = base.link.as_mut() {
            l.extra
                .insert("host_principals".into(), serde_json::json!(advertised));
        }
        let mut groups = vec![HostGroup::new(base, &known)];
        for c in self.cfg.store.configured_hosts() {
            groups.push(HostGroup::new(c, &known));
        }
        // Include other paired machines so an alias cannot silently be moved
        // from one paired identity to another.
        for other in self.cfg.store.saved_hosts().unwrap_or_default() {
            if other.link.is_some() && other.stable_id() != h.stable_id() {
                groups.push(HostGroup::new(other, &known));
            }
        }
        let config_groups = self.cfg.store.config_alias_groups();
        let grouped = group_hosts(groups, &config_groups);
        let id = h.link.as_ref().map(|l| l.peer_id.as_str()).unwrap_or("");
        let Some(g) = grouped.iter().find(|g| g.link_id == id) else {
            return Vec::new();
        };

        // Only request aliases from this peer's own group. If another paired
        // machine also names the alias, leave it alone.
        let mut out = Vec::new();
        for c in &g.hosts {
            if c.source != Source::Config {
                continue;
            }
            let mut candidates = vec![c.name.clone()];
            for group in &config_groups {
                if group.iter().any(|n| n == &c.name) {
                    candidates.extend(group.iter().cloned());
                }
            }
            for n in candidates {
                if n.parse::<IpAddr>().is_ok()
                    || n.starts_with("ammonite-link-")
                    || out.contains(&n)
                {
                    continue;
                }
                let other = self.paired().into_iter().any(|(o, l)| {
                    l.peer_id != id
                        && (l.peer_host.eq_ignore_ascii_case(&n)
                            || advertised_names(&o)
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(&n)))
                });
                if !other {
                    out.push(n);
                }
            }
        }
        out
    }
}

impl Manager {
    fn machines(&self) -> Result<(Vec<Machine>, String)> {
        let dir = self.cfg.store.dir();
        let st = self.status();
        let mut local_id = st.id.clone();
        if local_id.is_empty() {
            if let Ok((id, _)) = self.identity() {
                local_id = crypto::id_of(&id.public());
            }
        }
        let known = known_hosts(dir);
        let mut local_keys: BTreeSet<String> = BTreeSet::new();
        if !local_id.is_empty() {
            local_keys.insert(format!("link:{local_id}"));
        }
        for p in [
            self.cfg.host_key.as_path(),
            std::path::Path::new("/etc/ssh/ssh_host_ed25519_key.pub"),
            std::path::Path::new("/etc/ssh/ssh_host_ecdsa_key.pub"),
            std::path::Path::new("/etc/ssh/ssh_host_rsa_key.pub"),
        ] {
            if let Some(k) = std::fs::read_to_string(p).ok().as_deref().and_then(pub_key) {
                local_keys.insert(format!("key:{k}"));
            }
        }
        let addrs = self.local_addresses();
        let mut names = vec![
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_default()
                .trim()
                .to_string(),
            self.cfg.host.clone(),
        ];
        names.retain(|n| !n.is_empty());

        let mut list: Vec<Machine> = Vec::new();
        // Keep every ctl entry unless its Link identity or SSH host key proves
        // that it is the same machine.
        // The same list that "ammonite-link ctl hosts" shows.
        let hosts = self.cfg.store.known_hosts_merged()?;

        for h in hosts {
            let mut m = Machine {
                id: h.stable_id(),
                ..Default::default()
            };
            m.keys.extend(keys_for(&known, &h));
            if let Some(l) = &h.link {
                m.link_id = l.peer_id.clone();
                m.keys.insert(format!("link:{}", l.peer_id));
            }
            m.local = m.keys.intersection(&local_keys).next().is_some()
                || local_host(&h, &addrs, &names);
            m.hosts.push(h);
            add(&mut list, m);
        }
        for p in st.peers {
            if p.id.is_empty() {
                continue;
            }
            let mut h = Host::new(&p.name, &p.address, 22, &local_user(), Source::Avahi);
            if !p.host.is_empty() {
                h.aliases.push(p.host.clone());
            }
            let mut m = Machine {
                id: format!("link:{}", p.id),
                link_id: p.id.clone(),
                ..Default::default()
            };
            m.keys.insert(format!("link:{}", p.id));
            if !p.ssh_host_key.is_empty() {
                m.keys.insert(format!("key:{}", p.ssh_host_key));
            }
            m.local = p.id == local_id
                || m.keys.intersection(&local_keys).next().is_some();
            m.peer = Some(p);
            m.hosts.push(h);
            add(&mut list, m);
        }

        // Restore the order of configured hosts; discovered-only machines follow.
        let configured = self.cfg.store.known_hosts_merged()?;
        let order = |m: &Machine| -> usize {
            configured
                .iter()
                .position(|c| {
                    m.hosts
                        .iter()
                        .any(|h| h.source != Source::Avahi && h.stable_id() == c.stable_id())
                })
                .unwrap_or(usize::MAX)
        };
        list.sort_by_key(order);
        for m in &mut list {
            m.id = if let Some(h) = m.paired() {
                h.stable_id()
            } else if let Some(h) = m.hosts.iter().find(|h| h.source != Source::Avahi) {
                h.stable_id()
            } else {
                format!("link:{}", m.link_id)
            };
        }
        Ok((list, local_id))
    }

    fn machine_mac(&self, m: &Machine) -> Option<(Host, String)> {
        for h in &m.hosts {
            if let Some(mac) = ammonite_ssh_config::wake::known_mac(&self.cfg.store, h) {
                return Some((h.clone(), mac));
            }
        }
        None
    }

    /// Name shown for a machine in the Chain Link menu. A host saved by its IP
    /// address (name "10.0.0.30") is shown by the name its peer reported at
    /// pairing, its discovered name, or a non-address alias, as the Ptyxis
    /// profile label already does.
    fn display_name(&self, m: &Machine) -> String {
        let h = m
            .paired()
            .or_else(|| m.hosts.iter().find(|h| h.source != Source::Avahi))
            .unwrap_or_else(|| m.primary());
        let is_ip = |n: &str| n.trim().parse::<std::net::IpAddr>().is_ok();
        if !h.name.trim().is_empty() && !is_ip(&h.name) {
            return h.name.clone();
        }
        if let Some(p) = m.paired() {
            if let Some(l) = &p.link {
                let config = std::fs::read_to_string(self.cfg.store.dir().join("config")).unwrap_or_default();
                let mut aliases = super::ptyxis::managed_aliases(&config, &l.peer_id);
                for a in p.aliases.iter().chain(m.hosts.iter().flat_map(|x| std::iter::once(&x.name).chain(x.aliases.iter()))) {
                    if !aliases.contains(a) {
                        aliases.push(a.clone());
                    }
                }
                let label = super::ptyxis::machine_label(p, l, &aliases);
                if !label.trim().is_empty() && !is_ip(&label) {
                    return label;
                }
            }
        }
        if let Some(peer) = &m.peer {
            // Avahi instance names carry a " (3b3cabf8)" suffix.
            let n = peer.name.split(" (").next().unwrap_or("").trim();
            if !n.is_empty() && !is_ip(n) {
                return n.to_string();
            }
            let n = peer.host.trim().trim_end_matches(".local");
            if !n.is_empty() && !is_ip(n) {
                return n.to_string();
            }
        }
        for a in std::iter::once(&h.name).chain(h.aliases.iter()) {
            let a = a.trim();
            if !a.is_empty() && !a.contains('.') && !is_ip(a) && !a.starts_with("ammonite-link-") {
                return a.to_string();
            }
        }
        h.name.clone()
    }

    /// Ptyxis profile UUID owned by Chain Link for this paired machine, if any.
    fn terminal_profile(&self, m: &Machine) -> Option<String> {
        if m.local {
            return None;
        }
        let l = m.paired()?.link.as_ref()?;
        let data = std::fs::read(self.ptyxis_path()).ok()?;
        let v: Value = serde_json::from_slice(&data).ok()?;
        if v.get("enabled").and_then(Value::as_bool) == Some(false) {
            return None;
        }
        let uuid = v.get("owned")?.get(&l.peer_id)?.as_str()?.to_string();
        if uuid.is_empty() || !uuid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        std::path::Path::new("/usr/bin/ptyxis").is_file().then_some(uuid)
    }

    pub(super) fn menu_list(&self) -> Result<Value> {
        let (list, _) = self.machines()?;
        let dir = self.cfg.store.dir();
        let mut out = Vec::new();
        for m in &list {
            let h = m
                .paired()
                .or_else(|| m.hosts.iter().find(|h| h.source != Source::Avahi))
                .unwrap_or_else(|| m.primary());
            let reason = m.power_reason(dir);
            let terminal = self.terminal_profile(m);
            out.push(json!({
                "id": m.id,
                "name": self.display_name(m),
                "terminal_profile": terminal,
                "paired": m.paired().is_some(),
                "local": m.local,
                "discovered": m.peer.is_some(),
                "pair_id": m.peer.as_ref().map(|p| p.id.clone()),
                "can_wake": !m.local && self.machine_mac(m).is_some(),
                "can_poweroff": reason.is_empty(),
                "poweroff_reason": reason,
            }));
        }
        Ok(json!(out))
    }

    pub(super) fn menu_call(self: &Arc<Self>, op: &str, a: &Value) -> Result<Value> {
        if op == "menu_list" {
            return self.menu_list();
        }
        let id = a["host"].as_str().unwrap_or("");
        let (list, local_id) = self.machines()?;
        let m = list
            .into_iter()
            .find(|m| m.id == id || m.hosts.iter().any(|h| h.source != Source::Avahi && h.stable_id() == id))
            .ok_or("This machine is no longer in the list.")?;
        let name = m.primary().name.clone();
        if m.local {
            return Err("This action is not available for the local machine.".into());
        }
        match op {
            "menu_wake" => {
                let (h, mac) = self
                    .machine_mac(&m)
                    .ok_or_else(|| format!("The MAC address of {name} is unknown."))?;
                let set = WAKING.get_or_init(Default::default);
                if !set.lock().unwrap_or_else(|e| e.into_inner()).insert(m.id.clone()) {
                    return Ok(json!({"message": format!("Already waking {name}.")}));
                }
                let me = self.clone();
                let key = m.id.clone();
                let n = name.clone();
                let (tx, rx) = mpsc::channel::<Result<String>>();
                std::thread::spawn(move || {
                    use ammonite_ssh_config::wake::{self, WakeOutcome};
                    let store = &me.cfg.store;
                    let first = std::cell::Cell::new(true);
                    let sent = std::cell::RefCell::new(Some(tx));
                    let res = wake::wake_with_backoff(
                        &mac,
                        wake::DEFAULT_BACKOFF,
                        &AtomicBool::new(false),
                        &mut || wake::reachable(&h),
                        &mut |mac| {
                            let r = wake::send_for_host(store, &h, mac);
                            if first.replace(false) {
                                if let Some(t) = sent.borrow_mut().take() {
                                    let _ = t.send(
                                        r.clone()
                                            .map(|_| format!("Wake packets sent to {n}."))
                                            .map_err(|e| e),
                                    );
                                }
                            }
                            r
                        },
                    );
                    let initial = sent.borrow_mut().take();
                    let msg = match &res {
                        Ok(WakeOutcome::Awake) => format!("{n} is awake and reachable."),
                        Ok(WakeOutcome::TimedOut) => format!("{n} did not respond after 15 minutes."),
                        Ok(WakeOutcome::Cancelled) => format!("Waking {n} was cancelled."),
                        Err(e) => format!("Could not wake {n}: {e}"),
                    };
                    set.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
                    if let Some(t) = initial {
                        let _ = t.send(match res {
                            Ok(_) => Ok(msg),
                            Err(_) => Err(msg),
                        });
                    } else {
                        (me.events)(Event::MenuResult(msg));
                    }
                });
                match rx.recv_timeout(Duration::from_secs(12)) {
                    Ok(r) => r.map(|message| json!({"message": message})),
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        Ok(json!({"message": format!("Waking {name}…")}))
                    }
                    Err(_) => Err(format!("Could not wake {name}.")),
                }
            }
            "menu_poweroff" => {
                if a["confirmed"].as_bool() != Some(true) {
                    return Err("Confirm powering down this machine first.".into());
                }
                let dir = self.cfg.store.dir();
                let reason = m.power_reason(dir);
                if !reason.is_empty() {
                    return Err(reason);
                }
                let h = m.paired().ok_or("Pair this machine to power it down.")?;
                let l = h.link.as_ref().ok_or("Pair this machine to power it down.")?;
                if self.cfg.loopback || std::env::var_os("SANDBOX_GUI_DIR").is_some() {
                    return Err("Power down is disabled in the test environment.".into());
                }
                let c = power_command(h, l, dir, &local_id)?;
                let out = run_limited(c, 15)?;
                let stdout = String::from_utf8_lossy(&out.stdout);
                if out.status.success() && stdout.lines().any(|x| x.trim() == POWEROFF_ACK) {
                    Ok(json!({"message": format!("Powering down {name}.")}))
                } else {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let why = if !err.is_empty() {
                        err
                    } else {
                        "The remote machine did not accept the request. Make sure both machines run Chain Link 0.5.3 or later.".into()
                    };
                    Err(format!("Could not power down {name}: {why}"))
                }
            }
            "menu_pair" => {
                if m.paired().is_some() {
                    return Err("This machine is already paired.".into());
                }
                let p = m.peer.ok_or("Only a discovered machine can be paired from this menu.")?;
                let avail = self.available();
                let caps: Vec<String> = p
                    .caps
                    .iter()
                    .filter(|c| avail.contains(c))
                    .cloned()
                    .collect();
                let caps = if caps.is_empty() {
                    vec!["clipboard".to_string()]
                } else {
                    caps
                };
                let req = self.pair(&p.id, caps)?;
                Ok(json!({"request": req, "message": format!("Pairing requested with {name}.")}))
            }
            _ => Err("Unknown menu operation.".into()),
        }
    }
}

/// Runs on the receiving machine after SSH authentication.
pub fn remote_poweroff(peer: &str) -> Result<()> {
    if !valid_id(peer) {
        return Err("Invalid peer.".into());
    }
    let c = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE)
        .map_err(|e| e.to_string())?;
    c.call_sync(
        Some("com.webaugur.AmmoniteLink.PowerKey"),
        "/com/webaugur/AmmoniteLink/PowerKey",
        "com.webaugur.AmmoniteLink.PowerKey1",
        "PowerOff",
        Some(&(peer,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        10000,
        gio::Cancellable::NONE,
    )
    .map_err(|e| e.to_string())?;
    println!("{POWEROFF_ACK}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_uses_identity_not_name_or_address() {
        let mk = |id: &str, link: &str, key: &str| {
            let mut m = Machine {
                id: id.into(),
                link_id: link.into(),
                ..Default::default()
            };
            if !link.is_empty() {
                m.keys.insert(format!("link:{link}"));
            }
            if !key.is_empty() {
                m.keys.insert(format!("key:{key}"));
            }
            m.hosts
                .push(Host::new("same", "10.0.0.2", 22, "user", Source::Config));
            m
        };
        let mut l = Vec::new();
        add(&mut l, mk("1", "", ""));
        add(&mut l, mk("2", "", ""));
        assert_eq!(l.len(), 2);
        add(&mut l, mk("3", "", "k"));
        add(&mut l, mk("4", "a", "k"));
        add(&mut l, mk("5", "a", ""));
        assert_eq!(l.len(), 3);
        add(&mut l, mk("6", "b", "k"));
        assert_eq!(l.len(), 4);
    }

    #[test]
    fn reads_hashed_known_hosts() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("known_hosts");
        std::fs::write(
            &p,
            "box ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n",
        )
        .unwrap();
        assert!(std::process::Command::new("/usr/bin/ssh-keygen")
            .args(["-H", "-f"])
            .arg(&p)
            .output()
            .unwrap()
            .status
            .success());
        let k = known_hosts(t.path());
        assert!(k[0].hosts.starts_with("|1|"));
        assert!(host_matches(&k[0].hosts, "box"));
        assert!(!host_matches(&k[0].hosts, "other"));
    }
}

