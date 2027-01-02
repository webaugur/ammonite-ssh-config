use crate::store::{exists, read_regular, Store};
use crate::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub const HOSTS_FILE: &str = "ammonite-hosts.json";
/// Copy of a pre-0.4 hosts file, kept the first time it is rewritten.
pub const HOSTS_BACKUP: &str = "ammonite-hosts.json.pre-link";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    Saved,
    Config,
    Avahi,
    Scan,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub source: Source,
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub host_key_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<crate::link::Link>,
    /// Fields written by newer versions survive a rewrite.
    #[serde(flatten)]
    pub extra: crate::link::Extra,
}

pub fn local_user() -> String {
    std::env::var("USER").unwrap_or_else(|_| "user".into())
}

impl Host {
    pub fn new(name: &str, address: &str, port: u16, user: &str, source: Source) -> Self {
        Self {
            name: name.into(),
            address: address.into(),
            port,
            user: user.into(),
            source,
            identity: None,
            host_key_alias: None,
            mac: None,
            id: None,
            aliases: Vec::new(),
            addresses: Vec::new(),
            link: None,
            extra: Default::default(),
        }
    }

    /// Stable identifier. Hosts saved before ids existed get one derived from
    /// the endpoint, which is stored on the next write.
    pub fn stable_id(&self) -> String {
        if let Some(id) = &self.id {
            if crate::link::valid_id(id) {
                return id.clone();
            }
        }
        use sha2::{Digest, Sha256};
        let key = format!("{}@{}:{}", self.user, self.address.to_ascii_lowercase(), self.port);
        Sha256::digest(key.as_bytes())[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn validate(&self) -> Result<()> {
        let a = self.address.as_str();
        let valid_host = a.parse::<IpAddr>().is_ok()
            || (!a.is_empty()
                && a.len() <= 253
                && !a.starts_with('-')
                && !a.starts_with('.')
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')));
        if !valid_host {
            return Err("Enter a valid hostname or IP address.".into());
        }
        if self.port == 0 {
            return Err("Enter a port between 1 and 65535.".into());
        }
        if self.user.is_empty()
            || self.user.starts_with('-')
            || self.user.len() > 64
            || !self
                .user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
        {
            return Err("Enter a valid user name.".into());
        }
        if self.name.chars().any(char::is_control) {
            return Err("The host name contains invalid characters.".into());
        }
        Ok(())
    }

    pub fn endpoint(&self) -> String {
        format!("{}@{}:{}", self.user, self.address, self.port)
    }

    pub fn same_endpoint(&self, o: &Host) -> bool {
        self.address.eq_ignore_ascii_case(&o.address) && self.port == o.port && self.user == o.user
    }

    pub fn known_name(&self) -> String {
        if let Some(a) = &self.host_key_alias {
            return a.to_ascii_lowercase();
        }
        let a = self.address.to_ascii_lowercase();
        if self.port == 22 {
            a
        } else {
            format!("[{a}]:{}", self.port)
        }
    }

    pub fn source_label(&self) -> &'static str {
        match self.source {
            Source::Saved => "Saved",
            Source::Config => "SSH config",
            Source::Avahi => "Avahi",
            Source::Scan => "Network scan",
        }
    }
}

pub fn parse_port(s: &str) -> Result<u16> {
    match s.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err("Enter a port between 1 and 65535.".into()),
    }
}

impl Store {
    pub fn saved_hosts(&self) -> Result<Vec<Host>> {
        let p = self.dir().join(HOSTS_FILE);
        if !exists(&p) {
            return Ok(Vec::new());
        }
        let data = read_regular(&p)?;
        serde_json::from_slice(&data).ctx("Cannot read saved hosts")
    }

    fn write_hosts(&self, hosts: &[Host]) -> Result<()> {
        let path = self.dir().join(HOSTS_FILE);
        let backup = self.dir().join(HOSTS_BACKUP);
        if exists(&path) && !exists(&backup) {
            let old = read_regular(&path)?;
            let legacy: Vec<Host> = serde_json::from_slice(&old).unwrap_or_default();
            if legacy.iter().any(|h| h.id.is_none()) {
                let t = self.temp_file(&old, 0o600)?;
                t.persist_noclobber(&backup)
                    .map_err(|e| format!("Cannot back up hosts: {}", e.error))?;
            }
        }
        let hosts: Vec<Host> = hosts
            .iter()
            .cloned()
            .map(|mut h| {
                h.id = Some(h.stable_id());
                h
            })
            .collect();
        let data = serde_json::to_vec_pretty(&hosts).ctx("Cannot save hosts")?;
        let t = self.temp_file(&data, 0o600)?;
        t.persist(self.dir().join(HOSTS_FILE))
            .map_err(|e| format!("Cannot save hosts: {}", e.error))?;
        self.sync_dir();
        Ok(())
    }

    /// Saved separately so existing ~/.ssh/config entries, including those used
    /// by the Wake submenu, remain unchanged.
    pub fn save_host(&self, host: &Host) -> Result<()> {
        host.validate()?;
        let _lock = self.lock()?;
        let mut hosts = self.saved_hosts()?;
        if hosts.iter().any(|h| h.same_endpoint(host)) {
            return Err("This host is already saved.".into());
        }
        let mut h = host.clone();
        h.source = Source::Saved;
        if h.name.trim().is_empty() {
            h.name = h.address.clone();
        }
        hosts.push(h);
        self.write_hosts(&hosts)
    }

    pub fn set_saved_host_mac(
        &self,
        host: &Host,
        mac: &str,
        approved_old: Option<&str>,
    ) -> Result<()> {
        let mac = crate::mac_config::normalize(mac).ok_or("Invalid MAC address.")?;
        if !self
            .saved_hosts()?
            .iter()
            .any(|h| h.same_endpoint(host) && h.mac.as_deref() != Some(mac.as_str()))
        {
            return Ok(());
        }
        let _lock = self.lock()?;
        let mut hosts = self.saved_hosts()?;
        for h in hosts.iter_mut().filter(|h| h.same_endpoint(host)) {
            if let Some(old) = h.mac.as_deref().and_then(crate::mac_config::normalize) {
                if old != mac && approved_old != Some(old.as_str()) {
                    return Err(format!(
                        "Hardware changed for {}: stored MAC {old}, observed MAC {mac}. The stored MAC was not changed.",
                        h.name
                    ));
                }
            }
            h.mac = Some(mac.clone());
        }
        self.write_hosts(&hosts)
    }

    pub fn remove_saved_host(&self, host: &Host) -> Result<()> {
        let _lock = self.lock()?;
        let mut hosts = self.saved_hosts()?;
        hosts.retain(|h| h != host && !h.same_endpoint(host));
        self.write_hosts(&hosts)
    }

    /// Attach, change or (with None) remove the sharing section of a host.
    /// A host known only from ~/.ssh/config is copied into the store first.
    pub fn set_host_link(&self, host: &Host, link: Option<crate::link::Link>) -> Result<Host> {
        host.validate()?;
        let _lock = self.lock()?;
        let mut hosts = self.saved_hosts()?;
        let id = host.stable_id();
        let i = match hosts.iter().position(|h| h.stable_id() == id || h.same_endpoint(host)) {
            Some(i) => i,
            None => {
                let mut h = host.clone();
                h.source = Source::Saved;
                if h.name.trim().is_empty() {
                    h.name = h.address.clone();
                }
                hosts.push(h);
                hosts.len() - 1
            }
        };
        hosts[i].id = Some(hosts[i].stable_id());
        hosts[i].link = link;
        self.write_hosts(&hosts)?;
        Ok(hosts[i].clone())
    }

    /// Restore the host list entry from before a pairing attempt that failed.
    pub fn restore_host_after_pairing(
        &self,
        current: &Host,
        previous: Option<&Host>,
    ) -> Result<()> {
        let _lock = self.lock()?;
        let mut hosts = self.saved_hosts()?;
        let id = current.stable_id();
        let Some(i) = hosts.iter().position(|h| h.stable_id() == id) else {
            return Ok(());
        };
        match previous {
            Some(p) => hosts[i] = p.clone(),
            None => {
                hosts.remove(i);
            }
        }
        self.write_hosts(&hosts)
    }

    /// Change a saved host in place under the store lock.
    pub fn update_host(&self, id: &str, f: impl FnOnce(&mut Host) -> Result<()>) -> Result<Host> {
        let _lock = self.lock()?;
        let mut hosts = self.saved_hosts()?;
        let h = hosts
            .iter_mut()
            .find(|h| h.stable_id() == id)
            .ok_or("This host is no longer saved.")?;
        f(h)?;
        h.validate()?;
        let out = h.clone();
        self.write_hosts(&hosts)?;
        Ok(out)
    }

    /// Replace the known_hosts entries for one alias owned by Chain Link.
    pub fn set_link_host_key(&self, alias: &str, key: Option<&str>) -> Result<()> {
        if !alias.starts_with("ammonite-link-") || !crate::link::valid_id(alias) {
            return Err("Invalid host key alias.".into());
        }
        let _lock = self.lock()?;
        let path = self.dir().join("known_hosts");
        let before = if exists(&path) { read_regular(&path)?.to_vec() } else { Vec::new() };
        let mut after = Vec::new();
        for line in before.split_inclusive(|b| *b == b'\n') {
            let first = line.split(|b| b.is_ascii_whitespace()).next().unwrap_or(b"");
            if first != alias.as_bytes() {
                after.extend_from_slice(line);
            }
        }
        if let Some(k) = key {
            let k = crate::public_key::parse_single(k, false)?;
            if !after.is_empty() && !after.ends_with(b"\n") {
                after.push(b'\n');
            }
            after.extend_from_slice(format!("{alias} {} {}\n", k.key_type, k.data).as_bytes());
        }
        if after == before {
            return Ok(());
        }
        let t = self.temp_file(&after, 0o600)?;
        t.persist(&path).map_err(|e| format!("Cannot save known_hosts: {}", e.error))?;
        self.sync_dir();
        Ok(())
    }

    /// Names that one Host line explicitly lists together.
    pub fn config_alias_groups(&self) -> Vec<Vec<String>> {
        let mut blocks = Vec::new();
        let mut seen = HashSet::new();
        read_config(
            self.dir(),
            &self.dir().join("config"),
            0,
            &mut blocks,
            &mut seen,
        );
        let mut groups: Vec<Vec<String>> = blocks
            .into_iter()
            .filter(|b| !b.disabled)
            .map(|b| {
                b.patterns
                    .into_iter()
                    .filter(|p| !p.contains(['*', '?', '!']))
                    .collect::<Vec<_>>()
            })
            .filter(|g| !g.is_empty())
            .collect();
        groups.dedup();
        groups
    }

    /// Every known host once, with other ~/.ssh/config names for the same
    /// endpoint collected as aliases.
    pub fn known_hosts_merged(&self) -> Result<Vec<Host>> {
        let mut out = self.all_saved_hosts()?;
        for c in self.configured_hosts() {
            if let Some(h) = out.iter_mut().find(|h| h.same_endpoint(&c)) {
                if h.name != c.name && !h.aliases.contains(&c.name) {
                    h.aliases.push(c.name);
                }
            }
        }
        Ok(out)
    }

    pub fn find_host(&self, id: &str) -> Result<Option<Host>> {
        Ok(self.all_saved_hosts()?.into_iter().find(|h| h.stable_id() == id))
    }

    pub fn configured_hosts(&self) -> Vec<Host> {
        let mut blocks = Vec::new();
        let mut seen = HashSet::new();
        read_config(
            self.dir(),
            &self.dir().join("config"),
            0,
            &mut blocks,
            &mut seen,
        );
        let mut aliases: Vec<String> = Vec::new();
        for b in &blocks {
            for p in &b.patterns {
                if !p.contains(['*', '?', '!']) && !aliases.contains(p) {
                    aliases.push(p.clone());
                }
            }
        }
        aliases
            .into_iter()
            .filter_map(|alias| {
                let mut address = None;
                let mut port = None;
                let mut user = None;
                let mut identity = None;
                let mut hka = None;
                for b in &blocks {
                    if !b.matches(&alias) {
                        continue;
                    }
                    for (k, v) in &b.values {
                        match k.as_str() {
                            "hostname" if address.is_none() => {
                                address = Some(v.replace("%h", &alias))
                            }
                            "port" if port.is_none() => port = Some(v.clone()),
                            "user" if user.is_none() => user = Some(v.clone()),
                            "identityfile" if identity.is_none() => identity = Some(v.clone()),
                            "hostkeyalias" if hka.is_none() => hka = Some(v.clone()),
                            _ => {}
                        }
                    }
                }
                let port = match port {
                    Some(p) => parse_port(&p).ok()?,
                    None => 22,
                };
                let mut h = Host::new(
                    &alias,
                    &address.unwrap_or_else(|| alias.clone()),
                    port,
                    &user.unwrap_or_else(local_user),
                    Source::Config,
                );
                h.identity = identity;
                h.host_key_alias = hka;
                Some(h)
            })
            .collect()
    }

    pub fn all_saved_hosts(&self) -> Result<Vec<Host>> {
        let mut out = self.saved_hosts()?;
        for h in self.configured_hosts() {
            if !out.iter().any(|o| o.same_endpoint(&h)) {
                out.push(h);
            }
        }
        Ok(out)
    }
}

#[derive(Default, Clone)]
struct Block {
    patterns: Vec<String>,
    disabled: bool,
    values: Vec<(String, String)>,
}

impl Block {
    fn matches(&self, alias: &str) -> bool {
        if self.disabled {
            return false;
        }
        let mut matched = false;
        for p in &self.patterns {
            if let Some(n) = p.strip_prefix('!') {
                if wildcard(n, alias) {
                    return false;
                }
            } else if wildcard(p, alias) {
                matched = true;
            }
        }
        matched
    }
}

fn wildcard(p: &str, s: &str) -> bool {
    let p: Vec<char> = p.to_lowercase().chars().collect();
    let s: Vec<char> = s.to_lowercase().chars().collect();
    let (mut i, mut j) = (0, 0);
    let mut star = None;
    let mut mark = 0;
    while j < s.len() {
        if i < p.len() && (p[i] == '?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            i += 1;
            mark = j;
        } else if let Some(k) = star {
            i = k + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    while i < p.len() && p[i] == '*' {
        i += 1;
    }
    i == p.len()
}

fn split_directive(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let idx = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = line[..idx].to_ascii_lowercase();
    let mut rest = line[idx..].trim_start();
    if let Some(r) = rest.strip_prefix('=') {
        rest = r.trim_start();
    }
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut started = false;
    for c in rest.chars() {
        if c == '"' {
            quoted = !quoted;
            started = true;
        } else if !quoted && c == '#' && !started {
            break;
        } else if !quoted && c.is_whitespace() {
            if started {
                args.push(std::mem::take(&mut cur));
                started = false;
            }
        } else {
            cur.push(c);
            started = true;
        }
    }
    if started {
        args.push(cur);
    }
    if args.is_empty() {
        None
    } else {
        Some((key, args))
    }
}

pub fn expand_home(p: &str) -> PathBuf {
    if p == "~" || p.starts_with("~/") {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        if p == "~" {
            home
        } else {
            home.join(&p[2..])
        }
    } else {
        PathBuf::from(p)
    }
}

fn include_paths(dir: &Path, pattern: &str) -> Vec<PathBuf> {
    let p = expand_home(pattern);
    let p = if p.is_absolute() { p } else { dir.join(p) };
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if name.contains(['*', '?']) {
        let parent = p.parent().unwrap_or(dir);
        let mut out: Vec<PathBuf> = fs::read_dir(parent)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| wildcard(&name, &e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect();
        out.sort();
        out
    } else {
        vec![p]
    }
}

fn read_config(
    dir: &Path,
    path: &Path,
    depth: usize,
    blocks: &mut Vec<Block>,
    seen: &mut HashSet<PathBuf>,
) {
    if depth > 8 || !seen.insert(path.to_path_buf()) {
        return;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    // Global options before the first Host apply to every host.
    let mut current = Block {
        patterns: vec!["*".into()],
        ..Default::default()
    };
    for line in text.lines() {
        let Some((k, args)) = split_directive(line) else {
            continue;
        };
        match k.as_str() {
            "host" => {
                blocks.push(current);
                current = Block {
                    patterns: args,
                    ..Default::default()
                };
            }
            "match" => {
                blocks.push(current);
                current = Block {
                    disabled: true,
                    ..Default::default()
                };
            }
            "include" => {
                for a in args {
                    for p in include_paths(dir, &a) {
                        read_config(dir, &p, depth + 1, blocks, seen);
                    }
                }
            }
            _ => current.values.push((k, args[0].clone())),
        }
    }
    blocks.push(current);
}

pub fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private()
}
