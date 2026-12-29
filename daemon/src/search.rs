//! Host search export for doclog. See docs/DESIGN.md section 15.
use crate::fsutil::{private_dir, write_private};
use crate::Result;
use ammonite_ssh_config::hosts::Host;
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;

pub const FILE: &str = "search-hosts.json";

#[derive(Serialize)]
pub struct Export {
    pub format: &'static str,
    pub version: u32,
    pub source: &'static str,
    pub records: Vec<Record>,
}

#[derive(Serialize)]
pub struct Record {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub name: String,
    pub description: String,
    pub hostname: String,
    pub addresses: Vec<String>,
    pub aliases: Vec<String>,
    pub keywords: Vec<String>,
    pub paired: bool,
    pub icon: &'static str,
    pub activate: Vec<String>,
}

fn push(v: &mut Vec<String>, s: &str) {
    let s: String = s.chars().filter(|c| !c.is_control()).take(253).collect();
    let s = s.trim();
    if !s.is_empty() && !v.iter().any(|x| x.eq_ignore_ascii_case(s)) {
        v.push(s.to_string());
    }
}

pub fn record(h: &Host) -> Record {
    let id = h.stable_id();
    let mut addresses = Vec::new();
    push(&mut addresses, &h.address);
    for a in &h.addresses {
        push(&mut addresses, a);
    }
    let mut aliases = Vec::new();
    for a in &h.aliases {
        push(&mut aliases, a);
    }
    let hostname = addresses
        .iter()
        .find(|a| a.parse::<IpAddr>().is_err())
        .cloned()
        .unwrap_or_default();
    let mut keywords = Vec::new();
    for k in std::iter::once(&h.name).chain(&addresses).chain(&aliases) {
        push(&mut keywords, k);
    }
    let paired = h.link.is_some();
    Record {
        kind: "host",
        name: h.name.clone(),
        description: format!(
            "{} · {}",
            h.endpoint(),
            if paired { "Paired" } else { h.source_label() }
        ),
        hostname,
        addresses,
        aliases,
        keywords,
        paired,
        icon: "network-server-symbolic",
        activate: vec!["ammonite-link".into(), "--host".into(), id.clone()],
        id,
    }
}

/// Returns whether the file changed.
pub fn export(dir: &Path, hosts: &[Host]) -> Result<bool> {
    private_dir(dir)?;
    let e = Export {
        format: "ammonite-link-search",
        version: 1,
        source: "ammonite-link",
        records: hosts.iter().map(record).collect(),
    };
    let data = serde_json::to_vec_pretty(&e).map_err(|e| e.to_string())?;
    let path = dir.join(FILE);
    if std::fs::read(&path).is_ok_and(|old| old == data) {
        return Ok(false);
    }
    write_private(&path, &data)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ammonite_ssh_config::hosts::Source;
    use ammonite_ssh_config::link::{Link, Sharing};

    #[test]
    fn exports_without_secrets() {
        let t = tempfile::tempdir().unwrap();
        let mut h = Host::new("Thumper", "192.0.2.30", 22, "user", Source::Saved);
        h.addresses = vec!["thumper.local".into()];
        h.aliases = vec!["lab".into()];
        h.identity = Some("~/.ssh/id_private".into());
        let mut l = Link::paired("peer", Sharing::default());
        l.secret_ref = Some("secretref".into());
        l.lan_mouse_fingerprint = Some("fpfp".into());
        h.link = Some(l);
        assert!(export(t.path(), std::slice::from_ref(&h)).unwrap());
        assert!(!export(t.path(), std::slice::from_ref(&h)).unwrap());
        let s = std::fs::read_to_string(t.path().join(FILE)).unwrap();
        for bad in ["secretref", "fpfp", "id_private"] {
            assert!(!s.contains(bad));
        }
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        let r = &v["records"][0];
        assert_eq!(r["hostname"], "thumper.local");
        assert_eq!(
            r["keywords"],
            serde_json::json!(["Thumper", "192.0.2.30", "thumper.local", "lab"])
        );
        assert_eq!(r["activate"][2], h.stable_id());
        assert_eq!(r["paired"], true);
    }
}
