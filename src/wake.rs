// MAC address learning, hardware-change detection, and Wake-on-LAN.
use crate::hosts::{Host, Source};
use crate::mac_config::{self, ConfigBlock};
use crate::store::Store;
use crate::Result;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

fn config(store: &Store) -> PathBuf {
    store.dir().join("config")
}

pub fn matching_blocks(store: &Store, host: &Host) -> Vec<ConfigBlock> {
    mac_config::read_blocks(&config(store), &home())
        .into_iter()
        .filter(|b| {
            if host.source == Source::Config && b.has_alias(&host.name) {
                return true;
            }
            let addr = b.address();
            addr.eq_ignore_ascii_case(&host.address)
                || (b.has_alias(&host.address)
                    && (b.hostname.is_none() || host.address.parse::<IpAddr>().is_ok()))
        })
        .collect()
}

fn legacy_paths(store: &Store) -> Vec<PathBuf> {
    let h = home();
    let mut out = Vec::new();
    if !h.as_os_str().is_empty() && store.dir() == h.join(".ssh") {
        if let Some(x) = std::env::var_os("XDG_STATE_HOME").filter(|x| !x.is_empty()) {
            out.push(PathBuf::from(x).join("ammonite/wake-hosts.json"));
        }
        let p = h.join(".local/state/ammonite/wake-hosts.json");
        if !out.contains(&p) {
            out.push(p);
        }
    } else if let Some(parent) = store.dir().parent() {
        // Alternate SSH directories never read the user's default wake cache.
        out.push(parent.join(".local/state/ammonite/wake-hosts.json"));
    }
    out
}

fn legacy(store: &Store, host: &Host, blocks: &[ConfigBlock]) -> Option<(String, Option<String>)> {
    let mut names = Vec::new();
    if host.source == Source::Config {
        names.push(host.name.clone());
    }
    for b in blocks {
        names.extend(b.aliases.iter().cloned());
    }
    names.push(host.address.clone());
    for p in legacy_paths(store) {
        if let Some(v) = mac_config::legacy_mac(&p, &names) {
            return Some(v);
        }
    }
    None
}

fn saved_mac(store: &Store, host: &Host) -> Option<String> {
    store
        .saved_hosts()
        .ok()
        .and_then(|hs| {
            hs.into_iter()
                .find(|h| h.same_endpoint(host))
                .and_then(|h| h.mac)
        })
        .or_else(|| host.mac.clone())
        .and_then(|m| mac_config::normalize(&m))
}

pub fn known_mac(store: &Store, host: &Host) -> Option<String> {
    let blocks = matching_blocks(store, host);
    blocks
        .iter()
        .find_map(|b| b.mac.clone())
        .or_else(|| saved_mac(store, host))
        .or_else(|| legacy(store, host, &blocks).map(|l| l.0))
}

/// Resolve with a deadline because a sleeping .local host may not answer mDNS.
pub fn resolve(address: &str, port: u16) -> Vec<SocketAddr> {
    if let Ok(ip) = address.trim_matches(['[', ']']).parse::<IpAddr>() {
        return vec![SocketAddr::new(ip, port)];
    }
    let (tx, rx) = mpsc::channel();
    let a = address.to_string();
    std::thread::spawn(move || {
        let r = (a.as_str(), port)
            .to_socket_addrs()
            .map(|i| i.collect::<Vec<_>>())
            .unwrap_or_default();
        let _ = tx.send(r);
    });
    rx.recv_timeout(Duration::from_secs(3)).unwrap_or_default()
}

pub fn reachable(host: &Host) -> bool {
    resolve(&host.address, host.port)
        .iter()
        .any(|a| TcpStream::connect_timeout(a, Duration::from_secs(2)).is_ok())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub mac: String,
    pub iface: String,
}

pub fn parse_neighbors(text: &str) -> HashMap<IpAddr, Neighbor> {
    let mut out: HashMap<IpAddr, Neighbor> = HashMap::new();
    let mut fresh = std::collections::HashSet::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.is_empty() {
            continue;
        }
        let raw = t[0].split('%').next().unwrap_or(t[0]);
        let Ok(ip) = raw.parse::<IpAddr>() else {
            continue;
        };
        if t.iter().any(|x| *x == "FAILED" || *x == "INCOMPLETE") {
            continue;
        }
        let mut mac = None;
        let mut iface = String::new();
        for i in 1..t.len().saturating_sub(1) {
            if t[i] == "lladdr" {
                mac = mac_config::normalize(t[i + 1]);
            } else if t[i] == "dev" {
                iface = t[i + 1].to_string();
            }
        }
        if let Some(mac) = mac {
            if !crate::discovery::is_lan_interface(&iface) {
                continue;
            }
            let is_fresh = t
                .iter()
                .any(|x| matches!(*x, "REACHABLE" | "DELAY" | "PROBE" | "PERMANENT" | "NOARP"));
            if !out.contains_key(&ip) || (is_fresh && !fresh.contains(&ip)) {
                out.insert(ip, Neighbor { mac, iface });
                if is_fresh {
                    fresh.insert(ip);
                }
            }
        }
    }
    out
}

pub fn parse_arp(text: &str) -> HashMap<IpAddr, Neighbor> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 6 || t[2] == "0x0" {
            continue;
        }
        if let (Ok(ip), Some(mac)) = (t[0].parse::<IpAddr>(), mac_config::normalize(t[3])) {
            if crate::discovery::is_lan_interface(t[5]) {
                out.insert(
                    ip,
                    Neighbor {
                        mac,
                        iface: t[5].to_string(),
                    },
                );
            }
        }
    }
    out
}

fn host_ips(store: &Store, host: &Host) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = resolve(&host.address, host.port)
        .into_iter()
        .map(|a| a.ip())
        .collect();
    for b in matching_blocks(store, host) {
        for a in b.aliases.iter().chain(b.hostname.iter()) {
            if let Ok(ip) = a.parse::<IpAddr>() {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

pub fn live_mac(store: &Store, host: &Host) -> Option<String> {
    let ips = host_ips(store, host);
    if ips.iter().all(|ip| ip.is_loopback()) {
        return None;
    }
    let mut table = Command::new("/usr/bin/ip")
        .args(["neigh", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_neighbors(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    if let Ok(arp) = fs::read_to_string("/proc/net/arp") {
        for (ip, n) in parse_arp(&arp) {
            table.entry(ip).or_insert(n);
        }
    }
    for ip in &ips {
        if let Some(n) = table.get(ip) {
            return Some(n.mac.clone());
        }
    }
    // The local machine itself is not in its neighbor table.
    for lan in crate::discovery::lan_interfaces().unwrap_or_default() {
        if ips.contains(&IpAddr::V4(lan.ip)) {
            if let Ok(m) = fs::read_to_string(format!("/sys/class/net/{}/address", lan.interface)) {
                return mac_config::normalize(&m);
            }
        }
    }
    None
}

/// Persist a MAC. Without approval, an existing different MAC is never replaced.
fn persist(store: &Store, host: &Host, mac: &str, approved_old: Option<&str>) -> Result<()> {
    let blocks = matching_blocks(store, host);
    for b in &blocks {
        if b.mac.as_deref() == Some(mac) {
            continue;
        }
        let expected = if b.mac.is_some() {
            match approved_old {
                Some(old) if b.mac.as_deref() == Some(old) => Some(old),
                _ => {
                    return Err(format!(
                        "Hardware changed for {}: stored MAC {}, observed MAC {}. The stored MAC was not changed.",
                        host.name,
                        b.mac.as_deref().unwrap_or(""),
                        mac
                    ))
                }
            }
        } else {
            None
        };
        mac_config::write_mac(&config(store), &home(), b, mac, expected)?;
    }
    store.set_saved_host_mac(host, mac, approved_old)
}

/// Copy a manually entered MAC into matching SSH config blocks without
/// replacing a different MAC already stored there.
pub fn record_manual_mac(store: &Store, host: &Host, mac: &str) -> Result<()> {
    for b in matching_blocks(store, host) {
        if b.mac.is_none() {
            mac_config::write_mac(&config(store), &home(), &b, mac, None)?;
        } else if b.mac.as_deref() != Some(mac) {
            return Err(format!(
                "Host saved, but SSH config already stores MAC {} for this address. The SSH config MAC was not changed.",
                b.mac.as_deref().unwrap_or("")
            ));
        }
    }
    Ok(())
}

/// Check the observed MAC against stored data and learn it when missing.
pub fn reconcile(
    store: &Store,
    host: &Host,
    live: Option<&str>,
    approve: &mut dyn FnMut(&str, &str) -> bool,
) -> Result<()> {
    let stored = known_mac(store, host);
    let Some(live) = live else {
        // Migrate a previously saved MAC even if the neighbor entry expired.
        if let Some(m) = stored {
            return persist(store, host, &m, None);
        }
        return Ok(());
    };
    let live = mac_config::normalize(live).ok_or("Invalid live MAC address.")?;
    match stored {
        Some(old) if old != live => {
            if !approve(&old, &live) {
                return Err(format!(
                    "Hardware changed for {}: stored MAC {old}, current MAC {live}. Aborted; the stored MAC was not changed and nothing was sent to this host.",
                    host.name
                ));
            }
            // Ensure the stored value did not change while the dialog was open.
            if known_mac(store, host).as_deref() != Some(old.as_str()) {
                return Err("The stored MAC address changed while waiting for approval.".into());
            }
            persist(store, host, &live, Some(&old))
        }
        _ => persist(store, host, &live, None),
    }
}

pub fn magic_packet(mac: &str) -> Option<[u8; 102]> {
    let mac = mac_config::normalize(mac)?;
    let bytes: Vec<u8> = mac
        .split(':')
        .map(|p| u8::from_str_radix(p, 16).unwrap())
        .collect();
    let mut pkt = [0xffu8; 102];
    for i in 0..16 {
        pkt[6 + i * 6..12 + i * 6].copy_from_slice(&bytes);
    }
    Some(pkt)
}

pub fn send_burst(mac: &str, targets: &[SocketAddr], spacing: Duration) -> Result<()> {
    let pkt = magic_packet(mac).ok_or_else(|| format!("Invalid MAC address: {mac}"))?;
    let sock =
        UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("Cannot open Wake-on-LAN socket: {e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("Cannot enable Wake-on-LAN broadcast: {e}"))?;
    let mut sent = false;
    let mut error = None;
    for i in 0..5 {
        for t in targets {
            match sock.send_to(&pkt, t) {
                Ok(_) => sent = true,
                Err(e) => error = Some(e.to_string()),
            }
        }
        if i < 4 {
            std::thread::sleep(spacing);
        }
    }
    if sent {
        Ok(())
    } else {
        Err(format!(
            "Cannot send Wake-on-LAN packets: {}",
            error.unwrap_or_else(|| "no broadcast address".into())
        ))
    }
}

fn wake_targets(store: &Store, host: &Host) -> Vec<SocketAddr> {
    let lans = crate::discovery::lan_interfaces().unwrap_or_default();
    let ips = host_ips(store, host);
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for lan in &lans {
        if ips
            .iter()
            .any(|ip| matches!(ip, IpAddr::V4(v) if lan.contains(*v)))
        {
            let m = if lan.prefix == 0 {
                0
            } else {
                u32::MAX << (32 - lan.prefix)
            };
            out.push(Ipv4Addr::from(u32::from(lan.ip) | !m));
        }
    }
    if out.is_empty() {
        let blocks = matching_blocks(store, host);
        if let Some((_, Some(b))) = legacy(store, host, &blocks) {
            if let Ok(b) = b.parse::<Ipv4Addr>() {
                out.push(b);
            }
        }
    }
    if out.is_empty() {
        for lan in &lans {
            let m = if lan.prefix == 0 {
                0
            } else {
                u32::MAX << (32 - lan.prefix)
            };
            out.push(Ipv4Addr::from(u32::from(lan.ip) | !m));
        }
    }
    if out.is_empty() {
        out.push(Ipv4Addr::BROADCAST);
    }
    out.sort();
    out.dedup();
    out.into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), 9))
        .collect()
}

#[derive(Clone, Copy)]
pub struct Timing {
    pub timeout: Duration,
    pub poll: Duration,
    pub retry: Duration,
}

pub const DEFAULT_TIMING: Timing = Timing {
    timeout: Duration::from_secs(60),
    poll: Duration::from_secs(2),
    retry: Duration::from_secs(10),
};

/// Wake an unreachable host and wait until its SSH port accepts connections.
pub fn ensure_awake(
    host: &Host,
    mac: Option<&str>,
    timing: Timing,
    probe: &mut dyn FnMut() -> bool,
    send: &mut dyn FnMut(&str) -> Result<()>,
    progress: &mut dyn FnMut(&str),
) -> Result<()> {
    if probe() {
        return Ok(());
    }
    let Some(mac) = mac else {
        return Err(format!(
            "Cannot connect to {}: the host is unreachable, and no MAC address is saved for Wake-on-LAN.",
            host.endpoint()
        ));
    };
    progress(&format!("Waking {}…", host.name));
    send(mac)?;
    let start = Instant::now();
    let mut last_send = Instant::now();
    loop {
        if probe() {
            progress(&format!("Connecting to {}…", host.name));
            return Ok(());
        }
        let elapsed = start.elapsed();
        if elapsed >= timing.timeout {
            return Err(format!(
                "Wake-on-LAN was attempted for {} (MAC {mac}), but the host did not come online within {} seconds.",
                host.name,
                timing.timeout.as_secs().max(1)
            ));
        }
        if last_send.elapsed() >= timing.retry {
            send(mac)?;
            last_send = Instant::now();
        }
        std::thread::sleep(
            timing
                .poll
                .min(timing.timeout.saturating_sub(start.elapsed())),
        );
    }
}

/// Prepare a host for an SSH connection: wake if needed, then check its MAC.
pub fn prepare(
    store: &Store,
    host: &Host,
    interaction: &mut dyn crate::remote::Interaction,
) -> Result<()> {
    host.validate()?;
    let mac = known_mac(store, host).or_else(|| live_mac(store, host));
    let mut targets: Option<Vec<SocketAddr>> = None;
    ensure_awake(
        host,
        mac.as_deref(),
        DEFAULT_TIMING,
        &mut || reachable(host),
        &mut |m| {
            if std::env::var("AMMONITE_WAKE_DRY_RUN")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false)
            {
                return Ok(());
            }
            let t = targets.get_or_insert_with(|| wake_targets(store, host));
            send_burst(m, t, Duration::from_millis(350))
        },
        &mut |s| interaction.progress(s),
    )?;
    let live = live_mac(store, host);
    reconcile(store, host, live.as_deref(), &mut |old, new| {
        interaction.hardware_changed(host, old, new)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    Awake,
    Cancelled,
    TimedOut,
}

#[derive(Clone, Copy, Debug)]
pub struct BackoffTiming {
    pub initial: Duration,
    pub max_interval: Duration,
    pub timeout: Duration,
}

pub const DEFAULT_BACKOFF: BackoffTiming = BackoffTiming {
    initial: Duration::from_secs(2),
    max_interval: Duration::from_secs(60),
    timeout: Duration::from_secs(15 * 60),
};

/// Send one Wake-on-LAN burst for a host using its resolved broadcast targets.
pub fn send_for_host(store: &Store, host: &Host, mac: &str) -> Result<()> {
    if std::env::var("AMMONITE_WAKE_DRY_RUN")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return Ok(());
    }
    let targets = wake_targets(store, host);
    send_burst(mac, &targets, Duration::from_millis(350))
}

fn sleep_cancellable(d: Duration, cancel: &AtomicBool) -> bool {
    let end = Instant::now() + d;
    while Instant::now() < end {
        if cancel.load(Ordering::SeqCst) {
            return true;
        }
        let rem = end.saturating_duration_since(Instant::now());
        std::thread::sleep(rem.min(Duration::from_millis(100)));
    }
    cancel.load(Ordering::SeqCst)
}

/// Wake a host with exponential backoff (2s, 4s, 8s... capped at max_interval,
/// giving up after timeout) and immediate cancellation support.
pub fn wake_with_backoff(
    mac: &str,
    timing: BackoffTiming,
    cancel: &AtomicBool,
    probe: &mut dyn FnMut() -> bool,
    send: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<WakeOutcome> {
    if cancel.load(Ordering::SeqCst) {
        return Ok(WakeOutcome::Cancelled);
    }
    if probe() {
        return Ok(WakeOutcome::Awake);
    }
    send(mac)?;
    let start = Instant::now();
    let mut interval = timing.initial.max(Duration::from_millis(10));
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(WakeOutcome::Cancelled);
        }
        let elapsed = start.elapsed();
        if elapsed >= timing.timeout {
            return Ok(WakeOutcome::TimedOut);
        }
        let wait = interval.min(timing.timeout.saturating_sub(elapsed));
        if sleep_cancellable(wait, cancel) {
            return Ok(WakeOutcome::Cancelled);
        }
        if probe() {
            return Ok(WakeOutcome::Awake);
        }
        if start.elapsed() >= timing.timeout {
            return Ok(WakeOutcome::TimedOut);
        }
        let _ = send(mac);
        interval = (interval * 2).min(timing.max_interval);
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    #[test]
    fn backoff_wakes_and_cancels() {
        let cancel = AtomicBool::new(false);
        let mut probes = 0u32;
        let mut sends = 0u32;
        let t = BackoffTiming {
            initial: Duration::from_millis(10),
            max_interval: Duration::from_millis(40),
            timeout: Duration::from_secs(2),
        };
        let r = wake_with_backoff(
            "aa:bb:cc:dd:ee:ff",
            t,
            &cancel,
            &mut || {
                probes += 1;
                probes >= 3
            },
            &mut |_| {
                sends += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(r, WakeOutcome::Awake);
        assert!(sends >= 1);

        // Immediate cancel
        let cancel2 = AtomicBool::new(true);
        let r2 = wake_with_backoff(
            "aa:bb:cc:dd:ee:ff",
            t,
            &cancel2,
            &mut || false,
            &mut |_| Ok(()),
        )
        .unwrap();
        assert_eq!(r2, WakeOutcome::Cancelled);

        // Timeout
        let cancel3 = AtomicBool::new(false);
        let t3 = BackoffTiming {
            initial: Duration::from_millis(15),
            max_interval: Duration::from_millis(30),
            timeout: Duration::from_millis(60),
        };
        let r3 = wake_with_backoff(
            "aa:bb:cc:dd:ee:ff",
            t3,
            &cancel3,
            &mut || false,
            &mut |_| Ok(()),
        )
        .unwrap();
        assert_eq!(r3, WakeOutcome::TimedOut);
    }
}
