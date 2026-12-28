use crate::hosts::{local_user, Host, Source};
use crate::Result;
use std::collections::HashSet;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lan {
    pub interface: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
}

impl Lan {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = mask(self.prefix);
        (u32::from(self.ip) & mask) == (u32::from(ip) & mask)
    }

    /// Addresses to probe, limited to at most the local /24.
    pub fn scan_addresses(&self) -> Vec<Ipv4Addr> {
        let prefix = self.prefix.clamp(24, 32);
        let m = mask(prefix);
        let net = u32::from(self.ip) & m;
        let broadcast = net | !m;
        let mut out = Vec::new();
        for n in net..=broadcast {
            if prefix < 31 && (n == net || n == broadcast) {
                continue;
            }
            let ip = Ipv4Addr::from(n);
            if ip.is_private() {
                out.push(ip);
            }
        }
        out
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

pub fn is_lan_interface(name: &str) -> bool {
    let excluded = [
        "lo",
        "zt",
        "tun",
        "tap",
        "wg",
        "tailscale",
        "docker",
        "virbr",
        "br-",
        "veth",
        "podman",
        "cni",
        "flannel",
        "vxlan",
        "ppp",
        "ipsec",
        "nord",
        "utun",
        "nebula",
    ];
    if name == "lo" || excluded.iter().any(|p| *p != "lo" && name.starts_with(p)) {
        return false;
    }
    let base = Path::new("/sys/class/net").join(name);
    // Physical Ethernet and Wi-Fi, or a VLAN/bond/bridge built on them.
    if base.join("device").exists() {
        return true;
    }
    if base.join("bonding").exists() || name.contains('.') {
        return base.exists();
    }
    false
}

pub fn lan_interfaces() -> Result<Vec<Lan>> {
    let out = run_bounded(
        Command::new("/usr/bin/ip").args(["-j", "-4", "addr", "show"]),
        Duration::from_secs(3),
    )?;
    parse_interfaces(&out)
}

pub fn parse_interfaces(json: &str) -> Result<Vec<Lan>> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("Cannot read network interfaces: {e}"))?;
    let mut out = Vec::new();
    for i in v.as_array().into_iter().flatten() {
        let Some(name) = i["ifname"].as_str() else {
            continue;
        };
        if !is_lan_interface(name) {
            continue;
        }
        let up = i["flags"]
            .as_array()
            .map(|f| f.iter().any(|x| x == "UP"))
            .unwrap_or(false);
        if !up || i["operstate"].as_str() == Some("DOWN") {
            continue;
        }
        for a in i["addr_info"].as_array().into_iter().flatten() {
            if let (Some(ip), Some(prefix)) = (
                a["local"].as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()),
                a["prefixlen"].as_u64(),
            ) {
                if ip.is_private() && prefix <= 32 {
                    out.push(Lan {
                        interface: name.into(),
                        ip,
                        prefix: prefix as u8,
                    });
                }
            }
        }
    }
    Ok(out)
}

/// Run a command with a deadline, returning whatever stdout it produced.
pub fn run_bounded(cmd: &mut Command, timeout: Duration) -> Result<String> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start discovery command: {e}"))?;
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut data = Vec::new();
        let _ = stdout.read_to_end(&mut data);
        data
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    let data = reader.join().unwrap_or_default();
    Ok(String::from_utf8_lossy(&data).to_string())
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(u8::is_ascii_digit) {
            let n: u16 = std::str::from_utf8(&b[i + 1..i + 4])
                .unwrap_or("0")
                .parse()
                .unwrap_or(0);
            out.push(n.min(255) as u8);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out)
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// Parse avahi-browse --parsable --resolve output.
pub fn parse_avahi(text: &str, lans: &[Lan]) -> Vec<Host> {
    let mut out: Vec<Host> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(';').collect();
        if f.len() < 9 || f[0] != "=" || f[2] != "IPv4" {
            continue;
        }
        if f[4] != "_ssh._tcp" && f[4] != "_sftp-ssh._tcp" {
            continue;
        }
        let Ok(ip) = f[7].parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(port) = f[8].parse::<u16>() else {
            continue;
        };
        if !lans.iter().any(|l| l.interface == f[1] && l.contains(ip)) {
            continue;
        }
        let name = unescape(f[3]);
        let h = Host::new(&name, &ip.to_string(), port, &local_user(), Source::Avahi);
        if h.validate().is_ok()
            && !out
                .iter()
                .any(|o| o.address == h.address && o.port == h.port)
        {
            out.push(h);
        }
    }
    out
}

/// Passive discovery through Avahi only. Never probes the subnet.
pub fn browse_avahi() -> Result<Vec<Host>> {
    let lans = lan_interfaces()?;
    if lans.is_empty() {
        return Ok(Vec::new());
    }
    let mut handles = Vec::new();
    for service in ["_ssh._tcp", "_sftp-ssh._tcp"] {
        handles.push(std::thread::spawn(move || {
            run_bounded(
                Command::new("/usr/bin/avahi-browse").args([
                    "--resolve",
                    "--terminate",
                    "--parsable",
                    "--no-db-lookup",
                    service,
                ]),
                Duration::from_secs(5),
            )
        }));
    }
    let mut text = String::new();
    let mut errors = Vec::new();
    for h in handles {
        match h.join() {
            Ok(Ok(t)) => text.push_str(&t),
            Ok(Err(e)) => errors.push(e),
            Err(_) => errors.push("Avahi discovery stopped unexpectedly.".into()),
        }
    }
    if text.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(parse_avahi(&text, &lans))
}

fn connect_from(
    local: Ipv4Addr,
    target: Ipv4Addr,
    port: u16,
    timeout: Duration,
) -> Option<TcpStream> {
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return None;
        }
        let stream = TcpStream::from_raw_fd(fd);
        let addr = |ip: Ipv4Addr, port: u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        let src = addr(local, 0);
        if libc::bind(
            fd,
            &src as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            return None;
        }
        stream.set_nonblocking(true).ok()?;
        let dst = addr(target, port);
        let rc = libc::connect(
            stream.as_raw_fd(),
            &dst as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if rc != 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err != Some(libc::EINPROGRESS) {
                return None;
            }
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            if libc::poll(&mut p, 1, timeout.as_millis() as libc::c_int) <= 0 {
                return None;
            }
            if stream.take_error().ok()?.is_some() {
                return None;
            }
        }
        stream.set_nonblocking(false).ok()?;
        let _: SocketAddr = SocketAddr::V4(SocketAddrV4::new(target, port));
        Some(stream)
    }
}

/// Active subnet scan. Call only in response to the user's Scan Network action.
pub fn scan_lan() -> Result<Vec<Host>> {
    let lans = lan_interfaces()?;
    let mut targets = Vec::new();
    let mut seen = HashSet::new();
    for l in lans.iter().take(4) {
        for ip in l.scan_addresses() {
            if seen.insert(ip) {
                targets.push((l.ip, ip));
            }
        }
    }
    let targets = Arc::new(targets);
    let next = Arc::new(AtomicUsize::new(0));
    let found = Arc::new(Mutex::new(Vec::new()));
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut workers = Vec::new();
    for _ in 0..32 {
        let targets = targets.clone();
        let next = next.clone();
        let found = found.clone();
        workers.push(std::thread::spawn(move || loop {
            let i = next.fetch_add(1, Ordering::SeqCst);
            if i >= targets.len() || Instant::now() >= deadline {
                break;
            }
            let (local, ip) = targets[i];
            if let Some(mut s) = connect_from(local, ip, 22, Duration::from_millis(400)) {
                let _ = s.set_read_timeout(Some(Duration::from_millis(700)));
                let mut buf = [0u8; 128];
                let mut data = Vec::new();
                let start = Instant::now();
                while data.len() < 4 && start.elapsed() < Duration::from_millis(700) {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&buf[..n]),
                    }
                }
                if data.starts_with(b"SSH-") {
                    found.lock().unwrap().push(ip);
                }
            }
        }));
    }
    for w in workers {
        let _ = w.join();
    }
    let mut ips = Arc::try_unwrap(found)
        .unwrap()
        .into_inner()
        .unwrap_or_default();
    ips.sort();
    Ok(ips
        .into_iter()
        .map(|ip| {
            Host::new(
                &ip.to_string(),
                &ip.to_string(),
                22,
                &local_user(),
                Source::Scan,
            )
        })
        .collect())
}
