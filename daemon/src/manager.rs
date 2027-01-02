//! Discovery, pairing and paired-peer traffic.
use crate::ca_client::CaClient;
use crate::confirm::Confirmer;
use crate::crypto::{self, Dh};
use crate::discovery::{self, Discovery};
use crate::fsutil::write_private;
use crate::limits::{Limiter, Outcome};
use crate::proto::{self, Agreed, First, Material, Msg};
use crate::secrets::Secrets;
use crate::wire::{after, decode, Got, Stream, Wire};
use crate::Result;
use ammonite_ssh_config::hosts::{local_user, Host, Source};
use ammonite_ssh_config::link::{
    cap_label, valid_id, Audio, Blocked, Link, Pairing, Peer, Sharing, Status, Transport, AVAILABLE,
};
use ammonite_ssh_config::public_key;
use ammonite_ssh_config::store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub enum Event {
    Changed,
    Prompt(Pairing),
    PromptDone(String),
    Clip(String, Vec<u8>),
    /// Host id now sharing input, or empty.
    Focus(String),
    /// Title and body of a passing notification.
    Notice(String, String),
    /// Result of a background action from the top-panel menu.
    MenuResult(String),
}

pub struct Config {
    pub store: Store,
    pub data: PathBuf,
    pub name: String,
    pub host: String,
    pub bind: SocketAddr,
    pub loopback: bool,
    pub avahi: Option<String>,
    pub confirmer: Option<Arc<dyn Confirmer>>,
    pub window: u32,
    pub default_on: bool,
    pub relay: Option<PathBuf>,
    pub lan_mouse_cert: Option<PathBuf>,
    pub input: Option<crate::input::Setup>,
    pub host_key: PathBuf,
    pub ca: Option<Arc<dyn CaClient>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Settings {
    sharing: bool,
    receive: bool,
    #[serde(default)]
    blocked: Vec<Blocked>,
}

enum Ctl {
    Decline,
    Block,
    Cancel,
    Pin(String),
}

struct Session {
    ctl: mpsc::Sender<Ctl>,
}

struct Listener {
    port: u16,
    stop: Arc<AtomicBool>,
}

struct Inner {
    set: Settings,
    peers: Vec<Peer>,
    pairing: Option<Pairing>,
    session: Option<Session>,
    listener: Option<Listener>,
    disco: Option<Discovery>,
    generation: u64,
    announced: bool,
    error: String,
    limits: Limiter,
    identity: Option<(Arc<Dh>, Secrets)>,
}

pub struct Manager {
    cfg: Config,
    inner: Mutex<Inner>,
    events: Box<dyn Fn(Event) + Send + Sync>,
    epoch: Instant,
    conns: AtomicUsize,
    sending: Mutex<std::collections::HashSet<String>>,
    store_lock: Mutex<()>,
    input: std::sync::OnceLock<imp::Input>,
    ptyxis_started: AtomicBool,
    shares_started: AtomicBool,
    pending_share: Mutex<Option<String>>,
    audio: audio::AudioState,
}

#[derive(Serialize, Deserialize)]
struct Request {
    op: String,
    #[serde(default)]
    mime: String,
}

/// Sharing and pairing prompts are on by default everywhere, Live image included.
pub const DEFAULT_ON: bool = true;

pub fn on_lan(ip: IpAddr, loopback: bool) -> bool {
    let ip = ip.to_canonical();
    if loopback {
        return ip.is_loopback();
    }
    let conf = std::fs::read_to_string("/etc/ammonite-link/headless.conf").unwrap_or_default();
    ammonite_ssh_config::ca::is_lan_ip(ip, false, &conf)
}

fn peer_source(from: Option<IpAddr>) -> String {
    match from {
        Some(IpAddr::V6(v)) if v.to_ipv4_mapped().is_some() => {
            format!("{} (IPv4-mapped IPv6)", v)
        }
        Some(ip) if ip.is_ipv4() => format!("{ip} (IPv4)"),
        Some(ip) => format!("{ip} (IPv6)"),
        None => "unknown peer (no IP address)".into(),
    }
}

fn authorized_line(peer: &str, key: &str, shell: bool) -> Result<String> {
    let k = public_key::parse_single(key, false)?;
    let body = format!("{} {} ammonite-link:{peer}", k.key_type, k.data);
    Ok(if shell {
        body
    } else {
        format!("restrict,command=\"/usr/bin/ammonite-linkd --ssh-relay {peer}\" {body}")
    })
}

fn valid_fp(s: &Option<String>) -> Option<String> {
    s.clone().filter(|f| {
        f.len() <= 128
            && !f.is_empty()
            && f.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":+/=-_".contains(&b))
    })
}

/// Lan Mouse's fingerprint: colon-separated SHA-256 of the certificate DER.
pub fn lan_mouse_fingerprint(pem: &str) -> Option<String> {
    use base64::Engine;
    use sha2::Digest;
    let body = pem
        .split("-----BEGIN CERTIFICATE-----")
        .nth(1)?
        .split("-----END CERTIFICATE-----")
        .next()?;
    let b64: String = body.split_whitespace().collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    Some(
        sha2::Sha256::digest(&der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn spaced(c: &str) -> String {
    if c.len() == 6 {
        format!("{} {}", &c[..3], &c[3..])
    } else {
        c.into()
    }
}

fn describe(p: &mut Pairing) {
    let caps = p
        .caps
        .iter()
        .map(|c| cap_label(c))
        .collect::<Vec<_>>()
        .join(", ");
    let who = format!("{} ({}) wants to share: {caps}.", p.peer_name, p.peer_host);
    if p.method == "pin" {
        p.title = format!("Pairing PIN {}", spaced(&p.pin));
        p.body = format!(
            "{who}\nPIN: {}\nTo accept, type this PIN on the other computer within {} seconds.",
            p.pin, p.seconds
        );
    } else {
        p.title = format!("Pairing code {}", spaced(&p.code));
        p.body = format!("{who} Check that this code matches, then press this computer's power button within {} seconds to accept.", p.seconds);
    }
}

impl Manager {
    pub fn new(mut cfg: Config, events: impl Fn(Event) + Send + Sync + 'static) -> Arc<Self> {
        let set = std::fs::read(cfg.data.join("settings.json"))
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or(Settings {
                sharing: cfg.default_on,
                receive: true,
                blocked: Vec::new(),
            });
        let setup = cfg.input.take();
        let m = Arc::new(Self {
            input: Default::default(),
            ptyxis_started: AtomicBool::new(false),
            shares_started: AtomicBool::new(false),
            pending_share: Mutex::new(None),
            audio: Default::default(),
            inner: Mutex::new(Inner {
                set,
                peers: vec![],
                pairing: None,
                session: None,
                listener: None,
                disco: None,
                generation: 0,
                announced: false,
                error: String::new(),
                limits: Limiter::default(),
                identity: None,
            }),
            cfg,
            events: Box::new(events),
            epoch: Instant::now(),
            conns: AtomicUsize::new(0),
            sending: Mutex::default(),
            store_lock: Mutex::new(()),
        });
        if let Some(s) = setup {
            m.start_input(s);
        }
        m.serve_relay();
        if m.cfg.ca.is_some() {
            m.start_cert_renewer();
        }
        m.apply();
        m
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    fn changed(&self) {
        (self.events)(Event::Changed);
    }

    fn identity(&self) -> Result<(Arc<Dh>, Secrets)> {
        let mut i = self.lock();
        if let Some(x) = &i.identity {
            return Ok(x.clone());
        }
        let s = Secrets::open(self.cfg.store.dir())?;
        let x = (Arc::new(s.identity()?), s);
        i.identity = Some(x.clone());
        Ok(x)
    }

    fn paired(&self) -> Vec<(Host, Link)> {
        self.cfg
            .store
            .saved_hosts()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|h| h.link.clone().map(|l| (h, l)))
            .collect()
    }

    fn by_peer(&self, peer: &str) -> Option<(Host, Link)> {
        self.paired().into_iter().find(|(_, l)| l.peer_id == peer)
    }

    fn by_host(&self, id: &str) -> Result<(Host, Link)> {
        self.paired()
            .into_iter()
            .find(|(h, _)| h.stable_id() == id)
            .ok_or_else(|| "This host is not paired.".into())
    }

    fn save(&self, s: &Settings) -> Result<()> {
        write_private(
            &self.cfg.data.join("settings.json"),
            &serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?,
        )
    }

    /// Bring the listener and the announcement in line with the settings.
    pub fn apply(self: &Arc<Self>) {
        self.kick_input();
        let any = !self.paired().is_empty();
        let want = {
            let i = self.lock();
            i.set.sharing && (i.set.receive || any || i.session.is_some())
        };
        if !want {
            let mut i = self.lock();
            if let Some(l) = i.listener.take() {
                l.stop.store(true, Ordering::SeqCst);
            }
            i.disco = None;
            i.generation += 1;
            i.announced = false;
            i.peers.clear();
            i.error.clear();
            drop(i);
            self.changed();
            return;
        }
        if let Err(e) = self.listen() {
            eprintln!("{e}");
            self.lock().error = e;
        }
        self.changed();
    }

    fn listen(self: &Arc<Self>) -> Result<()> {
        let (id, _) = self.identity()?;
        let caps = self.available();
        let mut i = self.lock();
        if i.listener.is_none() {
            let l = TcpListener::bind(self.cfg.bind)
                .or_else(|e| {
                    if e.kind() == std::io::ErrorKind::AddrInUse {
                        TcpListener::bind((self.cfg.bind.ip(), 0))
                    } else {
                        Err(e)
                    }
                })
                .map_err(|e| format!("Cannot listen for other computers: {e}"))?;
            let port = l.local_addr().map_err(|e| e.to_string())?.port();
            l.set_nonblocking(true).map_err(|e| e.to_string())?;
            let stop = Arc::new(AtomicBool::new(false));
            i.listener = Some(Listener {
                port,
                stop: stop.clone(),
            });
            let me = self.clone();
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match l.accept() {
                        Ok((s, from)) => {
                            let _ = s.set_nonblocking(false);
                            me.spawn_conn(Stream::Tcp(s), Some(from.ip()), None);
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(100)),
                    }
                }
            });
        }
        if i.disco.is_some() {
            return Ok(());
        }
        let Some(addr) = self.cfg.avahi.clone() else {
            return Ok(());
        };
        let fp = crypto::fingerprint(&id.public());
        let ssh_host_key = std::fs::read_to_string(&self.cfg.host_key)
            .ok()
            .and_then(|s| {
                let f: Vec<&str> = s.split_whitespace().collect();
                (f.len() >= 2 && f[0] == "ssh-ed25519").then(|| format!("{} {}", f[0], f[1]))
            })
            .unwrap_or_default();
        let me = Peer {
            ssh_host_key,
            id: crypto::id_of(&id.public()),
            name: self.cfg.name.clone(),
            port: i.listener.as_ref().map_or(0, |l| l.port),
            version: discovery::VERSION,
            caps,
            fingerprint: fp[..16].into(),
            ..Default::default()
        };
        i.generation += 1;
        let g = i.generation;
        let (a, b) = (self.clone(), self.clone());
        let lb = self.cfg.loopback;
        i.disco = Some(discovery::start(
            addr,
            me,
            discovery::Hooks {
                allowed: Box::new(move |s| s.parse().is_ok_and(|ip| on_lan(ip, lb))),
                changed: Box::new(move |p| {
                    let mut i = a.lock();
                    if i.generation == g {
                        i.peers = p;
                        drop(i);
                        a.kick_input();
                        a.changed();
                    }
                }),
                state: Box::new(move |r| {
                    let mut i = b.lock();
                    if i.generation != g {
                        return;
                    }
                    match r {
                        Ok(()) => {
                            i.announced = true;
                            i.error.clear();
                        }
                        Err(e) => {
                            eprintln!("Discovery unavailable: {e}");
                            i.announced = false;
                            i.error = format!("Discovery is unavailable: {e}");
                            i.disco = None;
                            i.peers.clear();
                            let c = b.clone();
                            std::thread::spawn(move || {
                                std::thread::sleep(Duration::from_secs(30));
                                c.apply();
                            });
                        }
                    }
                    drop(i);
                    b.changed();
                }),
            },
        ));
        Ok(())
    }

    pub fn status(&self) -> Status {
        let available = self.available();
        let i = self.lock();
        let public = i.identity.as_ref().map(|(d, _)| d.public());
        let mut st = Status {
            id: public.map(|p| crypto::id_of(&p)).unwrap_or_default(),
            name: self.cfg.name.clone(),
            fingerprint: public.map(|p| crypto::fingerprint(&p)).unwrap_or_default(),
            sharing: i.set.sharing,
            receive: i.set.receive,
            listening: i.listener.is_some(),
            port: i.listener.as_ref().map_or(0, |l| l.port),
            announced: i.announced,
            available,
            peers: i.peers.clone(),
            blocked: i.set.blocked.clone(),
            pairing: i.pairing.clone(),
            dropped: i.limits.dropped,
            error: i.error.clone(),
            ..Default::default()
        };
        drop(i);
        self.input_status(&mut st);
        st
    }

    fn spawn_conn(self: &Arc<Self>, s: Stream, from: Option<IpAddr>, relay: Option<String>) {
        if self.conns.fetch_add(1, Ordering::SeqCst) >= 16 {
            self.conns.fetch_sub(1, Ordering::SeqCst);
            eprintln!(
                "WARN: Connection from {} dropped: connection limit (16) reached.",
                peer_source(from)
            );
            return;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            if let Err(e) = me.handle(s, from, relay) {
                eprintln!("WARN: Connection ended: peer {}: {e}", peer_source(from));
            }
            me.conns.fetch_sub(1, Ordering::SeqCst);
        });
    }

    fn serve_relay(self: &Arc<Self>) {
        let Some(p) = self.cfg.relay.clone() else {
            return;
        };
        let _ = std::fs::remove_file(&p);
        let Ok(l) = UnixListener::bind(&p) else {
            eprintln!("Cannot create {}.", p.display());
            return;
        };
        let me = self.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                me.spawn_conn(Stream::Unix(s), None, Some(String::new()));
            }
        });
    }

    fn handle(
        self: &Arc<Self>,
        s: Stream,
        from: Option<IpAddr>,
        relay: Option<String>,
    ) -> Result<()> {
        if !self.lock().set.sharing {
            eprintln!(
                "WARN: Connection from {} dropped: sharing is off.",
                peer_source(from)
            );
            return Ok(());
        }
        let until = after(5);
        let mut w = Wire::new(s)?;
        let only = match relay {
            Some(_) => Some(String::from_utf8(w.recv_raw(until)?).map_err(|_| "Bad relay.")?),
            None => None,
        };
        let (first, raw) = w.recv::<First>(until)?;
        match first {
            First::Pair { .. } => match from {
                Some(ip) if only.is_none() && on_lan(ip, self.cfg.loopback) => {
                    eprintln!("INFO: Incoming pairing request from {}.", peer_source(from));
                    self.incoming(w, &raw, ip.to_canonical(), until)
                }
                _ => {
                    let reason = if from.is_none() {
                        if only.is_some() {
                            "request arrived through the relay without an IP address"
                        } else {
                            "sender IP address is unknown"
                        }
                    } else if only.is_some() {
                        "request arrived through the relay; pairing requires a direct connection"
                    } else {
                        "sender is not on the local network"
                    };
                    eprintln!(
                        "WARN: Incoming pairing request from {} dropped: {reason}.",
                        peer_source(from)
                    );
                    Ok(())
                }
            },
            First::Open { from: peer, to, .. } => {
                if only.is_some_and(|o| o != peer) {
                    eprintln!(
                        "WARN: Connection from {} dropped: relay identity does not match sender.",
                        peer_source(from)
                    );
                    return Ok(());
                }
                let (id, secrets) = self.identity()?;
                if to != crypto::id_of(&id.public()) {
                    eprintln!(
                        "WARN: Connection from {} dropped: addressed to a different computer.",
                        peer_source(from)
                    );
                    return Ok(());
                }
                let Some((_, l)) = self.by_peer(&peer) else {
                    eprintln!(
                        "WARN: Connection from {} dropped: sender is not paired.",
                        peer_source(from)
                    );
                    return Ok(());
                };
                let key = secrets.get(l.secret_ref.as_deref().unwrap_or(""))?;
                proto::accept(&mut w, &raw, &key[..], until)?;
                let req: Request = w.open(after(10))?;
                if req.op == "input" || req.op == "focus" {
                    let r = self.input_request(&peer, &req.op, &req.mime);
                    return w.seal(&r.unwrap_or_else(|| "off".into()));
                }
                if req.op == "share" {
                    let r = self.handle_share(&peer, &req.mime).unwrap_or_else(|e| e);
                    return w.seal(&r);
                }
                if req.op == "cert_renew" {
                    let r = self
                        .handle_cert_renew(&peer, from, &req.mime)
                        .unwrap_or_else(|e| e);
                    return w.seal(&r);
                }
                let reply = match req.op.as_str() {
                    "ping" => "ok",
                    "clip" => {
                        let data = w.open_raw(after(20))?;
                        // Re-read: the toggle may have changed meanwhile.
                        match self.by_peer(&peer) {
                            Some((_, l))
                                if l.sharing.clipboard
                                    && l.granted.iter().any(|c| c == "clipboard") =>
                            {
                                self.note_clip(Some((&req.mime, &data)));
                                self.clip_known(&peer, &data);
                                (self.events)(Event::Clip(req.mime, data));
                                "ok"
                            }
                            _ => "off",
                        }
                    }
                    _ => "unsupported",
                };
                w.seal(&reply)
            }
        }
    }

    fn begin(&self, p: Pairing) -> Result<mpsc::Receiver<Ctl>> {
        let mut i = self.lock();
        if i.session.is_some() {
            return Err("Another pairing is in progress.".into());
        }
        let (tx, rx) = mpsc::channel();
        i.session = Some(Session { ctl: tx });
        i.pairing = Some(p);
        Ok(rx)
    }

    fn update(&self, f: impl FnOnce(&mut Pairing)) -> Pairing {
        let mut i = self.lock();
        let p = i.pairing.get_or_insert_with(Default::default);
        f(p);
        let out = p.clone();
        drop(i);
        self.changed();
        out
    }

    fn finish(self: &Arc<Self>, state: &str, msg: &str, host: &str) {
        self.update(|p| {
            p.state = state.into();
            p.message = msg.into();
            p.host_id = host.into();
            p.pin.clear();
            p.body.clear();
        });
        self.lock().session = None;
        self.apply();
    }

    fn incoming(
        self: &Arc<Self>,
        mut w: Wire,
        raw: &[u8],
        ip: IpAddr,
        until: Instant,
    ) -> Result<()> {
        let addr = ip.to_string();
        let failed = |stage: &'static str| {
            move |e: String| {
                eprintln!("WARN: Incoming pairing from {ip} failed during {stage}: {e}");
                e
            }
        };
        {
            let mut i = self.lock();
            if !i.set.receive || i.set.blocked.iter().any(|b| b.address == addr) {
                let reason = if !i.set.receive {
                    "receiving pairing requests is off"
                } else {
                    "sender address is blocked"
                };
                eprintln!("WARN: Incoming pairing from {ip} dropped: {reason}.");
                return Ok(());
            }
            if i.session.is_some() {
                drop(i);
                eprintln!(
                    "WARN: Incoming pairing from {ip} refused: another pairing is in progress."
                );
                proto::refuse(&mut w, "busy");
                return Ok(());
            }
            if let Err(e) = i.limits.handshake(&addr, self.now()) {
                eprintln!("WARN: Incoming pairing from {ip} dropped: handshake rate limit ({e}).");
                return Ok(());
            }
        }
        let Some(conf) = self.cfg.confirmer.clone() else {
            eprintln!(
                "WARN: Incoming pairing from {ip} dropped: no confirmation helper is configured."
            );
            return Ok(());
        };
        let probe = conf.probe().map_err(|e| {
            eprintln!(
                "WARN: Incoming pairing from {ip} refused: power-button helper probe failed: {e}"
            );
            format!("Pairing request refused: {e}")
        })?;
        eprintln!(
            "INFO: Incoming pairing from {ip}: helper mode={}, power button available={}.",
            if probe.headless {
                "headless"
            } else {
                "desktop"
            },
            probe.button
        );
        let (id, _) = self.identity().map_err(failed("loading identity"))?;
        let port = self.status().port;
        let mut a = proto::respond(
            &mut w,
            raw,
            &id,
            &self.cfg.name,
            &self.cfg.host,
            port,
            until,
        )
        .map_err(failed("handshake"))?;
        let peer = crypto::id_of(&a.peer_key);
        let avail = self.available();
        if a.caps.iter().any(|c| !avail.contains(c)) {
            eprintln!(
                "WARN: Incoming pairing from {ip} refused: requested capabilities are unavailable."
            );
            proto::refuse(&mut w, "unavailable");
            return Ok(());
        }
        if self.by_peer(&peer).is_some() {
            eprintln!("WARN: Incoming pairing from {ip} refused: computer is already paired.");
            proto::refuse(&mut w, "paired");
            return Ok(());
        }
        {
            let mut i = self.lock();
            if i.set.blocked.iter().any(|b| b.id == peer) {
                eprintln!("WARN: Incoming pairing from {ip} dropped: sender device is blocked.");
                return Ok(());
            }
            if let Err(e) = i.limits.admit(&addr, &peer, self.now()) {
                eprintln!("WARN: Incoming pairing from {ip} dropped: prompt rate limit ({e}).");
                return Ok(());
            }
        }
        let req = crypto::hex(&crypto::random::<8>());
        let mut p = Pairing {
            request: req.clone(),
            state: "waiting".into(),
            method: if probe.button { "button" } else { "pin" }.into(),
            code: a.code.clone(),
            pin: if probe.button {
                String::new()
            } else {
                crypto::new_pin()
            },
            peer_name: a.peer.name.clone(),
            peer_host: if a.peer.host.is_empty() {
                addr.clone()
            } else {
                format!("{}, {addr}", a.peer.host)
            },
            caps: a.caps.clone(),
            seconds: self.cfg.window,
            ..Default::default()
        };
        describe(&mut p);
        let ctl = match self.begin(p.clone()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("WARN: Incoming pairing from {ip} refused: {e}");
                proto::refuse(&mut w, "busy");
                return Ok(());
            }
        };
        let prompt = format!("{}\n{}", p.title, p.body);
        let verdict = (|| -> std::result::Result<(), (&'static str, Outcome)> {
            let helper = conf
                .start(&req, self.cfg.window, probe.button, &prompt)
                .map_err(|e| {
                    eprintln!("WARN: Incoming pairing from {ip}: could not start confirmation helper: {e}");
                    ("unavailable", Outcome::Expired)
                })?;
            eprintln!(
                "INFO: Incoming pairing from {ip}: confirmation helper started, method={}, window={} s.",
                p.method, self.cfg.window
            );
            (self.events)(Event::Prompt(p.clone()));
            self.changed();
            w.send(&Msg::Method {
                pin: !probe.button,
                secs: self.cfg.window,
            })
            .map_err(|e| {
                eprintln!("WARN: Incoming pairing from {ip}: could not send pairing method to sender: {e}");
                ("cancelled", Outcome::Expired)
            })?;
            let end = after(self.cfg.window as u64);
            loop {
                match ctl.try_recv() {
                    Ok(Ctl::Block) => {
                        eprintln!("WARN: Incoming pairing from {ip}: user blocked the sender.");
                        let _ = self.block(Blocked {
                            id: peer.clone(),
                            address: addr.clone(),
                            name: p.peer_name.clone(),
                        });
                        return Err(("declined", Outcome::Declined));
                    }
                    Ok(Ctl::Decline | Ctl::Cancel) => {
                        eprintln!(
                            "WARN: Incoming pairing from {ip}: declined or cancelled locally."
                        );
                        return Err(("declined", Outcome::Declined));
                    }
                    _ => {}
                }
                match helper.try_recv() {
                    Ok(Ok(r)) if r == "pressed" && probe.button => {
                        eprintln!("INFO: Incoming pairing from {ip}: confirmation helper result: power button pressed.");
                        return Ok(());
                    }
                    Ok(Ok(r)) if r == "timeout" => {
                        eprintln!("WARN: Incoming pairing from {ip}: confirmation helper result: timeout.");
                        return Err(("timeout", Outcome::Expired));
                    }
                    Ok(Ok(r)) => {
                        eprintln!("WARN: Incoming pairing from {ip}: confirmation helper result {r:?}; cancelling.");
                        return Err(("cancelled", Outcome::Expired));
                    }
                    Ok(Err(e)) => {
                        eprintln!("WARN: Incoming pairing from {ip}: Confirmation failed: {e}");
                        return Err(("unavailable", Outcome::Expired));
                    }
                    Err(mpsc::TryRecvError::Disconnected) => {
                        eprintln!("WARN: Incoming pairing from {ip}: confirmation helper disconnected without a result.");
                        return Err(("unavailable", Outcome::Expired));
                    }
                    Err(_) => {}
                }
                if Instant::now() > end + Duration::from_secs(if probe.button { 5 } else { 0 }) {
                    eprintln!("WARN: Incoming pairing from {ip}: pairing window expired.");
                    return Err(("timeout", Outcome::Expired));
                }
                match w.poll(Duration::from_millis(50)) {
                    Got::Idle => {}
                    Got::Frame(f)
                        if matches!(
                            decode::<Msg>(&f),
                            Ok(Msg::Refused { ref why }) if why == "declined"
                        ) =>
                    {
                        eprintln!("WARN: Incoming pairing from {ip}: the initiating computer declined or cancelled.");
                        return Err(("declined", Outcome::Declined));
                    }
                    Got::Frame(f) if !probe.button => {
                        let m = decode::<Msg>(&f).map_err(|e| {
                            eprintln!("WARN: Incoming pairing from {ip}: invalid PIN message: {e}");
                            ("cancelled", Outcome::Expired)
                        })?;
                        return match proto::pin_respond(&mut w, &mut a, &p.pin, m, after(5)) {
                            // The session must still be allowed to accept.
                            Ok(true) => match conf.probe() {
                                Ok(_) => Ok(()),
                                Err(e) => {
                                    eprintln!("WARN: Incoming pairing from {ip}: PIN accepted, but helper probe refused the session: {e}");
                                    Err(("unavailable", Outcome::Expired))
                                }
                            },
                            Ok(false) => {
                                eprintln!(
                                    "WARN: Incoming pairing from {ip}: PIN verification failed."
                                );
                                Err(("pin", Outcome::Declined))
                            }
                            Err(e) => {
                                eprintln!(
                                    "WARN: Incoming pairing from {ip}: PIN exchange failed: {e}"
                                );
                                Err(("pin", Outcome::Declined))
                            }
                        };
                    }
                    Got::Closed => {
                        eprintln!("WARN: Incoming pairing from {ip}: sender closed the connection before confirmation.");
                        return Err(("cancelled", Outcome::Expired));
                    }
                    Got::Frame(_) => {
                        eprintln!("WARN: Incoming pairing from {ip}: sender sent an unexpected message while waiting for the power button.");
                        return Err(("cancelled", Outcome::Expired));
                    }
                }
            }
        })();
        conf.cancel(&req);
        (self.events)(Event::PromptDone(req));
        match verdict {
            Err((why, o)) => {
                eprintln!("WARN: Incoming pairing from {ip} ended without pairing: {why}.");
                proto::refuse(&mut w, why);
                self.lock().limits.record(&addr, &peer, o, self.now());
                let state = match why {
                    "declined" | "timeout" | "cancelled" => why,
                    _ => "failed",
                };
                self.finish(state, &proto::refused(why), "");
            }
            Ok(()) => {
                self.lock()
                    .limits
                    .record(&addr, &peer, Outcome::Accepted, self.now());
                match proto::send_accept(&mut w, &a)
                    .and_then(|_| self.complete(&mut w, &a, ip, false, probe.button))
                {
                    Ok(h) => {
                        eprintln!("INFO: Incoming pairing from {ip}: paired.");
                        self.finish("paired", &format!("Paired with {}.", a.peer.name), &h)
                    }
                    Err(e) => {
                        eprintln!("WARN: Incoming pairing from {ip}: confirmation succeeded, but completing pairing failed: {e}");
                        self.finish("failed", &e, "")
                    }
                }
            }
        }
        Ok(())
    }

    fn block(&self, b: Blocked) -> Result<()> {
        let mut i = self.lock();
        i.set.blocked.retain(|x| x.id != b.id);
        i.set.blocked.push(b);
        self.save(&i.set)
    }

    pub fn pair(self: &Arc<Self>, target: &str, caps: Vec<String>) -> Result<String> {
        // Only the ctl "pair" call that carries a folder choice sets this again.
        let _ = self.set_pending_share(None);
        proto::check_caps(&caps)?;
        let avail = self.available();
        if caps.iter().any(|c| !avail.contains(c)) {
            return Err("That feature is not available yet.".into());
        }
        let peer = {
            let i = self.lock();
            if !i.set.sharing {
                return Err("Turn on sharing first.".into());
            }
            match i.peers.iter().find(|p| p.id == target) {
                Some(p) => p.clone(),
                None => {
                    let sa: SocketAddr = target
                        .parse()
                        .or_else(|_| {
                            target.parse::<Ipv4Addr>().map(|ip| {
                                SocketAddr::from((ip, ammonite_ssh_config::link::DEFAULT_PORT))
                            })
                        })
                        .map_err(|_| "Unknown computer. Enter an IPv4 address.")?;
                    Peer {
                        name: sa.ip().to_string(),
                        address: sa.ip().to_string(),
                        port: sa.port(),
                        ..Default::default()
                    }
                }
            }
        };
        let ip: IpAddr = peer.address.parse().map_err(|_| "Bad address.")?;
        if !on_lan(ip, self.cfg.loopback) {
            return Err("Pairing works only with computers on the local network.".into());
        }
        if !peer.id.is_empty() && self.by_peer(&peer.id).is_some() {
            return Err("This computer is already paired.".into());
        }
        let req = crypto::hex(&crypto::random::<8>());
        let ctl = self.begin(Pairing {
            request: req.clone(),
            outgoing: true,
            state: "connecting".into(),
            peer_name: peer.name.clone(),
            peer_host: peer.address.clone(),
            caps: caps.clone(),
            ..Default::default()
        })?;
        self.apply();
        let me = self.clone();
        std::thread::spawn(move || {
            let r = me.outgoing(SocketAddr::new(ip, peer.port), &peer.fingerprint, caps, ctl);
            match r {
                Ok(Ok((h, n))) => me.finish("paired", &format!("Paired with {n}."), &h),
                Ok(Err(())) => me.finish("cancelled", "Pairing cancelled.", ""),
                Err(e) => {
                    let s = if e == proto::refused("declined") {
                        "declined"
                    } else if e == proto::refused("timeout") {
                        "timeout"
                    } else {
                        "failed"
                    };
                    me.finish(s, &e, "");
                }
            }
        });
        Ok(req)
    }

    fn outgoing(
        self: &Arc<Self>,
        sa: SocketAddr,
        fp: &str,
        caps: Vec<String>,
        ctl: mpsc::Receiver<Ctl>,
    ) -> Result<std::result::Result<(String, String), ()>> {
        let (id, _) = self.identity()?;
        let s = TcpStream::connect_timeout(&sa, Duration::from_secs(5))
            .map_err(|e| format!("Cannot reach the other computer: {e}"))?;
        let mut w = Wire::new(Stream::Tcp(s))?;
        let port = self.status().port;
        let lost = |e: String| {
            if e.contains("closed the connection") {
                proto::refused("")
            } else {
                e
            }
        };
        let mut a = proto::initiate(
            &mut w,
            &id,
            &self.cfg.name,
            &self.cfg.host,
            port,
            caps,
            fp,
            after(15),
        )
        .map_err(lost)?;
        if self.by_peer(&crypto::id_of(&a.peer_key)).is_some() {
            return Err("This computer is already paired. Unpair it first.".into());
        }
        let (Msg::Method { pin, secs }, _) = proto::expect(&mut w, after(10)).map_err(lost)? else {
            return Err("Unexpected reply.".into());
        };
        let secs = secs.min(30);
        self.update(|p| {
            p.state = "waiting".into();
            p.method = if pin { "pin" } else { "button" }.into();
            p.code = a.code.clone();
            p.peer_name = a.peer.name.clone();
            p.seconds = secs;
        });
        let end = after(secs as u64 + 10);
        let mut sent = false;
        loop {
            match ctl.try_recv() {
                Ok(Ctl::Pin(code)) if pin && !sent => {
                    sent = true;
                    proto::pin_initiate(&mut w, &mut a, &code, after(10))?;
                }
                Ok(Ctl::Pin(_)) | Err(mpsc::TryRecvError::Empty) => {}
                Ok(Ctl::Block) => {
                    self.block(Blocked {
                        id: crypto::id_of(&a.peer_key),
                        address: sa.ip().to_string(),
                        name: a.peer.name.clone(),
                    })?;
                    let _ = w.send(&Msg::Refused {
                        why: "declined".into(),
                    });
                    return Ok(Err(()));
                }
                Ok(Ctl::Decline) => {
                    let _ = w.send(&Msg::Refused {
                        why: "declined".into(),
                    });
                    return Ok(Err(()));
                }
                _ => return Ok(Err(())),
            }
            if Instant::now() > end {
                return Err(proto::refused("timeout"));
            }
            match w.poll(Duration::from_millis(50)) {
                Got::Idle => {}
                Got::Closed => return Err("The other computer closed the connection.".into()),
                Got::Frame(f) => {
                    let m: Msg = decode(&f)?;
                    if pin && !sent && matches!(m, Msg::Accepted { .. }) {
                        return Err("Unexpected reply.".into());
                    }
                    proto::recv_accept(&mut w, &a, m)?;
                    let h = self.complete(&mut w, &a, sa.ip(), true, !pin)?;
                    return Ok(Ok((h, a.peer.name)));
                }
            }
        }
    }

    fn material(&self, ssh_key: String) -> Material {
        let host_key = std::fs::read_to_string(&self.cfg.host_key)
            .ok()
            .and_then(|k| public_key::parse_single(&k, false).ok())
            .map(|k| format!("{} {}", k.key_type, k.data));
        let lan_mouse = self
            .cfg
            .lan_mouse_cert
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|p| lan_mouse_fingerprint(&p));
        let (ca_keys, ca_error) = match self.cfg.ca.as_ref().map(|c| c.ensure_ca()) {
            Some(Ok(k)) => (Some(k), None),
            Some(Err(e)) => {
                eprintln!("WARN: SSH certificate authority is unavailable: {e}");
                (
                    None,
                    Some(format!("SSH certificate authority is unavailable: {e}")),
                )
            }
            None => (None, None),
        };
        let user_ssh_key = if self.cfg.ca.is_some() {
            self.ensure_user_key().ok().map(|(_, p)| p)
        } else {
            None
        };
        if self.cfg.ca.is_some() {
            self.refresh_local_host_cert();
        }
        Material {
            user: local_user(),
            ssh_key,
            host_key,
            lan_mouse,
            rdp: None,
            user_ca_pub: ca_keys.as_ref().map(|k| k.user_ca_pub.clone()),
            host_ca_pub: ca_keys.as_ref().map(|k| k.host_ca_pub.clone()),
            user_ssh_key,
            addresses: self.local_addresses(),
            ca_error,
            rollback: true,
            host_principals: self.local_host_principals(
                self.identity()
                    .ok()
                    .map(|(id, _)| crypto::id_of(&id.public()))
                    .as_deref(),
            ),
        }
    }

    fn complete(
        self: &Arc<Self>,
        w: &mut Wire,
        a: &Agreed,
        ip: IpAddr,
        initiator: bool,
        by_button: bool,
    ) -> Result<String> {
        let (_, secrets) = self.identity()?;
        let secret = crypto::derive(&a.secret[..], &a.transcript, "pair secret");
        let (r, key) = secrets.create(&secret)?;
        let mine = self.material(key);
        let before = self.cfg.store.saved_hosts().unwrap_or_default();
        let res = (|| {
            let theirs: Material = if initiator {
                w.seal(&mine)?;
                w.open(after(10))?
            } else {
                let t = w.open(after(10))?;
                w.seal(&mine)?;
                t
            };
            if let Some(e) = &mine.ca_error {
                return Err(e.clone());
            }
            if let Some(e) = &theirs.ca_error {
                return Err(format!("The other computer: {e}"));
            }
            let h = self.record(a, &theirs, ip, &r, initiator, by_button)?;
            self.apply_pairing_share(&crypto::id_of(&a.peer_key), initiator);
            let peer = crypto::id_of(&a.peer_key);
            // Exchange signed SSH certificates when both sides have CA enabled.
            if self.cfg.ca.is_some() && theirs.user_ca_pub.is_some() {
                let peer_key = theirs.user_ssh_key.as_deref().unwrap_or(&theirs.ssh_key);
                let my_certs = self.mint_certs_for_peer(
                    &peer,
                    peer_key,
                    ip,
                    by_button,
                    false,
                    &theirs.addresses,
                )?;
                let their_certs: crate::proto::CertExchange = if initiator {
                    w.seal(&my_certs)?;
                    w.open(after(15))?
                } else {
                    let t = w.open(after(15))?;
                    w.seal(&my_certs)?;
                    t
                };
                let cert_text = their_certs
                    .cert
                    .as_deref()
                    .ok_or("The other computer did not send an SSH certificate.")?;
                let (host, link) = self.by_host(&h)?;
                self.install_peer_cert_and_config(
                    &host,
                    &link,
                    cert_text,
                    theirs.host_ca_pub.as_deref(),
                )?;
                self.cfg.store.update_host(&h, |host| {
                    if let Some(link) = host.link.as_mut() {
                        link.cert_valid_until = their_certs.valid_until;
                        link.cert_serial = their_certs.serial;
                    }
                    Ok(())
                })?;
            }
            let received = if initiator {
                w.seal(&"stored")?;
                w.open::<String>(after(10))?
            } else {
                let received = w.open::<String>(after(10))?;
                if received == "stored" {
                    w.seal(&"stored")?;
                }
                received
            };
            if received != "stored" {
                return Err("The other computer did not store the pairing.".into());
            }
            // Let the receiver know that the initiator got its final message.
            if theirs.rollback {
                if initiator {
                    w.seal(&"committed")?;
                } else if w.open::<String>(after(10))? != "committed" {
                    return Err("The other computer did not confirm the pairing.".into());
                }
            }
            if self.cfg.ca.is_some() && !self.cfg.loopback && theirs.user_ca_pub.is_some() {
                self.verify_cert_login_and_harden(h.clone());
            }
            Ok(h)
        })();
        if let Err(e) = &res {
            self.rollback_pairing(a, &r, &before);
            let _ = secrets.delete(&r);
            eprintln!("WARN: Pairing with {ip} failed and was rolled back: {e}");
        }
        res
    }

    fn clear_pair_access(&self, peer: &str, key: Option<&str>, alias: &str) {
        let store = &self.cfg.store;
        if let Some(ca) = &self.cfg.ca {
            // Do not revoke the user's persistent key: pairing can be retried.
            if let Err(e) = ca.set_peer_access(peer, &local_user(), false, false, None) {
                eprintln!("WARN: Could not remove SSH access after failed pairing: {e}");
            }
        }
        if let Some(k) = key {
            let _ = store.set_link_key(peer, k, None);
        }
        let _ = ammonite_ssh_config::ca::remove_user_cert(store.dir(), peer);
        let _ = ammonite_ssh_config::ca::set_known_hosts_ca(store.dir(), peer, &[], None);
        let _ = ammonite_ssh_config::ca::set_ssh_config_host(store.dir(), peer, None);
        let _ = store.set_link_host_key(alias, None);
    }

    fn rollback_pairing(&self, a: &Agreed, r: &str, before: &[Host]) {
        let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let store = &self.cfg.store;
        let peer = crypto::id_of(&a.peer_key);
        let current = store
            .saved_hosts()
            .unwrap_or_default()
            .into_iter()
            .find(|h| {
                h.link
                    .as_ref()
                    .is_some_and(|l| l.peer_id == peer && l.secret_ref.as_deref() == Some(r))
            });
        let Some(h) = current else { return };
        let l = h.link.as_ref().unwrap();
        let alias = format!("ammonite-link-{peer}");
        self.clear_pair_access(&peer, l.peer_ssh_key.as_deref(), &alias);
        let previous = before
            .iter()
            .find(|old| old.stable_id() == h.stable_id() || old.same_endpoint(&h));
        if let Err(e) = store.restore_host_after_pairing(&h, previous) {
            eprintln!("WARN: Could not restore the host entry after failed pairing: {e}");
        }
        self.forget_input(&peer);
    }

    fn record(
        &self,
        a: &Agreed,
        m: &Material,
        ip: IpAddr,
        r: &str,
        initiator: bool,
        by_button: bool,
    ) -> Result<String> {
        let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let store = &self.cfg.store;
        let peer = crypto::id_of(&a.peer_key);
        let raw_key = m.user_ssh_key.as_deref().unwrap_or(&m.ssh_key);
        let k = public_key::parse_single(raw_key, false)?;
        if k.key_type != "ssh-ed25519" {
            return Err("Unsupported SSH key from the other computer.".into());
        }
        let key = format!("{} {}", k.key_type, k.data);
        let addr = ip.to_string();
        let mut fresh = Host::new(&a.peer.name, &addr, 22, &m.user, Source::Saved);
        fresh.addresses = m.addresses.clone();
        if !fresh.addresses.contains(&addr) {
            fresh.addresses.push(addr.clone());
        }
        fresh.validate()?;
        let has = |c: &str| a.caps.iter().any(|x| x == c);
        let mut l = Link::paired(
            &peer,
            Sharing {
                input: has("input"),
                clipboard: has("clipboard"),
                audio: match (has("audio"), initiator) {
                    (false, _) => Audio::Off,
                    (true, true) => Audio::Receive,
                    (true, false) => Audio::Send,
                },
                screen: has("screen"),
                remote_workspace: has("workspace"),
                ..Default::default()
            },
        );
        l.fingerprint = crypto::fingerprint(&a.peer_key);
        l.granted = a.caps.clone();
        l.peer_ssh_key = Some(key.clone());
        l.peer_user_ca = m.user_ca_pub.clone();
        l.peer_host_ca = m.host_ca_pub.clone();
        if self.cfg.ca.is_some() && by_button {
            l.ssh_shell_access = true;
        }
        l.link_port = a.peer.port;
        l.secret_ref = Some(r.into());
        l.lan_mouse_fingerprint = valid_fp(&m.lan_mouse);
        if has("input") {
            l.input_control = initiator;
            l.peer_host = a.peer.host.clone();
            if initiator {
                l.input_edge = self.free_edge();
            }
        }
        l.rdp_fingerprint = valid_fp(&m.rdp);
        let advertised: Vec<String> = m
            .host_principals
            .iter()
            .filter(|n| certs::valid_host_name(n))
            .take(128)
            .cloned()
            .collect();
        if !advertised.is_empty() {
            l.extra
                .insert("host_principals".into(), serde_json::json!(advertised));
        }
        let alias = format!("ammonite-link-{peer}");
        if m.host_key.is_some() {
            l.ssh_host_alias = Some(alias.clone());
        }
        let host = match store
            .all_saved_hosts()?
            .into_iter()
            .find(|h| h.same_endpoint(&fresh))
        {
            Some(h) if h.link.is_some() => {
                return Err("Another paired host already uses this address.".into())
            }
            Some(h) => h,
            None => {
                fresh.host_key_alias = l.ssh_host_alias.clone();
                fresh
            }
        };
        let granted = if let Some(ca) = &self.cfg.ca {
            ca.set_peer_access(&peer, &local_user(), l.ssh_shell_access, true, None)
        } else {
            store.set_link_key(
                &peer,
                &key,
                Some(&authorized_line(&peer, &key, l.ssh_shell_access)?),
            )
        };
        let saved = (|| {
            granted?;
            if let Some(hk) = &m.host_key {
                store.set_link_host_key(&alias, Some(hk))?;
            }
            store.set_host_link(&host, Some(l))
        })();
        match saved {
            Ok(h) => Ok(h.stable_id()),
            Err(e) => {
                // The host may already have been saved if a later step failed.
                let saved_here = store
                    .saved_hosts()
                    .unwrap_or_default()
                    .into_iter()
                    .any(|h| {
                        h.link.as_ref().is_some_and(|l| {
                            l.peer_id == peer && l.secret_ref.as_deref() == Some(r)
                        })
                    });
                if !saved_here {
                    self.clear_pair_access(&peer, Some(&key), &alias);
                }
                Err(e)
            }
        }
    }

    pub fn unpair(&self, id: &str) -> Result<()> {
        let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (h, l) = self.by_host(id)?;
        let store = &self.cfg.store;
        if let Some(ca) = &self.cfg.ca {
            let _ = ca.set_peer_access(
                &l.peer_id,
                &local_user(),
                false,
                false,
                l.peer_ssh_key.as_deref(),
            );
        }
        let _ = ammonite_ssh_config::ca::remove_user_cert(store.dir(), &l.peer_id);
        let _ = ammonite_ssh_config::ca::set_known_hosts_ca(store.dir(), &l.peer_id, &[], None);
        let _ = ammonite_ssh_config::ca::set_ssh_config_host(store.dir(), &l.peer_id, None);
        if let Some(k) = &l.peer_ssh_key {
            let _ = store.set_link_key(&l.peer_id, k, None);
        }
        if let Some(r) = &l.secret_ref {
            self.identity()?.1.delete(r)?;
        }
        if let Some(alias) = &l.ssh_host_alias {
            store.set_link_host_key(alias, None)?;
        }
        store.update_host(&h.stable_id(), |h| {
            if h.host_key_alias.is_some() && h.host_key_alias == l.ssh_host_alias {
                h.host_key_alias = None;
            }
            h.link = None;
            Ok(())
        })?;
        self.forget_input(&l.peer_id);
        Ok(())
    }

    fn set_feature(&self, id: &str, f: &str, v: &str) -> Result<()> {
        if f == "audio" {
            if !matches!(v, "on" | "off" | "true" | "false") {
                return Err("Use on or off.".into());
            }
            self.audio_setting(id, Some(v == "on" || v == "true"))?;
            return Ok(());
        }
        if f == "edge" {
            self.set_edge(id, v)?;
            self.clear_refusal(&self.by_host(id)?.1.peer_id);
            self.kick_input();
            return Ok(());
        }
        let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (_, l) = self.by_host(id)?;
        let on = v == "on" || v == "true";
        if f != "transport" && !matches!(v, "on" | "off" | "true" | "false") {
            return Err("Use on or off.".into());
        }
        let store = &self.cfg.store;
        if f == "ssh" {
            if let Some(ca) = &self.cfg.ca {
                ca.set_peer_access(&l.peer_id, &local_user(), on, true, None)?;
            } else {
                let k = l
                    .peer_ssh_key
                    .as_deref()
                    .ok_or("No SSH key for this host.")?;
                store.set_link_key(&l.peer_id, k, Some(&authorized_line(&l.peer_id, k, on)?))?;
            }
        }
        store.update_host(id, |h| {
            let l = h.link.as_mut().ok_or("This host is not paired.")?;
            match f {
                "ssh" => l.ssh_shell_access = on,
                "ssh-restrict" => l.ssh_restrict_ip = on,
                "transport" => {
                    l.transport = match v {
                        "auto" => Transport::Auto,
                        "direct" => Transport::Direct,
                        "ssh" => Transport::Ssh,
                        _ => return Err("Use auto, direct or ssh.".into()),
                    }
                }
                "input" => {
                    if on && self.input.get().is_none() {
                        return Err("Input sharing needs Lan Mouse.".into());
                    }
                    if on && !imp::granted(l) {
                        return Err(
                            "This was not approved when pairing. Pair again to add it.".into()
                        );
                    }
                    l.sharing.input = on;
                }
                "clipboard" => {
                    if on && !l.granted.iter().any(|c| c == f) {
                        return Err(
                            "This was not approved when pairing. Pair again to add it.".into()
                        );
                    }
                    l.sharing.clipboard = on;
                }
                _ => return Err("That feature is not available yet.".into()),
            }
            Ok(())
        })?;
        if f == "input" {
            self.clear_refusal(&l.peer_id);
        }
        self.kick_input();
        Ok(())
    }

    fn request(
        &self,
        h: &Host,
        l: &Link,
        op: &str,
        mime: &str,
        data: Option<&[u8]>,
    ) -> Result<String> {
        if l.transport == Transport::Ssh {
            return Err("The SSH transport is not available yet.".into());
        }
        let (id, secrets) = self.identity()?;
        let key = secrets.get(l.secret_ref.as_deref().unwrap_or(""))?;
        // A discovered address is only a hint; the channel authenticates the peer.
        let hint = self
            .lock()
            .peers
            .iter()
            .find(|p| p.id == l.peer_id)
            .map(|p| (p.address.clone(), p.port));
        let (addr, port) = hint.unwrap_or((h.address.clone(), l.link_port));
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| "No direct address for this host.")?;
        let s = TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(3))
            .map_err(|e| format!("Cannot reach {}: {e}", h.name))?;
        let mut w = Wire::new(Stream::Tcp(s))?;
        proto::open(
            &mut w,
            &crypto::id_of(&id.public()),
            &l.peer_id,
            &key[..],
            after(5),
        )?;
        w.seal(&Request {
            op: op.into(),
            mime: mime.into(),
        })?;
        if let Some(d) = data {
            w.seal_raw(d)?;
        }
        w.open(after(20))
    }

    /// Send a local copy to every peer with clipboard sharing on. No queueing.
    pub fn send_clip(self: &Arc<Self>, mime: &str, data: &[u8]) {
        self.note_clip(Some((mime, data)));
        if !self.lock().set.sharing {
            return;
        }
        let data = Arc::new(data.to_vec());
        for (h, l) in self.paired() {
            if !l.sharing.clipboard || !self.sending.lock().unwrap().insert(l.peer_id.clone()) {
                continue;
            }
            let (me, mime, data) = (self.clone(), mime.to_string(), data.clone());
            std::thread::spawn(move || {
                match me.request(&h, &l, "clip", &mime, Some(&data)) {
                    Ok(r) if r == "ok" => me.clip_known(&l.peer_id, &data),
                    Ok(_) => {}
                    Err(e) => eprintln!("Clipboard not sent: {e}"),
                }
                me.sending.lock().unwrap().remove(&l.peer_id);
            });
        }
    }

    fn control(&self, req: &str, c: Ctl) -> Result<()> {
        let i = self.lock();
        match (&i.session, &i.pairing) {
            (Some(s), Some(p)) if p.request == req => {
                s.ctl.send(c).map_err(|_| "Pairing already ended.".into())
            }
            _ => Err("That pairing request has ended.".into()),
        }
    }

    /// Local control API. There is deliberately no way to accept from here.
    pub fn menu_dispatch(self: &Arc<Self>, op: &str, a: &Value) -> Result<Value> {
        self.menu_call(op, a)
    }

    pub fn call(self: &Arc<Self>, op: &str, a: &Value) -> Result<Value> {
        if op.starts_with("menu_") {
            return self.menu_call(op, a);
        }
        let s = |k: &str| a[k].as_str().unwrap_or("").to_string();
        let b = || a["on"].as_bool().ok_or("Missing on.");
        match op {
            "status" => return serde_json::to_value(self.status()).map_err(|e| e.to_string()),
            "sharing" | "receive" => {
                let on = b()?;
                let mut i = self.lock();
                if op == "sharing" {
                    i.set.sharing = on
                } else {
                    i.set.receive = on
                }
                self.save(&i.set)?;
                if !on && (op == "sharing" || i.pairing.as_ref().is_some_and(|p| !p.outgoing)) {
                    if let Some(x) = &i.session {
                        let _ = x.ctl.send(Ctl::Cancel);
                    }
                }
                drop(i);
                self.apply();
            }
            "pair" => {
                let caps: Vec<String> = serde_json::from_value(a["caps"].clone())
                    .map_err(|_| "Choose what to share.")?;
                let request = self.pair(&s("target"), caps)?;
                self.set_pending_share(a.get("share").and_then(|v| v.as_str()))?;
                return Ok(json!({ "request": request }));
            }
            "cancel" => self.control(&s("request"), Ctl::Cancel)?,
            "decline" => self.control(&s("request"), Ctl::Decline)?,
            "block" => self.control(&s("request"), Ctl::Block)?,
            "pin" => {
                let pin: String = s("pin").chars().filter(|c| !c.is_whitespace()).collect();
                if pin.len() != 6 || !pin.bytes().all(|c| c.is_ascii_digit()) {
                    return Err("Enter the six-digit PIN.".into());
                }
                self.control(&s("request"), Ctl::Pin(pin))?;
            }
            "unblock" => {
                let mut i = self.lock();
                i.set.blocked.retain(|x| x.id != s("id"));
                self.save(&i.set)?;
                drop(i);
                self.changed();
            }
            "unpair" => {
                self.unpair(&s("host"))?;
                self.apply();
            }
            "set" => {
                self.set_feature(&s("host"), &s("feature"), &s("value"))?;
                self.changed();
            }
            "hook" => self.hook(&s("kind"), &s("host"))?,
            "ping" => {
                let (h, l) = self.by_host(&s("host"))?;
                return Ok(json!({ "reply": self.request(&h, &l, "ping", "", None)? }));
            }
            "cert_renew" => {
                let valid_until = self.renew_cert_for_host(&s("host"))?;
                return Ok(json!({ "valid_until": valid_until }));
            }
            "cert_revoke" => {
                self.unpair(&s("host"))?;
                self.apply();
            }
            "audio" => {
                let on = match a.get("on") {
                    Some(_) => Some(b()?),
                    None => None,
                };
                return self.audio_setting(&s("host"), on);
            }
            "share" => {
                let offer = a.get("offer").and_then(|v| v.as_str());
                return self.share_setting(&s("host"), offer);
            }
            "ptyxis" => {
                let on = match a.get("on") {
                    Some(_) => Some(b()?),
                    None => None,
                };
                return self.ptyxis_setting(on);
            }
            "waypipe" => {
                let on = match a.get("on") {
                    Some(_) => Some(b()?),
                    None => None,
                };
                return self.waypipe_setting(on);
            }
            "ssh_passwords" => {
                let on = a["on"].as_bool().ok_or("Use on or off.")?;
                let ca = self
                    .cfg
                    .ca
                    .as_ref()
                    .ok_or("SSH CA helper is not available.")?;
                ca.set_password_auth(on)?;
                return Ok(json!({ "passwords": on }));
            }
            _ => return Err(format!("Unknown operation {op}.")),
        }
        Ok(json!({}))
    }
}

pub fn relay_path() -> PathBuf {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let d = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| format!("/run/user/{uid}").into());
    d.join("ammonite-link.sock")
}

/// Forced command for a restricted pairing key: joins stdin/stdout to the
/// daemon, which accepts only that peer's authenticated channel.
pub fn relay(peer: &str) -> Result<()> {
    if !valid_id(peer) {
        return Err("Invalid peer.".into());
    }
    // A restricted peer may request only this additional fixed action.
    // Use the peer id stored in the forced command, not the one it sends.
    if let Ok(cmd) = std::env::var("SSH_ORIGINAL_COMMAND") {
        if let Some(id) = cmd.strip_prefix("/usr/bin/ammonite-linkd --remote-poweroff ") {
            if valid_id(id) {
                return remote_poweroff(peer);
            }
        }
    }
    let mut s = std::os::unix::net::UnixStream::connect(relay_path())
        .map_err(|_| "Chain Link is not running.")?;
    use std::io::Write;
    s.write_all(&(peer.len() as u32).to_be_bytes())
        .and_then(|_| s.write_all(peer.as_bytes()))
        .map_err(|e| e.to_string())?;
    let mut up = s.try_clone().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut std::io::stdin().lock(), &mut up);
        let _ = up.shutdown(Shutdown::Write);
    });
    let mut out = std::io::stdout().lock();
    let mut buf = [0u8; 16384];
    loop {
        match std::io::Read::read(&mut s, &mut buf) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => {
                if out.write_all(&buf[..n]).and_then(|_| out.flush()).is_err() {
                    return Ok(());
                }
            }
        }
    }
}

#[path = "manager_certs.rs"]
mod certs;
#[path = "manager_menu.rs"]
mod menu;
pub use menu::remote_poweroff;
#[path = "manager_ptyxis.rs"]
mod ptyxis;
#[path = "manager_shares.rs"]
mod shares;
#[path = "manager_audio.rs"]
mod audio;
#[path = "manager_input.rs"]
mod imp;

#[cfg(test)]
#[path = "manager_tests.rs"]
mod tests;
