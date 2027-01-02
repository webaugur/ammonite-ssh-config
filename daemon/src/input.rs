//! Drives Lan Mouse 0.12: IPC while it runs, its config file while stopped.
//! Only entries tagged as ours are touched.
use crate::fsutil::write_private;
use crate::Result;
use ammonite_ssh_config::link::{valid_id, Edge};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const PORT: u16 = 4242;
const TAG: &str = "ammonite-link:";
const UNIT: &str = "ammonite-link-input.service";
/// Used by ammonite-link 0.4.1.
const OLD_UNIT: &str = "lan-mouse.service";

/// Whether this user has a desktop session right now.
pub fn desktop_active() -> bool {
    Command::new("systemctl").args(["--user", "is-active", "--quiet", "graphical-session.target"])
        .stdin(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

pub enum Launch {
    /// The packaged user unit.
    Systemd,
    /// A child with dummy backends on this UDP port, for tests.
    Dummy(u16),
    /// Config file only.
    FileOnly,
}

pub struct Setup {
    pub dir: PathBuf,
    pub socket: PathBuf,
    /// Command that receives "ctl hook enter|leave HOST".
    pub hook: String,
    pub launch: Launch,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Client {
    pub id: String,
    pub hostname: Option<String>,
    pub ips: Vec<IpAddr>,
    pub port: u16,
    pub edge: Edge,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Want {
    /// (host id, fingerprint, description)
    pub keys: Vec<(String, String, String)>,
    pub clients: Vec<Client>,
    pub run: bool,
    /// This computer controls another, even if that client is paused.
    pub controls: bool,
    /// Clients kept configured but deactivated while their peer refuses input.
    pub paused: Vec<String>,
}

pub fn valid_fp(f: &str) -> bool {
    f.len() == 95
        && f.split(':').count() == 32
        && f.split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with(['-', '.'])
        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn key_owner(desc: &str) -> Option<&str> {
    desc.strip_prefix(TAG)?.split(' ').next()
}

fn client_owner(hook: &str) -> Option<&str> {
    let id = hook.split_once(" ctl hook enter ")?.1;
    valid_id(id).then_some(id)
}

fn desc(id: &str, name: &str) -> String {
    let n: String = name.chars().filter(|c| !c.is_control()).take(40).collect();
    format!("{TAG}{id} {n}").trim_end().to_string()
}

fn quote(s: &str) -> String {
    if s.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b)) {
        s.into()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[derive(Default)]
struct Seen {
    fp: String,
    port: u16,
    keys: BTreeMap<String, String>,
    clients: Vec<(u64, Value, bool)>,
}

struct Ipc {
    w: UnixStream,
    r: BufReader<UnixStream>,
}

fn io(e: std::io::Error) -> String {
    format!("Lan Mouse: {e}")
}

impl Ipc {
    fn open(p: &PathBuf) -> Option<Self> {
        let w = UnixStream::connect(p).ok()?;
        w.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        w.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
        let r = BufReader::new(w.try_clone().ok()?);
        Some(Self { w, r })
    }
    fn send(&mut self, v: Value) -> Result<()> {
        self.w.write_all(format!("{v}\n").as_bytes()).map_err(io)
    }
    fn until(&mut self, name: &str) -> Result<Value> {
        let end = Instant::now() + Duration::from_secs(8);
        while Instant::now() < end {
            let mut l = String::new();
            if self.r.read_line(&mut l).map_err(io)? == 0 {
                return Err("Lan Mouse closed the connection.".into());
            }
            let v: Value = serde_json::from_str(&l).map_err(|e| e.to_string())?;
            if let Some(x) = v.get(name) {
                return Ok(x.clone());
            }
        }
        Err("Lan Mouse did not answer.".into())
    }
    fn read(&mut self) -> Result<Seen> {
        let list = self.until("Enumerate")?;
        let port = self.until("PortChanged")?[0].as_u64().unwrap_or(PORT as u64) as u16;
        let fp = self.until("PublicKeyFingerprint")?.as_str().unwrap_or("").to_string();
        let keys = serde_json::from_value(self.until("AuthorizedUpdated")?).map_err(|e| e.to_string())?;
        let clients = list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| Some((c[0].as_u64()?, c[1].clone(), c[2]["active"].as_bool()?)))
            .collect();
        Ok(Seen { fp, port, keys, clients })
    }
    /// Wait until earlier requests were processed.
    fn barrier(&mut self) -> Result<Seen> {
        self.send(json!("Sync"))?;
        self.read()
    }
}

pub struct Driver {
    s: Setup,
    child: Option<Child>,
    pub fp: Option<String>,
    pub port: u16,
}

impl Driver {
    pub fn new(s: Setup) -> Self {
        Self { s, child: None, fp: None, port: PORT }
    }

    fn file(&self) -> PathBuf {
        self.s.dir.join("config.toml")
    }
    fn marker(&self) -> PathBuf {
        self.s.socket.with_file_name("ammonite-link-lan-mouse")
    }
    fn hook(&self, kind: &str, id: &str) -> String {
        format!("{} ctl hook {kind} {id}", quote(&self.s.hook))
    }
    fn running(&self) -> bool {
        !matches!(self.s.launch, Launch::FileOnly) && UnixStream::connect(&self.s.socket).is_ok()
    }
    fn owned(&self) -> bool {
        self.child.is_some() || (matches!(self.s.launch, Launch::Systemd) && self.marker().exists())
    }

    fn load(&self) -> Result<toml::Table> {
        match std::fs::read_to_string(self.file()) {
            Ok(t) => toml::from_str::<toml::Table>(&t).map_err(|e| format!("Cannot read the Lan Mouse config: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml::Table::new()),
            Err(e) => Err(io(e)),
        }
    }
    fn store(&self, t: &toml::Table) -> Result<()> {
        std::fs::create_dir_all(&self.s.dir).map_err(io)?;
        write_private(&self.file(), toml::to_string(t).map_err(|e| e.to_string())?.as_bytes())
    }

    fn cert(&self, t: &toml::Table) -> Option<String> {
        let p = t.get("cert_path").and_then(|v| v.as_str()).map(PathBuf::from)
            .unwrap_or_else(|| self.s.dir.join("lan-mouse.pem"));
        crate::manager::lan_mouse_fingerprint(&std::fs::read_to_string(p).ok()?)
    }

    /// Edges held by clients the user created.
    pub fn user_edges(&self) -> Vec<Edge> {
        self.load().map(|t| user_edges(&t)).unwrap_or_default()
    }

    fn env_file(&self) -> PathBuf {
        self.s.socket.with_file_name("ammonite-link-input.env")
    }

    /// Capture is needed only to control another computer from a desktop.
    fn mode(&self, want: &Want) -> &'static str {
        if (want.controls || !want.clients.is_empty() || !self.user_edges().is_empty()) && desktop_active() { "control" } else { "receive" }
    }

    fn systemctl(verb: &str, unit: &str) -> Result<()> {
        let o = Command::new("systemctl").args(["--user", verb, unit]).stdin(Stdio::null()).output().map_err(io)?;
        if o.status.success() { Ok(()) } else { Err(format!("Cannot {verb} Lan Mouse: {}", String::from_utf8_lossy(&o.stderr).trim())) }
    }

    fn unit_active(&self) -> bool {
        matches!(self.s.launch, Launch::Systemd)
            && Command::new("systemctl").args(["--user", "is-active", "--quiet", UNIT])
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                .status().is_ok_and(|s| s.success())
    }

    fn start(&mut self, want: &Want) -> Result<()> {
        match self.s.launch {
            Launch::FileOnly => return Ok(()),
            Launch::Systemd => {
                let m = self.mode(want);
                std::fs::write(self.env_file(), format!("LAN_MOUSE_MANAGED={m}\n")).map_err(io)?;
                Self::systemctl("start", UNIT)?;
                std::fs::write(self.marker(), m).map_err(io)?;
            }
            Launch::Dummy(port) => {
                use std::os::unix::process::CommandExt;
                let bin = std::env::var("AMMONITE_TEST_LAN_MOUSE").unwrap_or_else(|_| "/usr/bin/lan-mouse".into());
                let emu = std::env::var("AMMONITE_TEST_EMULATION").unwrap_or_else(|_| "dummy".into());
                let mut c = Command::new(bin);
                c.args(["--capture-backend", "dummy", "--emulation-backend", &emu, "--port", &port.to_string(), "daemon"])
                    .env_remove("DISPLAY").env_remove("WAYLAND_DISPLAY").stdin(Stdio::null());
                // SAFETY: prctl is async-signal-safe.
                unsafe { c.pre_exec(|| { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM); Ok(()) }); }
                self.child = Some(c.spawn().map_err(io)?);
            }
        }
        // At login Lan Mouse can take longer than a few seconds to open its
        // socket. Stopping it here and starting it again creates a new portal
        // capture session, and GNOME asks to approve input capture again.
        let wait = if matches!(self.s.launch, Launch::Systemd) { 60 } else { 8 };
        let end = Instant::now() + Duration::from_secs(wait);
        while !self.running() {
            if Instant::now() > end {
                if self.unit_active() {
                    return Err("Lan Mouse is still starting.".into());
                }
                self.stop();
                return Err("Lan Mouse did not start.".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            // SAFETY: the child has not been reaped.
            unsafe { libc::kill(c.id() as i32, libc::SIGINT); }
            for _ in 0..30 {
                if !matches!(c.try_wait(), Ok(None)) { return; }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = c.kill();
            let _ = c.wait();
        } else if self.owned() {
            let old = std::fs::read_to_string(self.marker()).is_ok_and(|m| m.is_empty());
            if let Err(e) = Self::systemctl("stop", if old { OLD_UNIT } else { UNIT }) { eprintln!("{e}"); }
            let _ = std::fs::remove_file(self.marker());
            let _ = std::fs::remove_file(self.env_file());
        }
    }

    /// Returns a warning about entries that could not be applied.
    pub fn apply(&mut self, want: &Want) -> Result<String> {
        if let Some(c) = &mut self.child {
            if !matches!(c.try_wait(), Ok(None)) { self.child = None; }
        }
        if !want.run && self.owned() {
            self.stop();
        } else if matches!(self.s.launch, Launch::Systemd) && self.owned() && self.running() {
            // Restart when a desktop appears or goes away, or the role changes.
            // Never restart a Lan Mouse that is still starting: its marker is
            // written only once it runs.
            let was = std::fs::read_to_string(self.marker()).unwrap_or_default();
            if was != self.mode(want) { self.stop(); }
        }
        let mut warn = String::new();
        if !self.running() {
            warn = self.apply_file(want)?;
            // This computer controls another but its desktop is not up yet:
            // wait, instead of starting in "receive" mode and restarting in
            // "control" mode (a second portal session) once the desktop starts.
            let wait_for_desktop = want.controls && matches!(self.s.launch, Launch::Systemd) && !desktop_active();
            if want.run && !wait_for_desktop { self.start(want)?; }
        }
        if self.running() {
            let (w, revoked) = self.apply_ipc(want)?;
            warn = w;
            // Upstream keeps an open connection after its key is removed.
            if revoked && self.owned() {
                self.stop();
                self.apply_file(want)?;
                self.start(want)?;
            }
        } else {
            let t = self.load()?;
            self.fp = self.cert(&t);
            self.port = t.get("port").and_then(|v| v.as_integer()).map_or(PORT, |p| p as u16);
        }
        Ok(warn)
    }

    fn apply_file(&self, want: &Want) -> Result<String> {
        let old = self.load()?;
        let mut t = old.clone();
        let mut warn = String::new();
        let taken = user_edges(&t);

        let mut keys = t.get("authorized_fingerprints").and_then(|v| v.as_table()).cloned().unwrap_or_default();
        keys = keys.into_iter().filter(|(_, v)| v.as_str().and_then(key_owner).is_none()).collect();
        for (id, fp, name) in &want.keys {
            if !keys.contains_key(fp) {
                keys.insert(fp.clone(), desc(id, name).into());
            }
        }
        if !keys.is_empty() || t.contains_key("authorized_fingerprints") {
            t.insert("authorized_fingerprints".into(), keys.into());
        }

        let mut list: Vec<toml::Value> = t.get("clients").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        list.retain(|c| owner_of(c).is_none());
        for c in &want.clients {
            if taken.contains(&c.edge) { warn = busy(c.edge); continue; }
            let mut e = toml::Table::new();
            if let Some(h) = &c.hostname { e.insert("hostname".into(), h.clone().into()); }
            e.insert("ips".into(), c.ips.iter().map(|i| toml::Value::from(i.to_string())).collect::<Vec<_>>().into());
            if c.port != PORT { e.insert("port".into(), (c.port as i64).into()); }
            e.insert("position".into(), c.edge.as_str().into());
            e.insert("activate_on_startup".into(), (!want.paused.contains(&c.id)).into());
            e.insert("enter_hook".into(), self.hook("enter", &c.id).into());
            e.insert("leave_hook".into(), self.hook("leave", &c.id).into());
            list.push(e.into());
        }
        if list.is_empty() { t.remove("clients"); } else { t.insert("clients".into(), list.into()); }
        if t != old { self.store(&t)?; }
        Ok(warn)
    }

    fn apply_ipc(&mut self, want: &Want) -> Result<(String, bool)> {
        let mut c = Ipc::open(&self.s.socket).ok_or("Cannot reach Lan Mouse.")?;
        let seen = c.read()?;
        self.fp = Some(seen.fp.clone()).filter(|f| valid_fp(f));
        self.port = seen.port;
        let (mut warn, mut revoked, mut dirty) = (String::new(), false, false);

        for (fp, d) in &seen.keys {
            if let Some(id) = key_owner(d) {
                if !want.keys.iter().any(|k| k.0 == id && &k.1 == fp) {
                    c.send(json!({"RemoveAuthorizedKey": fp}))?;
                    revoked = true;
                }
            }
        }
        for (id, fp, name) in &want.keys {
            let d = desc(id, name);
            match seen.keys.get(fp) {
                Some(o) if o == &d || key_owner(o).is_none() => {}
                _ => { c.send(json!({"AuthorizeKey": [d, fp]}))?; dirty = true; }
            }
        }

        let owner = |v: &Value| v["cmd"].as_str().and_then(client_owner).map(String::from);
        let edge = |v: &Value| Edge::parse(v["pos"].as_str().unwrap_or("")).unwrap_or_default();
        let taken: Vec<Edge> = seen.clients.iter().filter(|(_, v, a)| *a && owner(v).is_none()).map(|(_, v, _)| edge(v)).collect();
        let mut have = BTreeMap::new();
        for (h, v, a) in &seen.clients {
            let Some(id) = owner(v) else { continue };
            if want.clients.iter().any(|w| w.id == id && !taken.contains(&w.edge)) && !have.contains_key(&id) {
                have.insert(id, (*h, v.clone(), *a));
            } else {
                c.send(json!({"Delete": h}))?;
                dirty = true;
            }
        }
        for w in &want.clients {
            if taken.contains(&w.edge) { warn = busy(w.edge); continue; }
            let (h, v, active) = match have.remove(&w.id) {
                Some(x) => x,
                None => {
                    c.send(json!("Create"))?;
                    let n = c.until("Created")?;
                    (n[0].as_u64().ok_or("Bad reply from Lan Mouse.")?, n[1].clone(), false)
                }
            };
            let (enter, leave) = (self.hook("enter", &w.id), self.hook("leave", &w.id));
            let mut reqs = vec![];
            if v["cmd"] != json!(enter) { reqs.push(json!({"UpdateEnterHook": [h, enter]})); }
            if v["leave_cmd"] != json!(leave) { reqs.push(json!({"UpdateLeaveHook": [h, leave]})); }
            if v["hostname"] != json!(w.hostname) { reqs.push(json!({"UpdateHostname": [h, w.hostname]})); }
            let mut ips: Vec<IpAddr> = serde_json::from_value(v["fix_ips"].clone()).unwrap_or_default();
            ips.sort();
            if ips != w.ips { reqs.push(json!({"UpdateFixIps": [h, w.ips]})); }
            if v["port"] != json!(w.port) { reqs.push(json!({"UpdatePort": [h, w.port]})); }
            if edge(&v) != w.edge { reqs.push(json!({"UpdatePosition": [h, w.edge.as_str()]})); }
            if want.paused.contains(&w.id) {
                if active { reqs.push(json!({"Activate": [h, false]})); }
            } else if !active { reqs.push(json!({"Activate": [h, true]})); }
            if !reqs.is_empty() {
                dirty = true;
                for r in reqs { c.send(r)?; }
            }
        }
        if dirty || revoked {
            c.send(json!("SaveConfiguration"))?;
            let now = c.barrier()?;
            // Upstream 0.12 does not save an empty client list.
            if now.clients.is_empty() && self.load()?.contains_key("clients") {
                self.apply_file(want)?;
            }
        }
        Ok((warn, revoked))
    }
}

fn busy(e: Edge) -> String {
    format!("The {} edge is used by another Lan Mouse computer. Choose another edge.", e.as_str())
}

fn owner_of(c: &toml::Value) -> Option<&str> {
    c.get("enter_hook")?.as_str().and_then(client_owner)
}

fn user_edges(t: &toml::Table) -> Vec<Edge> {
    t.get("clients").and_then(|v| v.as_array()).into_iter().flatten()
        .filter(|c| owner_of(c).is_none() && c.get("activate_on_startup").and_then(|v| v.as_bool()) == Some(true))
        .map(|c| c.get("position").and_then(|v| v.as_str()).and_then(Edge::parse).unwrap_or(Edge::Left))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn setup(d: &std::path::Path, launch: Launch) -> Driver {
        Driver::new(Setup { dir: d.into(), socket: d.join("s"), hook: "/usr/bin/ammonite-link".into(), launch })
    }
    fn want() -> Want {
        Want {
            keys: vec![("abc".into(), "ab:".repeat(31) + "ab", "Lab".into())],
            clients: vec![Client { id: "abc".into(), hostname: Some("lab.local".into()), ips: vec!["10.0.0.2".parse().unwrap()], port: PORT, edge: Edge::Right }],
            run: true,
            controls: true,
            paused: vec![],
        }
    }

    #[test]
    fn file_keeps_user_entries() {
        let t = tempfile::tempdir().unwrap();
        let mut d = setup(t.path(), Launch::FileOnly);
        let user = "port = 4300\nrelease_bind = [\"KeyA\"]\n[authorized_fingerprints]\n\"aa:bb\" = \"mine\"\n[[clients]]\nhostname = \"mine\"\nposition = \"left\"\nactivate_on_startup = true\n";
        std::fs::write(d.file(), user).unwrap();
        let before = d.load().unwrap();
        assert_eq!(d.user_edges(), [Edge::Left]);
        d.apply(&want()).unwrap();
        let now = d.load().unwrap();
        assert_eq!(now["clients"].as_array().unwrap().len(), 2);
        assert_eq!(now["clients"][1]["enter_hook"].as_str(), Some("/usr/bin/ammonite-link ctl hook enter abc"));
        assert_eq!(d.port, 4300);
        let mut w = want();
        w.clients[0].edge = Edge::Left;
        assert!(d.apply(&w).unwrap().contains("left edge"));
        d.apply(&Want::default()).unwrap();
        assert_eq!(d.load().unwrap(), before);
        std::fs::write(d.file(), "not [ toml").unwrap();
        assert!(d.apply(&want()).is_err());
    }

    #[test]
    fn ipc_creates_and_tags() {
        let t = tempfile::tempdir().unwrap();
        let mut d = setup(t.path(), Launch::Dummy(1));
        let l = UnixListener::bind(&d.s.socket).unwrap();
        let fp = "cd:".repeat(31) + "cd";
        let f2 = fp.clone();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let sync = [json!({"Enumerate": []}), json!({"PortChanged": [4242, null]}), json!({"PublicKeyFingerprint": f2}), json!({"AuthorizedUpdated": {}})]
                .iter().map(|v| format!("{v}\n")).collect::<String>();
            s.write_all(sync.as_bytes()).unwrap();
            let mut got = vec![];
            for line in BufReader::new(s.try_clone().unwrap()).lines() {
                let v: Value = serde_json::from_str(&line.unwrap()).unwrap();
                if v == "Create" {
                    let n = json!({"Created": [7, {"hostname": null, "fix_ips": [], "port": 4242, "pos": "left", "cmd": null, "leave_cmd": null}, {"active": false}]});
                    s.write_all(format!("{n}\n").as_bytes()).unwrap();
                }
                let end = v == "Sync";
                got.push(v);
                if end { s.write_all(sync.as_bytes()).unwrap(); break; }
            }
            got
        });
        d.apply_ipc(&want()).unwrap();
        let got = srv.join().unwrap();
        assert_eq!(d.fp, Some(fp));
        assert!(got.contains(&json!({"UpdatePosition": [7, "right"]})));
        assert!(got.contains(&json!({"Activate": [7, true]})));
        assert!(got.contains(&json!({"UpdateLeaveHook": [7, "/usr/bin/ammonite-link ctl hook leave abc"]})));
        assert_eq!(got[0]["AuthorizeKey"][0], "ammonite-link:abc Lab");
    }
}
