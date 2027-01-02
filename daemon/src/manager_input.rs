//! Input sharing state inside the manager.
use super::*;
use crate::input::{self, Client, Driver, Want};
use ammonite_ssh_config::link::Edge;
use std::collections::HashMap;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Info {
    on: bool,
    fp: Option<String>,
    port: u16,
}

#[derive(Default)]
pub(super) struct State {
    fp: Option<String>,
    port: u16,
    /// What each peer last told us.
    peers: HashMap<String, Info>,
    /// What we last delivered to each peer.
    sent: HashMap<String, Info>,
    user_edges: Vec<Edge>,
    active: Option<(String, bool)>,
    error: String,
    clip: Option<(String, Arc<Vec<u8>>)>,
    /// Hash of the clipboard each peer is known to have.
    has: HashMap<String, [u8; 32]>,
    /// Peers that refused input: when, and what to tell the user.
    refused: HashMap<String, (Instant, String)>,
    entered: Option<Instant>,
    /// Recent very short visits.
    bounces: Vec<Instant>,
    shown: usize,
}

/// How long a refusing peer's edge stays off before it is tried again.
const RETRY: Duration = Duration::from_secs(60);
const BOUNCE: Duration = Duration::from_millis(400);
const BOUNCES: usize = 6;

pub(super) struct Input {
    state: Mutex<State>,
    kick: Mutex<mpsc::Sender<()>>,
    focus: Mutex<mpsc::Sender<(String, bool)>>,
}

pub(super) fn granted(l: &Link) -> bool {
    l.granted.iter().any(|c| c == "input")
}

impl Manager {
    fn inp(&self) -> Option<MutexGuard<'_, State>> {
        self.input.get().map(|i| i.state.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub(super) fn available(&self) -> Vec<String> {
        AVAILABLE.iter().filter(|c| **c != "input" || self.input.get().is_some()).map(|s| s.to_string()).collect()
    }

    pub(super) fn start_input(self: &Arc<Self>, setup: input::Setup) {
        let (kt, kr) = mpsc::channel::<()>();
        let (ft, fr) = mpsc::channel::<(String, bool)>();
        let mut d = Driver::new(setup);
        let st = State { user_edges: d.user_edges(), port: input::PORT, ..Default::default() };
        let _ = self.input.set(Input { state: Mutex::new(st), kick: Mutex::new(kt), focus: Mutex::new(ft) });
        let me = self.clone();
        std::thread::spawn(move || loop {
            me.sync_input(&mut d);
            if let Err(mpsc::RecvTimeoutError::Disconnected) = kr.recv_timeout(Duration::from_secs(20)) { return; }
            while kr.try_recv().is_ok() {}
        });
        let me = self.clone();
        std::thread::spawn(move || {
            for (peer, enter) in fr {
                let Some((h, l)) = me.by_peer(&peer) else { continue };
                if let Err(e) = me.request(&h, &l, "focus", if enter { "enter" } else { "leave" }, None) {
                    eprintln!("Input focus not sent: {e}");
                }
            }
        });
    }

    pub fn kick_input(&self) {
        if let Some(i) = self.input.get() {
            let _ = i.kick.lock().unwrap().send(());
        }
    }

    fn info(&self, l: &Link) -> Info {
        let on = l.sharing.input && granted(l) && self.lock().set.sharing;
        let s = self.inp();
        Info { on, fp: s.as_ref().and_then(|s| s.fp.clone()), port: s.as_ref().map_or(0, |s| s.port) }
    }

    fn wanted(&self) -> Want {
        let mut w = Want::default();
        let (sharing, found) = { let i = self.lock(); (i.set.sharing, i.peers.clone()) };
        if !sharing { return w; }
        let peers = self.inp().map(|s| s.peers.clone()).unwrap_or_default();
        // A refusing peer's client stays configured but deactivated. Removing
        // it and adding it back a minute later recreates the portal capture
        // session, and GNOME asks to approve input capture again.
        let refused: Vec<String> = self.inp().map(|mut s| {
            s.refused.retain(|_, (t, _)| t.elapsed() < RETRY);
            s.refused.keys().cloned().collect()
        }).unwrap_or_default();
        for (h, l) in self.paired() {
            if !l.sharing.input || !granted(&l) { continue; }
            w.run = true;
            if peers.get(&l.peer_id).is_some_and(|p| !p.on) { continue; }
            let Some(fp) = l.lan_mouse_fingerprint.clone().filter(|f| input::valid_fp(f)) else { continue };
            // Tag Lan Mouse entries with the Chain Link peer id, the one
            // identity of the paired machine, not the local host record id.
            let id = l.peer_id.clone();
            if l.input_control {
                w.controls = true;
                if refused.contains(&l.peer_id) { w.paused.push(id.clone()); }
                let seen = found.iter().find(|p| p.id == l.peer_id);
                let mut ips: Vec<IpAddr> = seen.map(|p| &p.address).into_iter().chain([&h.address]).chain(&h.addresses)
                    .filter_map(|a| a.parse().ok()).collect();
                ips.sort();
                ips.dedup();
                let host = seen.map(|p| p.host.clone()).filter(|x| input::valid_hostname(x))
                    .or_else(|| Some(l.peer_host.clone()).filter(|x| input::valid_hostname(x)));
                if ips.is_empty() && host.is_none() { continue; }
                w.clients.push(Client { id, hostname: host, ips, port: if l.lan_mouse_port == 0 { input::PORT } else { l.lan_mouse_port }, edge: l.input_edge });
            } else {
                w.keys.push((id, fp, h.name.clone()));
            }
        }
        w
    }

    fn apply_input(&self, d: &mut Driver) {
        let w = self.wanted();
        let err = d.apply(&w).unwrap_or_else(|e| e);
        let edges = d.user_edges();
        let on: Vec<(Host, Link)> = self.paired().into_iter().filter(|(_, l)| w.run && l.sharing.input).collect();
        let live: Vec<String> = on.iter().flat_map(|(h, l)| [h.stable_id(), l.peer_id.clone()]).collect();
        let keep: Vec<String> = on.into_iter().map(|(_, l)| l.peer_id).collect();
        let Some(mut s) = self.inp() else { return };
        s.fp = d.fp.clone();
        s.port = d.port;
        s.user_edges = edges;
        s.refused.retain(|p, _| keep.contains(p));
        let mut ch = s.error != err || s.shown != s.refused.len();
        s.shown = s.refused.len();
        if ch && !err.is_empty() { eprintln!("{err}"); }
        s.error = err;
        if s.active.as_ref().is_some_and(|(id, _)| !live.contains(id)) {
            s.active = None;
            ch = true;
            drop(s);
            (self.events)(Event::Focus(String::new()));
        } else {
            drop(s);
        }
        if ch { self.changed(); }
    }

    fn sync_input(&self, d: &mut Driver) {
        self.apply_input(d);
        if !self.lock().set.sharing {
            if let Some(mut s) = self.inp() { s.sent.clear(); }
            return;
        }
        let mut again = false;
        for (h, l) in self.paired() {
            if !granted(&l) { continue; }
            let mine = self.info(&l);
            if self.inp().is_some_and(|s| s.sent.get(&l.peer_id) == Some(&mine)) { continue; }
            let body = serde_json::to_string(&mine).unwrap_or_default();
            let Ok(r) = self.request(&h, &l, "input", &body, None) else { continue };
            let Ok(theirs) = serde_json::from_str::<Info>(&r) else { continue };
            if let Some(mut s) = self.inp() { s.sent.insert(l.peer_id.clone(), mine); }
            again |= self.learn(&l.peer_id, theirs);
        }
        if again { self.apply_input(d); }
    }

    fn learn(&self, peer: &str, mut i: Info) -> bool {
        i.fp = i.fp.filter(|f| input::valid_fp(f));
        let changed = self.inp().is_some_and(|mut s| s.peers.insert(peer.into(), i.clone()).as_ref() != Some(&i));
        if changed { self.clear_refusal(peer); }
        if let (true, Some(fp)) = (i.on, &i.fp) {
            let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((h, l)) = self.by_peer(peer) {
                if l.lan_mouse_fingerprint.as_ref() != Some(fp) || l.lan_mouse_port != i.port {
                    let _ = self.cfg.store.update_host(&h.stable_id(), |h| {
                        if let Some(l) = h.link.as_mut() {
                            l.lan_mouse_fingerprint = Some(fp.clone());
                            l.lan_mouse_port = i.port;
                        }
                        Ok(())
                    });
                    return true;
                }
            }
        }
        changed
    }

    pub(super) fn input_request(self: &Arc<Self>, peer: &str, op: &str, arg: &str) -> Option<String> {
        let (h, l) = self.by_peer(peer)?;
        if self.input.get().is_none() || !granted(&l) { return None; }
        match op {
            "input" => {
                let i: Info = serde_json::from_str(arg).ok()?;
                if self.learn(peer, i) { self.kick_input(); }
                serde_json::to_string(&self.info(&l)).ok()
            }
            "focus" if !l.input_control && l.sharing.input => {
                let enter = arg == "enter";
                self.set_focus(&h.stable_id(), false, enter);
                if !enter { self.push_clip(&h, &l); }
                Some("ok".into())
            }
            _ => None,
        }
    }

    fn set_focus(&self, id: &str, out: bool, enter: bool) {
        let Some(mut s) = self.inp() else { return };
        if enter {
            s.active = Some((id.into(), out));
        } else if s.active.as_ref().is_some_and(|(a, _)| a == id) {
            s.active = None;
        } else {
            return;
        }
        drop(s);
        (self.events)(Event::Focus(if enter { id.into() } else { String::new() }));
        self.changed();
    }

    pub(super) fn hook(self: &Arc<Self>, kind: &str, id: &str) -> Result<()> {
        let enter = match kind { "enter" => true, "leave" | "refused" => false, _ => return Err("Use enter, leave or refused.".into()) };
        // Hooks carry the peer id; older configs carry the local host id.
        let (h, l) = match self.by_peer(id) {
            Some(x) => x,
            None => self.by_host(id)?,
        };
        let id = h.stable_id();
        let id = id.as_str();
        let i = self.input.get().ok_or("Input sharing is not available here.")?;
        if !l.input_control || !l.sharing.input { return Err("Input sharing is off for this host.".into()); }
        let Some(mut s) = self.inp() else { return Ok(()) };
        if s.refused.contains_key(&l.peer_id) {
            drop(s);
            if kind == "leave" {
                self.set_focus(id, true, false);
                let _ = i.focus.lock().unwrap().send((l.peer_id, false));
            }
            return Ok(());
        }
        let now = Instant::now();
        let mut why = (kind == "refused").then(|| format!("{} can't accept mouse and keyboard input right now.", h.name));
        if enter {
            s.entered = Some(now);
        } else if s.entered.take().is_some_and(|t| now - t < BOUNCE) {
            s.bounces.retain(|t| now - *t < Duration::from_secs(5));
            s.bounces.push(now);
            if s.bounces.len() >= BOUNCES && why.is_none() {
                why = Some(format!("{} keeps dropping the mouse and keyboard connection.", h.name));
            }
        }
        if let Some(why) = why {
            let msg = format!("{why} The edge is paused and will be tried again in a minute. Check that Chain Link is up to date on {}.", h.name);
            eprintln!("{msg}");
            s.bounces.clear();
            s.refused.insert(l.peer_id.clone(), (now, msg.clone()));
            drop(s);
            self.set_focus(id, true, false);
            let _ = i.focus.lock().unwrap().send((l.peer_id, false));
            self.changed();
            self.kick_input();
            (self.events)(Event::Notice("Can't share mouse and keyboard".into(), msg));
            return Ok(());
        }
        drop(s);
        self.set_focus(id, true, enter);
        if enter { self.push_clip(&h, &l); }
        let _ = i.focus.lock().unwrap().send((l.peer_id, enter));
        Ok(())
    }

    pub(super) fn input_status(&self, st: &mut Status) {
        let Some(s) = self.inp() else { return };
        if let Some((id, out)) = &s.active {
            st.active_input = id.clone();
            st.input_direction = if *out { "outgoing" } else { "incoming" }.into();
        }
        st.input_error = s.refused.values().next().map_or_else(|| s.error.clone(), |r| r.1.clone());
    }

    pub(super) fn clear_refusal(&self, peer: &str) {
        let gone = self.inp().is_some_and(|mut s| { s.bounces.clear(); s.refused.remove(peer).is_some() });
        if gone { self.changed(); }
    }

    fn taken_edges(&self, except: &str) -> Vec<Edge> {
        let mut t = self.inp().map(|s| s.user_edges.clone()).unwrap_or_default();
        t.extend(self.paired().into_iter()
            .filter(|(h, l)| l.input_control && l.sharing.input && h.stable_id() != except)
            .map(|(_, l)| l.input_edge));
        t
    }

    pub(super) fn free_edge(&self) -> Edge {
        let t = self.taken_edges("");
        Edge::ALL.into_iter().find(|e| !t.contains(e)).unwrap_or_default()
    }

    pub(super) fn set_edge(&self, id: &str, v: &str) -> Result<()> {
        let e = Edge::parse(v).ok_or("Use left, right, top or bottom.")?;
        let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (_, l) = self.by_host(id)?;
        if !l.input_control || !granted(&l) { return Err("Choose the edge on the computer that controls this one.".into()); }
        if self.taken_edges(id).contains(&e) { return Err(format!("The {v} edge is already in use.")); }
        self.cfg.store.update_host(id, |h| {
            if let Some(l) = h.link.as_mut() { l.input_edge = e; }
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn forget_input(&self, peer: &str) {
        if let Some(mut s) = self.inp() {
            s.peers.remove(peer);
            s.sent.remove(peer);
            s.has.remove(peer);
            s.refused.remove(peer);
        }
        self.kick_input();
    }

    /// Remember the current clipboard so it can follow input. None forgets it.
    pub fn note_clip(&self, clip: Option<(&str, &[u8])>) {
        if let Some(mut s) = self.inp() {
            s.clip = clip.map(|(m, d)| (m.to_string(), Arc::new(d.to_vec())));
            s.has.clear();
        }
    }

    pub(super) fn clip_known(&self, peer: &str, d: &[u8]) {
        if let Some(mut s) = self.inp() { s.has.insert(peer.into(), crypto::hash("clip", &[d])); }
    }

    fn push_clip(self: &Arc<Self>, h: &Host, l: &Link) {
        if !l.sharing.clipboard { return; }
        let Some((m, d)) = self.inp().and_then(|s| {
            let c = s.clip.clone()?;
            (s.has.get(&l.peer_id) != Some(&crypto::hash("clip", &[&c.1]))).then_some(c)
        }) else { return };
        let (me, h, l) = (self.clone(), h.clone(), l.clone());
        std::thread::spawn(move || match me.request(&h, &l, "clip", &m, Some(&d)) {
            Ok(r) if r == "ok" => me.clip_known(&l.peer_id, &d),
            Ok(_) => {}
            Err(e) => eprintln!("Clipboard not sent: {e}"),
        });
    }
}
