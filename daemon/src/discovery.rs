//! Announce and browse _ammonite-link._tcp through Avahi's D-Bus API.
//! Discovered data is untrusted and grants nothing.
use crate::bus;
use crate::Result;
use ammonite_ssh_config::link::{valid_id, Peer, CAPS};
use gio::glib::{self, variant::ObjectPath, Variant};
use gio::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

pub const SERVICE: &str = "_ammonite-link._tcp";
pub const VERSION: u32 = 1;
const AVAHI: &str = "org.freedesktop.Avahi";
const SERVER: &str = "org.freedesktop.Avahi.Server";
const GROUP: &str = "org.freedesktop.Avahi.EntryGroup";
const BROWSER: &str = "org.freedesktop.Avahi.ServiceBrowser";

/// Peer-supplied text without markup, control or direction characters.
pub fn clean(s: &str, max: usize) -> String {
    let t: String = s
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '<' | '>' | '&' | '"' | '\u{60}' | '\\' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(max)
        .collect();
    t.trim().to_string()
}

pub fn txt(p: &Peer) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = [
        format!("v={}", p.version),
        format!("id={}", p.id),
        format!("name={}", clean(&p.name, 48)),
        format!("caps={}", p.caps.join(",")),
        format!("fp={}", p.fingerprint),
    ]
    .into_iter()
    .map(String::into_bytes)
    .collect();
    if !p.ssh_host_key.is_empty() && p.ssh_host_key.len() < 120 {
        out.push(format!("hk={}", p.ssh_host_key).into_bytes());
    }
    out
}

fn host_key(s: &str) -> String {
    let f: Vec<&str> = s.split(' ').collect();
    if f.len() == 2
        && f[0] == "ssh-ed25519"
        && s.len() < 120
        && f[1].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        s.to_string()
    } else {
        String::new()
    }
}

pub fn parse(records: &[Vec<u8>], host: &str, address: &str, port: u16) -> Option<Peer> {
    let mut m = HashMap::new();
    for r in records.iter().take(32) {
        if let Some((k, v)) = std::str::from_utf8(r).ok().and_then(|s| s.split_once('=')) {
            m.entry(k.to_string()).or_insert(v.to_string());
        }
    }
    let version: u32 = m.get("v")?.parse().ok()?;
    let id = m.get("id")?.clone();
    let fp = m.get("fp")?.clone();
    if version != VERSION
        || !valid_id(&id)
        || fp.is_empty()
        || fp.len() > 64
        || !fp.bytes().all(|b| b.is_ascii_hexdigit())
        || port == 0
    {
        return None;
    }
    let caps = m
        .get("caps")
        .map(|c| {
            CAPS.iter()
                .filter(|k| c.split(',').any(|x| x == **k))
                .map(|k| k.to_string())
                .collect()
        })
        .unwrap_or_default();
    let host = clean(host, 64);
    let mut name = clean(m.get("name").map(String::as_str).unwrap_or(""), 48);
    if name.is_empty() {
        name = host.clone();
    }
    Some(Peer {
        id,
        name,
        host,
        address: address.into(),
        port,
        version,
        caps,
        fingerprint: fp,
        ssh_host_key: m.get("hk").map(|s| host_key(s)).unwrap_or_default(),
    })
}

type Item = (i32, i32, String, String, String, u32);
type Resolved = (
    i32,
    i32,
    String,
    String,
    String,
    String,
    i32,
    String,
    u16,
    Vec<Vec<u8>>,
    u32,
);

/// Dropping this withdraws the announcement and stops browsing.
pub struct Discovery {
    stop: mpsc::Sender<()>,
}

impl Drop for Discovery {
    fn drop(&mut self) {
        let _ = self.stop.send(());
    }
}

pub struct Hooks {
    pub allowed: Box<dyn Fn(&str) -> bool + Send>,
    pub changed: Box<dyn Fn(Vec<Peer>) + Send>,
    pub state: Box<dyn Fn(Result<()>) + Send>,
}

fn avahi(
    c: &gio::DBusConnection,
    path: &str,
    iface: &str,
    m: &str,
    a: Option<Variant>,
) -> Result<Variant> {
    bus::call(c, AVAHI, path, iface, m, a, 5000)
}

fn object(v: Variant) -> Result<String> {
    Ok(v.get::<(ObjectPath,)>()
        .ok_or("Bad Avahi reply.")?
        .0
        .as_str()
        .to_string())
}

pub fn start(addr: String, me: Peer, hooks: Hooks) -> Discovery {
    let (stop, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let ctx = glib::MainContext::new();
        let hooks = Rc::new(hooks);
        let _ = ctx.with_thread_default(|| {
            if let Err(e) = run(&ctx, &addr, me, hooks.clone(), rx) {
                (hooks.state)(Err(e));
            }
        });
    });
    Discovery { stop }
}

fn run(
    ctx: &glib::MainContext,
    addr: &str,
    me: Peer,
    hooks: Rc<Hooks>,
    rx: mpsc::Receiver<()>,
) -> Result<()> {
    // A private connection, so Avahi drops everything when it closes.
    let c = bus::connect(addr)?;
    let group = object(avahi(&c, "/", SERVER, "EntryGroupNew", None)?)?;
    let label = format!("{} ({})", clean(&me.name, 40), &me.id[..8.min(me.id.len())]);
    let add = (
        -1i32,
        0i32,
        0u32,
        label.as_str(),
        SERVICE,
        "",
        "",
        me.port,
        txt(&me),
    )
        .to_variant();
    avahi(&c, &group, GROUP, "AddService", Some(add))?;
    avahi(&c, &group, GROUP, "Commit", None)?;

    let browser = Rc::new(RefCell::new(String::new()));
    let found: Rc<RefCell<BTreeMap<(i32, String), Peer>>> = Rc::default();
    let live: Rc<RefCell<std::collections::HashSet<(i32, String)>>> = Rc::default();
    let publish = {
        let (found, hooks) = (found.clone(), hooks.clone());
        move || {
            let mut out: Vec<Peer> = Vec::new();
            for p in found.borrow().values() {
                if !out.iter().any(|o| o.id == p.id && o.address == p.address) {
                    out.push(p.clone());
                }
            }
            (hooks.changed)(out);
        }
    };
    let h = hooks.clone();
    let b = browser.clone();
    let conn = c.clone();
    let _sub = c.subscribe_to_signal(
        Some(AVAHI),
        Some(BROWSER),
        None,
        None,
        None,
        gio::DBusSignalFlags::NONE,
        move |s| {
            if *b.borrow() != s.object_path {
                return;
            }
            let Some((iface, proto, name, kind, domain, _)) = s.parameters.get::<Item>() else {
                return;
            };
            let key = (iface, name.clone());
            match s.signal_name {
                "ItemNew" => {
                    if live.borrow().len() >= 128 {
                        return;
                    }
                    live.borrow_mut().insert(key.clone());
                    let (found, live, h, publish, mine) = (
                        found.clone(),
                        live.clone(),
                        h.clone(),
                        publish.clone(),
                        me.id.clone(),
                    );
                    let args = (iface, proto, name, kind, domain, 0i32, 0u32).to_variant();
                    conn.call(
                        Some(AVAHI),
                        "/",
                        SERVER,
                        "ResolveService",
                        Some(&args),
                        None,
                        gio::DBusCallFlags::NONE,
                        8000,
                        gio::Cancellable::NONE,
                        move |r| {
                            let Some(r) = r.ok().and_then(|v| v.get::<Resolved>()) else {
                                return;
                            };
                            if !live.borrow().contains(&key) || !(h.allowed)(&r.7) {
                                return;
                            }
                            if let Some(p) = parse(&r.9, &r.5, &r.7, r.8) {
                                if p.id != mine {
                                    found.borrow_mut().insert(key, p);
                                    publish();
                                }
                            }
                        },
                    );
                }
                "ItemRemove" => {
                    live.borrow_mut().remove(&key);
                    if found.borrow_mut().remove(&key).is_some() {
                        publish();
                    }
                }
                _ => {}
            }
        },
    );
    // Subscribed before creating the browser, so no early item is lost.
    let path = object(avahi(
        &c,
        "/",
        SERVER,
        "ServiceBrowserNew",
        Some((-1i32, 0i32, SERVICE, "", 0u32).to_variant()),
    )?)?;
    *browser.borrow_mut() = path.clone();
    (hooks.state)(Ok(()));

    let l = glib::MainLoop::new(Some(ctx), false);
    let (l2, c2) = (l.clone(), c.clone());
    let tick = glib::timeout_source_new(
        Duration::from_millis(200),
        None,
        glib::Priority::DEFAULT,
        move || {
            if !matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) || c2.is_closed() {
                l2.quit();
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        },
    );
    tick.attach(Some(ctx));
    l.run();
    tick.destroy();
    if c.is_closed() {
        return Err("Lost the connection to Avahi.".into());
    }
    let _ = avahi(&c, &path, BROWSER, "Free", None);
    let _ = avahi(&c, &group, GROUP, "Free", None);
    let _ = c.close_sync(gio::Cancellable::NONE);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_roundtrip() {
        let p = Peer {
            id: "abc".into(),
            name: "Lab".into(),
            host: "lab.local".into(),
            address: "10.0.0.2".into(),
            port: 9,
            version: 1,
            caps: vec!["clipboard".into()],
            fingerprint: "abcd".into(),
            ..Default::default()
        };
        assert_eq!(parse(&txt(&p), "lab.local", "10.0.0.2", 9), Some(p));
        let bad: Vec<Vec<u8>> = ["v=1", "id=../x", "fp=ab"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        assert!(parse(&bad, "h", "a", 9).is_none());
        let odd: Vec<Vec<u8>> = [
            "v=1",
            "id=x",
            "fp=ab",
            "name=<b>Evil\n",
            "caps=shell,clipboard",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        let o = parse(&odd, "h", "a", 9).unwrap();
        assert_eq!(o.name, "bEvil");
        assert_eq!(o.caps, ["clipboard"]);
    }
}
