use ammonite_linkd::clipboard::{self, Added, History, Limits};
use ammonite_linkd::ca_client::{CaClient, HelperCa};
use ammonite_linkd::confirm::{Confirmer, Helper};
use ammonite_linkd::manager::{self, Event, Manager};
use ammonite_linkd::{crypto, firstboot, fsutil, input, notify, search, Result};
use ammonite_ssh_config::link::Pairing;
use ammonite_ssh_config::store::Store;
use gio::glib::{self, Variant};
use gio::prelude::*;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const NAME: &str = "com.webaugur.AmmoniteLink.Daemon";
const PATH: &str = "/com/webaugur/AmmoniteLink/Daemon";
const DAEMON: &str = "com.webaugur.AmmoniteLink.Daemon1";
const CLIP: &str = "com.webaugur.AmmoniteLink.Clipboard1";
const LINK: &str = "com.webaugur.AmmoniteLink.Link1";
/// Marker the extension adds for the primary selection, which is never synced.
const PRIMARY: &str = "application/x-ammonite-link-primary";

const XML: &str = r#"<node>
<interface name="com.webaugur.AmmoniteLink.Daemon1">
  <method name="GetVersion"><arg type="s" direction="out"/></method>
  <method name="ListHosts"><arg type="s" direction="out"/></method>
  <method name="RefreshHosts"/>
  <signal name="HostsChanged"/>
</interface>
<interface name="com.webaugur.AmmoniteLink.Link1">
  <method name="Call"><arg name="op" type="s" direction="in"/><arg name="args" type="s" direction="in"/><arg name="result" type="s" direction="out"/></method>
  <method name="AttachNotifier"><arg name="on" type="b" direction="in"/></method>
  <signal name="Changed"/>
  <signal name="Prompt"><arg type="s"/></signal>
  <signal name="PromptDone"><arg type="s"/></signal>
  <signal name="InputFocus"><arg type="s"/></signal>
  <signal name="MenuResult"><arg type="s"/></signal>
</interface>
<interface name="com.webaugur.AmmoniteLink.Clipboard1">
  <method name="Add"><arg name="mime" type="s" direction="in"/><arg name="data" type="ay" direction="in"/><arg name="offered" type="as" direction="in"/><arg name="id" type="s" direction="out"/><arg name="skipped" type="s" direction="out"/></method>
  <method name="List"><arg name="query" type="s" direction="in"/><arg name="limit" type="u" direction="in"/><arg name="entries" type="s" direction="out"/><arg name="paused" type="b" direction="out"/></method>
  <method name="Get"><arg name="id" type="s" direction="in"/><arg name="mime" type="s" direction="out"/><arg name="data" type="ay" direction="out"/></method>
  <method name="SetPinned"><arg name="id" type="s" direction="in"/><arg name="pinned" type="b" direction="in"/></method>
  <method name="Delete"><arg name="id" type="s" direction="in"/></method>
  <method name="Clear"/>
  <method name="SetPaused"><arg name="paused" type="b" direction="in"/></method>
  <signal name="Changed"/>
  <signal name="Received"><arg type="s"/></signal>
</interface>
</node>"#;

struct State {
    store: Store,
    dir: PathBuf,
    history: RefCell<History>,
    link: Arc<Manager>,
    notifier: RefCell<Option<String>>,
    /// Hash of the last item received from a peer, so it is not sent on.
    echoed: RefCell<Option<[u8; 32]>>,
    /// A clip received from a peer while the shell extension was not attached.
    /// Only the extension can put it on the clipboard, so it is applied when
    /// the extension attaches (webaugur/ammonite#140).
    pending_clip: RefCell<Option<String>>,
}

const EXT_UUID: &str = "ammonite-link@webaugur.com";

/// Make sure the Chain Link shell extension, which reads and writes the
/// clipboard for the daemon, is enabled. It is enabled once per user when it
/// is installed but missing from enabled-extensions; a user who turns it off
/// later is left alone. Returns true when the extension is enabled.
fn ensure_extension(dir: &std::path::Path) -> Option<bool> {
    let source = gio::SettingsSchemaSource::default()?;
    source.lookup("org.gnome.shell", true)?;
    let settings = gio::Settings::new("org.gnome.shell");
    let enabled: Vec<String> = settings.strv("enabled-extensions").iter().map(|s| s.to_string()).collect();
    if enabled.iter().any(|e| e == EXT_UUID) {
        return Some(true);
    }
    let installed = [
        std::path::PathBuf::from("/usr/share/gnome-shell/extensions").join(EXT_UUID),
        glib::home_dir().join(".local/share/gnome-shell/extensions").join(EXT_UUID),
    ]
    .iter()
    .any(|p| p.join("metadata.json").exists());
    if !installed {
        return None;
    }
    let marker = dir.join("extension-enabled-once");
    if marker.exists() {
        eprintln!("The Chain Link shell extension is turned off; clipboard sharing cannot read or set the clipboard until it is enabled (gnome-extensions enable {EXT_UUID}).");
        return Some(false);
    }
    let _ = fsutil_marker(&marker);
    let conn = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
    let r = conn.call_sync(
        Some("org.gnome.Shell.Extensions"),
        "/org/gnome/Shell/Extensions",
        "org.gnome.Shell.Extensions",
        "EnableExtension",
        Some(&(EXT_UUID,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
    );
    match r {
        Ok(v) if v.get::<(bool,)>().map(|t| t.0).unwrap_or(false) => {
            eprintln!("Enabled the Chain Link shell extension, which clipboard sharing needs.");
            Some(true)
        }
        Ok(_) => {
            eprintln!("Could not enable the Chain Link shell extension; clipboard sharing needs it.");
            Some(false)
        }
        Err(e) => {
            eprintln!("Could not enable the Chain Link shell extension: {e}");
            Some(false)
        }
    }
}

fn fsutil_marker(p: &std::path::Path) -> std::io::Result<()> {
    std::fs::write(p, b"1\n")
}

#[derive(Default)]
struct Shown {
    attached: bool,
    fallback: Option<(u32, String)>,
}

fn signal(c: &gio::DBusConnection, iface: &str, sig: &str, arg: &str) {
    let _ = c.emit_signal(None, PATH, iface, sig, Some(&(arg,).to_variant()));
}

fn prompt(c: &gio::DBusConnection, shown: &Mutex<Shown>, p: &Pairing) {
    let mut s = shown.lock().unwrap();
    if s.attached {
        match json(p) {
            Ok(j) => match c.emit_signal(None, PATH, LINK, "Prompt", Some(&(j.as_str(),).to_variant())) {
                Ok(()) => eprintln!("INFO: Pairing prompt {} sent to the GNOME Shell extension.", p.request),
                Err(e) => eprintln!("WARN: Pairing prompt {} could not be sent to the GNOME Shell extension: {e}", p.request),
            },
            Err(e) => eprintln!("WARN: Pairing prompt {} could not be serialized: {e}", p.request),
        }
    } else if let Some(id) = notify::show(c, &p.title, &p.body, p.seconds) {
        eprintln!("INFO: Pairing prompt {}: fallback notification shown (notification {id}).", p.request);
        s.fallback = Some((id, p.request.clone()));
    } else {
        eprintln!("WARN: Pairing prompt {} not shown: no GNOME Shell extension is attached and the fallback notification returned nothing.", p.request);
    }
}

fn json<T: serde::Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

fn arg<T: glib::variant::FromVariant>(p: &Variant, i: usize) -> Result<T> {
    p.child_value(i)
        .get::<T>()
        .ok_or_else(|| "Bad argument.".to_string())
}

fn emit(c: &gio::DBusConnection, iface: &str, sig: &str) {
    let _ = c.emit_signal(None, PATH, iface, sig, None);
}

impl State {
    fn refresh(&self, c: &gio::DBusConnection) -> Result<()> {
        self.link.kick_input();
        if search::export(&self.dir, &self.store.known_hosts_merged()?)? {
            emit(c, DAEMON, "HostsChanged");
        }
        Ok(())
    }

    fn received(&self, c: &gio::DBusConnection, mime: &str, data: &[u8]) {
        let r = self
            .history
            .borrow_mut()
            .add(mime, data, &[], clipboard::now());
        if let Ok(Added::Stored(id)) = r {
            *self.echoed.borrow_mut() = Some(crypto::hash("clip", &[data]));
            emit(c, CLIP, "Changed");
            if self.notifier.borrow().is_some() {
                *self.pending_clip.borrow_mut() = None;
                signal(c, CLIP, "Received", &id);
            } else {
                eprintln!("Clipboard received from a paired machine, but the Chain Link shell extension is not running; it will be applied when the extension starts.");
                *self.pending_clip.borrow_mut() = Some(id);
            }
        }
    }

    fn call(&self, c: &gio::DBusConnection, method: &str, p: &Variant) -> Result<Option<Variant>> {
        match method {
            "GetVersion" => return Ok(Some((env!("CARGO_PKG_VERSION"),).to_variant())),
            "ListHosts" => {
                let mut hosts = self.link.listed_hosts()?;
                for h in &mut hosts {
                    h.id = Some(h.stable_id());
                }
                return Ok(Some((json(&hosts)?,).to_variant()));
            }
            "RefreshHosts" => return self.refresh(c).map(|_| None),
            _ => {}
        }
        let mut h = self.history.borrow_mut();
        let mut out = None;
        match method {
            "List" => {
                let limit = (arg::<u32>(p, 1)? as usize).min(1000);
                let l = h.list(&arg::<String>(p, 0)?, limit);
                return Ok(Some((json(&l)?, h.paused()).to_variant()));
            }
            "Get" => {
                let (mime, data) = h.get(&arg::<String>(p, 0)?)?;
                return Ok(Some(Variant::tuple_from_iter([
                    mime.to_variant(),
                    Variant::array_from_fixed_array(&data),
                ])));
            }
            "Add" => {
                let v = p.child_value(1);
                let data = v.fixed_array::<u8>().map_err(|e| e.to_string())?;
                let mut offered = arg::<Vec<String>>(p, 2)?;
                let primary = offered.iter().any(|o| o == PRIMARY);
                offered.retain(|o| o != PRIMARY);
                match h.add(&arg::<String>(p, 0)?, data, &offered, clipboard::now())? {
                    Added::Stored(id) => {
                        let echo =
                            self.echoed.borrow_mut().take() == Some(crypto::hash("clip", &[data]));
                        if primary {
                            self.link.note_clip(None);
                        } else if !echo {
                            if let Ok((mime, _)) = h.get(&id) {
                                self.link.send_clip(&mime, data);
                            }
                        }
                        out = Some((id, "").to_variant())
                    }
                    Added::Skipped(why) => {
                        self.link.note_clip(None);
                        return Ok(Some(("", why).to_variant()));
                    }
                }
            }
            "SetPinned" => h.set_pinned(&arg::<String>(p, 0)?, arg(p, 1)?)?,
            "Delete" => h.delete(&arg::<String>(p, 0)?)?,
            "Clear" => {
                self.link.note_clip(None);
                h.clear()?
            }
            "SetPaused" => {
                self.link.note_clip(None);
                h.set_paused(arg(p, 0)?)?
            }
            _ => return Err(format!("Unknown method {method}.")),
        }
        emit(c, CLIP, "Changed");
        Ok(out)
    }
}

type Local = (
    Rc<State>,
    gio::DBusConnection,
    mpsc::Receiver<(String, Vec<u8>)>,
);
thread_local! {
    static STATE: RefCell<Option<Local>> = const { RefCell::new(None) };
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut store = None;
    let mut system_bus: Option<String> = None;
    let mut test_port: Option<u16> = None;
    let mut name: Option<String> = None;
    let mut window = 30u32;
    let mut test_mouse: Option<u16> = None;
    match args.first().map(String::as_str) {
        Some("--system-keygen") if args.len() == 1 => {
            println!(
                "{}",
                firstboot::keygen(std::path::Path::new(firstboot::STATE))?
            );
            return Ok(());
        }
        Some("--system-provision") if args.len() == 1 => return firstboot::system_provision(),
        Some("--adopt-identity") if args.len() == 1 => {
            let mut k = zeroize::Zeroizing::new(String::new());
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut k)
                .map_err(|e| e.to_string())?;
            let s = ammonite_linkd::secrets::Secrets::open(Store::default_store()?.dir())?;
            println!("{}", crypto::fingerprint(&s.adopt(&k)?.public()));
            return Ok(());
        }
        Some("--should-start" | "--is-headless-account") if args.len() == 1 => {
            // The primary account always runs the daemon; others only at a desktop.
            // SAFETY: getuid has no preconditions.
            let uid = unsafe { libc::getuid() };
            let me = ammonite_ssh_config::account::system_primary().is_some_and(|a| a.uid == uid);
            let desktop = ["WAYLAND_DISPLAY", "DISPLAY"]
                .iter()
                .any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()));
            std::process::exit(if me || desktop || input::desktop_active() { 0 } else { 1 });
        }
        _ => {}
    }
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        match a {
            "--version" => {
                println!("ammonite-linkd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "-h" | "--help" => {
                println!(
                    "Usage: ammonite-linkd [--ssh-dir DIRECTORY]\n\nChain Link user daemon."
                );
                return Ok(());
            }
            _ => {}
        }
        let v = it.next().ok_or("Unknown arguments. Try --help.")?;
        match a {
            "--ssh-dir" => store = Some(Store::new(v)),
            "--ssh-relay" => return manager::relay(v),
            "--remote-poweroff" => return manager::remote_poweroff(v),
            // Test options: a private bus and loopback networking.
            "--test-bus" => system_bus = Some(v.into()),
            "--test-port" => test_port = Some(v.parse().map_err(|_| "Bad port.")?),
            "--test-name" => name = Some(v.into()),
            "--test-lan-mouse" => test_mouse = Some(v.parse().map_err(|_| "Bad port.")?),
            "--test-window" => window = v.parse::<u32>().map_err(|_| "Bad window.")?.clamp(3, 30),
            _ => return Err("Unknown arguments. Try --help.".into()),
        }
    }
    let store = match store {
        Some(s) => s,
        None => Store::default_store()?,
    };
    let testing = system_bus.is_some() || test_port.is_some();
    // Inside the GUI test sandbox never reach the real Avahi or helper.
    let offline = !testing && std::env::var_os("SANDBOX_GUI_DIR").is_some();
    let e = |e: glib::Error| e.to_string();
    let conn = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).map_err(e)?;
    // Claim the name before touching history so two daemons never share it.
    let reply = conn
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            Some(&(NAME, 4u32).to_variant()),
            None,
            gio::DBusCallFlags::NONE,
            5000,
            gio::Cancellable::NONE,
        )
        .map_err(e)?;
    if reply.get::<(u32,)>() != Some((1,)) {
        return Err("ammonite-linkd is already running.".into());
    }
    let dir = fsutil::data_dir()?;
    fsutil::private_dir(&dir)?;
    let history = History::open(&dir.join("clipboard"), Limits::default())?;
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_string();
    let bus_addr = if testing {
        system_bus
    } else if offline {
        None
    } else {
        gio::dbus_address_get_for_bus_sync(gio::BusType::System, gio::Cancellable::NONE)
            .ok()
            .map(|s| s.to_string())
    };
    let confirmer: Option<Arc<dyn Confirmer>> = bus_addr
        .as_deref()
        .and_then(|a| Helper::new(a).ok())
        .map(|h| Arc::new(h) as Arc<dyn Confirmer>);
    let ca: Option<Arc<dyn CaClient>> = bus_addr
        .as_deref()
        .and_then(|a| HelperCa::new(a).ok())
        .map(|h| Arc::new(h) as Arc<dyn CaClient>);
    let shown: Arc<Mutex<Shown>> = Arc::default();
    let (tx, rx) = mpsc::channel::<(String, Vec<u8>)>();
    let tx = Mutex::new(tx);
    let (c2, s2) = (conn.clone(), shown.clone());
    let cfg_home = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        });
    let exe = std::env::current_exe().unwrap_or_default();
    let beside = |n: &str| exe.with_file_name(n);
    let hook = ["ammonite-link", "ammonite-ssh-config"]
        .into_iter()
        .map(beside)
        .find(|p| p.exists())
        .unwrap_or_else(|| "/usr/bin/ammonite-link".into());
    // Tests only ever get dummy backends.
    let launch = match test_mouse {
        Some(p) if testing => Some(input::Launch::Dummy(p)),
        _ if testing || offline => None,
        _ if std::path::Path::new("/usr/bin/lan-mouse").exists() => {
            Some(input::Launch::Systemd)
        }
        _ => None,
    };
    let mouse = launch.map(|launch| input::Setup {
        dir: cfg_home.join("lan-mouse"),
        socket: manager::relay_path().with_file_name("lan-mouse-socket.sock"),
        hook: hook.to_string_lossy().into(),
        launch,
    });
    let link = Manager::new(
        manager::Config {
            store: store.clone(),
            data: dir.clone(),
            name: name.clone().unwrap_or_else(|| host.clone()),
            host: name.unwrap_or(host),
            bind: match test_port {
                Some(p) => ([127, 0, 0, 1], p).into(),
                None if testing => ([127, 0, 0, 1], 0).into(),
                None => ([0, 0, 0, 0], ammonite_ssh_config::link::DEFAULT_PORT).into(),
            },
            loopback: testing,
            avahi: bus_addr,
            confirmer,
            window: if testing { window } else { 30 },
            default_on: manager::DEFAULT_ON && !offline,
            relay: Some(manager::relay_path()),
            input: mouse,
            lan_mouse_cert: Some(cfg_home.join("lan-mouse/lan-mouse.pem")),
            host_key: "/etc/ssh/ssh_host_ed25519_key.pub".into(),
            ca,
        },
        move |e| match e {
            Event::Changed => emit(&c2, LINK, "Changed"),
            Event::Focus(id) => signal(&c2, LINK, "InputFocus", &id),
            Event::Notice(t, b) => notify::notice(&c2, &t, &b),
            Event::MenuResult(m) => signal(&c2, LINK, "MenuResult", &m),
            Event::Prompt(p) => prompt(&c2, &s2, &p),
            Event::PromptDone(r) => {
                signal(&c2, LINK, "PromptDone", &r);
                let f = s2.lock().unwrap().fallback.take();
                if let Some((id, _)) = f {
                    notify::close(&c2, id);
                }
            }
            Event::Clip(m, d) => {
                let _ = tx.lock().unwrap().send((m, d));
                glib::idle_add_once(|| {
                    STATE.with(|s| {
                        if let Some((s, c, rx)) = s.borrow().as_ref() {
                            while let Ok((m, d)) = rx.try_recv() {
                                s.received(c, &m, &d);
                            }
                        }
                    });
                });
            }
        },
    );
    let state = Rc::new(State {
        store,
        dir,
        history: RefCell::new(history),
        link,
        notifier: RefCell::new(None),
        echoed: RefCell::new(None),
        pending_clip: RefCell::new(None),
    });
    STATE.with(|s| *s.borrow_mut() = Some((state.clone(), conn.clone(), rx)));
    // Test daemons may use Ptyxis settings only with the isolated memory backend.
    if (!testing && !offline)
        || std::env::var("GSETTINGS_BACKEND").as_deref() == Ok("memory")
    {
        state.link.start_ptyxis();
        state.link.start_shares();
        state.link.start_audio();
    }
    if let Err(err) = state.refresh(&conn) {
        eprintln!("Cannot export hosts: {err}");
    }
    // Clipboard sharing needs the shell extension on GNOME Wayland, where a
    // background program cannot read or set the clipboard (webaugur/ammonite#140).
    if !testing && !offline && std::env::var_os("WAYLAND_DISPLAY").or(std::env::var_os("DISPLAY")).is_some() {
        let dir = state.dir.clone();
        glib::timeout_add_seconds_local_once(3, move || {
            ensure_extension(&dir);
        });
    }

    let node = gio::DBusNodeInfo::for_xml(XML).map_err(e)?;
    for iface in [DAEMON, CLIP] {
        let info = node.lookup_interface(iface).ok_or("Missing interface.")?;
        let s = state.clone();
        conn.register_object(PATH, &info)
            .method_call(move |c, _sender, _path, _iface, method, params, inv| {
                match s.call(&c, method, &params) {
                    Ok(v) => inv.return_value(v.as_ref()),
                    Err(err) => inv.return_dbus_error("com.webaugur.AmmoniteLink.Error", &err),
                }
            })
            .build()
            .map_err(e)?;
    }

    {
        let info = node.lookup_interface(LINK).ok_or("Missing interface.")?;
        let (s, sh) = (state.clone(), shown.clone());
        conn.register_object(PATH, &info)
            .method_call(move |_, sender, _, _, method, p, inv| {
                if method == "Call" {
                    let op = arg::<String>(&p, 0).unwrap_or_default();
                    if op.starts_with("menu_") {
                        let parsed = arg::<String>(&p, 1).and_then(|v| {
                            serde_json::from_str::<serde_json::Value>(&v).map_err(|e| e.to_string())
                        });
                        match parsed {
                            Ok(a) => {
                                let link = s.link.clone();
                                let (tx, rx) = mpsc::channel();
                                std::thread::spawn(move || {
                                    let _ = tx.send(link.menu_dispatch(&op, &a));
                                });
                                let mut pending = Some(inv);
                                glib::timeout_add_local(Duration::from_millis(50), move || {
                                    let r = match rx.try_recv() {
                                        Ok(r) => r,
                                        Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                                        Err(_) => Err("The menu action stopped unexpectedly.".into()),
                                    };
                                    let inv = pending.take().unwrap();
                                    match r {
                                        Ok(v) => inv.return_value(Some(&(v.to_string(),).to_variant())),
                                        Err(e) => inv.return_dbus_error(
                                            "com.webaugur.AmmoniteLink.Error",
                                            &e,
                                        ),
                                    }
                                    glib::ControlFlow::Break
                                });
                            }
                            Err(e) => inv.return_dbus_error("com.webaugur.AmmoniteLink.Error", &e),
                        }
                        return;
                    }
                }
                let r = (|| -> Result<Option<Variant>> {
                    if method == "AttachNotifier" {
                        let on: bool = arg(&p, 0)?;
                        *s.notifier.borrow_mut() = if on { sender.map(String::from) } else { None };
                        sh.lock().unwrap().attached = on;
                        if on {
                            if let Some(id) = s.pending_clip.borrow_mut().take() {
                                STATE.with(|st| {
                                    if let Some((_, c, _)) = st.borrow().as_ref() {
                                        signal(c, CLIP, "Received", &id);
                                    }
                                });
                            }
                        }
                        return Ok(None);
                    }
                    let a: serde_json::Value =
                        serde_json::from_str(&arg::<String>(&p, 1)?).map_err(|e| e.to_string())?;
                    let out = s.link.call(&arg::<String>(&p, 0)?, &a)?;
                    Ok(Some((out.to_string(),).to_variant()))
                })();
                match r {
                    Ok(v) => inv.return_value(v.as_ref()),
                    Err(err) => inv.return_dbus_error("com.webaugur.AmmoniteLink.Error", &err),
                }
            })
            .build()
            .map_err(e)?;
    }
    let _gone = {
        let (s, sh) = (state.clone(), shown.clone());
        conn.subscribe_to_signal(
            Some("org.freedesktop.DBus"),
            Some("org.freedesktop.DBus"),
            Some("NameOwnerChanged"),
            None,
            None,
            gio::DBusSignalFlags::NONE,
            move |sig| {
                if let Some((n, _, new)) = sig.parameters.get::<(String, String, String)>() {
                    if new.is_empty() && s.notifier.borrow().as_deref() == Some(n.as_str()) {
                        *s.notifier.borrow_mut() = None;
                        sh.lock().unwrap().attached = false;
                    }
                }
            },
        )
    };
    let _acted = {
        let (s, sh) = (state.clone(), shown.clone());
        conn.subscribe_to_signal(
            Some(notify::NAME),
            Some(notify::NAME),
            Some("ActionInvoked"),
            Some(notify::PATH),
            None,
            gio::DBusSignalFlags::NONE,
            move |sig| {
                if let Some((id, act)) = sig.parameters.get::<(u32, String)>() {
                    let f = sh.lock().unwrap().fallback.clone();
                    if let Some((fid, req)) = f {
                        if fid == id && (act == "decline" || act == "block") {
                            let _ = s.link.call(&act, &serde_json::json!({ "request": req }));
                        }
                    }
                }
            },
        )
    };

    let pending = Rc::new(Cell::new(false));
    let monitor = gio::File::for_path(state.store.dir())
        .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        .map_err(|err| eprintln!("Cannot watch the SSH directory: {err}"))
        .ok();
    if let Some(m) = &monitor {
        let (s, c) = (state.clone(), conn.clone());
        m.connect_changed(move |_, _, _, _| {
            if pending.replace(true) {
                return;
            }
            let (s, c, p) = (s.clone(), c.clone(), pending.clone());
            glib::timeout_add_local_once(Duration::from_millis(500), move || {
                p.set(false);
                if let Err(err) = s.refresh(&c) {
                    eprintln!("Cannot export hosts: {err}");
                }
            });
        });
    }
    {
        // Hourly expiry, and a catch-up for included config files outside ~/.ssh.
        let (s, c) = (state.clone(), conn.clone());
        glib::timeout_add_seconds_local(3600, move || {
            if s.history
                .borrow_mut()
                .prune(clipboard::now())
                .unwrap_or(false)
            {
                emit(&c, CLIP, "Changed");
            }
            let _ = s.refresh(&c);
            glib::ControlFlow::Continue
        });
    }
    glib::MainLoop::new(None, false).run();
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ammonite-linkd: {e}");
        std::process::exit(1);
    }
}
