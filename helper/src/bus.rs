//! System bus service and its logind and polkit clients.
use crate::devices::Evdev;
use crate::{
    clean, hold, wait_for_press, Buttons, Inhibitor, Mode, Outcome, Result, Session,
    Timing,
};
use gio::glib::{self, variant::Handle, variant::ObjectPath, Variant};
use gio::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

pub const NAME: &str = "com.webaugur.AmmoniteLink.PowerKey";
pub const PATH: &str = "/com/webaugur/AmmoniteLink/PowerKey";
pub const IFACE: &str = "com.webaugur.AmmoniteLink.PowerKey1";
pub const CA_IFACE: &str = "com.webaugur.AmmoniteLink.SshCa1";
pub const ACTION: &str = "com.webaugur.ammonite-link.powerkey";
const LOGIN: &str = "org.freedesktop.login1";

const XML: &str = r#"<node><interface name="com.webaugur.AmmoniteLink.PowerKey1">
<method name="Probe"><arg name="mode" type="s" direction="out"/><arg name="button" type="b" direction="out"/><arg name="account" type="s" direction="out"/></method>
<method name="WaitForPress"><arg name="request" type="s" direction="in"/><arg name="timeout" type="u" direction="in"/><arg name="prompt" type="s" direction="in"/><arg name="result" type="s" direction="out"/></method>
<method name="HoldPinPrompt"><arg name="request" type="s" direction="in"/><arg name="timeout" type="u" direction="in"/><arg name="prompt" type="s" direction="in"/><arg name="result" type="s" direction="out"/></method>
<method name="Cancel"><arg name="request" type="s" direction="in"/></method>
<method name="PowerOff"><arg name="peer" type="s" direction="in"/></method>
</interface><interface name="com.webaugur.AmmoniteLink.SshCa1">
<method name="EnsureCa"><arg name="user_ca_pub" type="s" direction="out"/><arg name="host_ca_pub" type="s" direction="out"/></method>
<method name="SignUserKey"><arg name="peer_id" type="s" direction="in"/><arg name="pubkey" type="s" direction="in"/><arg name="validity_secs" type="t" direction="in"/><arg name="source_addresses" type="as" direction="in"/><arg name="forced_command" type="s" direction="in"/><arg name="cert" type="s" direction="out"/><arg name="serial" type="t" direction="out"/><arg name="valid_until" type="t" direction="out"/></method>
<method name="SignHostKey"><arg name="principals" type="as" direction="in"/><arg name="validity_secs" type="t" direction="in"/><arg name="cert" type="s" direction="out"/><arg name="serial" type="t" direction="out"/><arg name="valid_until" type="t" direction="out"/></method>
<method name="SetPeerAccess"><arg name="peer_id" type="s" direction="in"/><arg name="local_user" type="s" direction="in"/><arg name="shell" type="b" direction="in"/><arg name="enabled" type="b" direction="in"/><arg name="revoke_pubkey" type="s" direction="in"/></method>
<method name="SetPasswordAuth"><arg name="enabled" type="b" direction="in"/></method>
<method name="CaStatus"><arg name="passwords_disabled" type="b" direction="out"/></method>
</interface></node>"#;

pub fn connect(addr: &str) -> Result<gio::DBusConnection> {
    gio::DBusConnection::for_address_sync(
        addr,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .map_err(|e| e.to_string())
}

pub fn call(
    c: &gio::DBusConnection,
    dest: &str,
    path: &str,
    iface: &str,
    m: &str,
    args: Option<Variant>,
) -> Result<Variant> {
    c.call_sync(
        Some(dest),
        path,
        iface,
        m,
        args.as_ref(),
        None,
        gio::DBusCallFlags::NONE,
        5000,
        gio::Cancellable::NONE,
    )
    .map_err(|e| e.to_string())
}

pub fn own(c: &gio::DBusConnection, name: &str) -> Result<()> {
    let r = call(
        c,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "RequestName",
        Some((name, 4u32).to_variant()),
    )?;
    if r.get::<(u32,)>() != Some((1,)) {
        return Err(format!("{name} is already owned."));
    }
    Ok(())
}

pub struct Logind(pub gio::DBusConnection);

impl Inhibitor for Logind {
    fn inhibit(&self) -> Result<OwnedFd> {
        let args = (
            "handle-power-key",
            "Chain Link",
            "Waiting for pairing confirmation",
            "block",
        )
            .to_variant();
        let (r, fds) = self
            .0
            .call_with_unix_fd_list_sync(
                Some(LOGIN),
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "Inhibit",
                Some(&args),
                Some(glib::VariantTy::new("(h)").unwrap()),
                gio::DBusCallFlags::NONE,
                5000,
                gio::UnixFDList::NONE,
                gio::Cancellable::NONE,
            )
            .map_err(|e| format!("Cannot inhibit the power key: {e}"))?;
        let (h,) = r.get::<(Handle,)>().ok_or("Bad inhibitor reply.")?;
        fds.ok_or("No inhibitor descriptor.")?
            .get(h.0)
            .map_err(|e| e.to_string())
    }
}

fn props(c: &gio::DBusConnection, path: &str, iface: &str) -> Result<HashMap<String, Variant>> {
    let r = call(
        c,
        LOGIN,
        path,
        "org.freedesktop.DBus.Properties",
        "GetAll",
        Some((iface,).to_variant()),
    )?;
    Ok(r.get::<(HashMap<String, Variant>,)>()
        .ok_or("Bad properties.")?
        .0)
}

fn prop<T: glib::variant::FromVariant>(p: &HashMap<String, Variant>, k: &str) -> Result<T> {
    p.get(k)
        .and_then(|v| v.get::<T>())
        .ok_or_else(|| format!("Missing {k}."))
}

impl Logind {
    pub fn active_session(&self) -> Result<Option<Session>> {
        let seat = match props(
            &self.0,
            "/org/freedesktop/login1/seat/seat0",
            "org.freedesktop.login1.Seat",
        ) {
            Ok(s) => s,
            Err(e) if e.contains("UnknownObject") || e.contains("NoSuchSeat") => return Ok(None),
            Err(e) => return Err(e),
        };
        let (id, path) = prop::<(String, ObjectPath)>(&seat, "ActiveSession")?;
        if id.is_empty() {
            return Ok(None);
        }
        let p = props(&self.0, path.as_str(), "org.freedesktop.login1.Session")?;
        Ok(Some(Session {
            uid: prop::<(u32, ObjectPath)>(&p, "User")?.0,
            kind: prop(&p, "Type")?,
            class: prop(&p, "Class")?,
            locked: prop(&p, "LockedHint")?,
        }))
    }
}

pub fn polkit(c: &gio::DBusConnection, sender: &str) -> bool {
    let mut subject: HashMap<String, Variant> = HashMap::new();
    subject.insert("name".into(), sender.to_variant());
    let args = (
        ("system-bus-name", subject),
        ACTION,
        HashMap::<String, String>::new(),
        0u32,
        "",
    )
        .to_variant();
    call(
        c,
        "org.freedesktop.PolicyKit1",
        "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority",
        "CheckAuthorization",
        Some(args),
    )
    .ok()
    .and_then(|r| r.get::<((bool, bool, HashMap<String, String>),)>())
    .is_some_and(|((ok, _, _),)| ok)
}

pub struct Config {
    pub test_root: Option<PathBuf>,
    pub idle: Duration,
}

impl Config {
    fn ca_paths(&self) -> ammonite_ssh_config::ca::CaPaths {
        match &self.test_root {
            Some(r) => ammonite_ssh_config::ca::CaPaths::under(r),
            None => ammonite_ssh_config::ca::CaPaths::system(),
        }
    }

    fn devices(&self) -> Evdev {
        match &self.test_root {
            Some(r) => Evdev::fake(r),
            None => Evdev::real(),
        }
    }

    fn mode(&self, c: &gio::DBusConnection, sender: &str) -> Result<Mode> {
        let uid = call(
            c,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixUser",
            Some((sender,).to_variant()),
        )?
        .get::<(u32,)>()
        .ok_or("Unknown caller.")?
        .0;
        let conf = match &self.test_root {
            Some(r) => r.join("headless.conf"),
            None => "/etc/ammonite-link/headless.conf".into(),
        };
        let account = ammonite_ssh_config::account::primary(
            &std::fs::read_to_string(conf).unwrap_or_default(),
            &std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
        );
        let headless = account.as_ref().map(|a| (a.name.as_str(), a.uid));
        let active = Logind(c.clone()).active_session()?;
        let button = self.devices().available();
        crate::authorize_with(uid, active.as_ref(), headless, button, || polkit(c, sender))
    }

    fn console(&self, account: &str, text: &str) {
        let msg = format!(
            "Chain Link pairing for account {account}\n{}\n",
            clean(text)
        );
        // stderr goes to the journal. A one-time PIN is kept out of it.
        let public: String = msg
            .lines()
            .filter(|l| !l.contains("PIN:") && !l.starts_with("Pairing PIN "))
            .map(|l| format!("{l}\n"))
            .collect();
        eprint!("{public}");
        if let Some(r) = &self.test_root {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(r.join("console"))
            {
                let _ = f.write_all(msg.as_bytes());
            }
            return;
        }
        let terminal = format!("\r\n{}", msg.replace('\n', "\r\n"));
        for path in crate::screen::console_targets() {
            match std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
                .open(&path)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(terminal.as_bytes()) {
                        eprintln!(
                            "WARN: Cannot write pairing prompt to {}: {e}",
                            path.display()
                        );
                    }
                }
                Err(e) => eprintln!(
                    "WARN: Cannot open {} for pairing prompt: {e}",
                    path.display()
                ),
            }
        }
        match std::process::Command::new("/usr/bin/wall")
            .args(["-n", "-t", "2"])
            .stdin(std::process::Stdio::piped())
            .spawn()
        {
            Ok(mut ch) => {
                if let Some(mut i) = ch.stdin.take() {
                    let _ = i.write_all(public.as_bytes());
                }
                std::thread::spawn(move || ch.wait());
            }
            Err(e) => eprintln!("WARN: Cannot send pairing prompt with wall: {e}"),
        }
    }
}

struct Active {
    id: String,
    sender: String,
    cancel: Arc<AtomicBool>,
}

struct Service {
    cfg: Arc<Config>,
    active: RefCell<Option<Active>>,
    last: Cell<Instant>,
    recent: RefCell<Vec<Instant>>,
}

/// The root-owned principals file records every currently paired peer.
pub fn linked_principal(text: &str, peer: &str) -> bool {
    let marker = format!("# ammonite-link:{peer}");
    let plain = format!("{peer} {marker}");
    let restricted = format!(
        "restrict,command=\"{}\" {peer} {marker}",
        ammonite_ssh_config::ca::relay_command(peer)
    );
    text.lines().any(|l| {
        let l = l.trim();
        l == plain || l == restricted
    })
}

fn fail(inv: gio::DBusMethodInvocation, e: &str) {
    inv.return_dbus_error("com.webaugur.AmmoniteLink.PowerKey.Error", e);
}

impl Service {
    fn handle(
        self: &Rc<Self>,
        c: gio::DBusConnection,
        sender: &str,
        m: &str,
        p: Variant,
        inv: gio::DBusMethodInvocation,
    ) {
        self.last.set(Instant::now());
        match m {
            "Probe" => match self.cfg.mode(&c, sender) {
                Ok(mode) => {
                    let (k, a) = match mode {
                        Mode::Desktop => ("desktop", String::new()),
                        Mode::Headless(a) => ("headless", a),
                    };
                    inv.return_value(Some(&(k, self.cfg.devices().available(), a).to_variant()));
                }
                Err(e) => fail(inv, &e),
            },
            "PowerOff" => {
                let result = (|| -> Result<()> {
                    let (peer,) = p.get::<(String,)>().ok_or("Bad arguments.")?;
                    if !ammonite_ssh_config::link::valid_id(&peer) {
                        return Err("Invalid peer.".into());
                    }
                    let (uid,) = call(
                        &c,
                        "org.freedesktop.DBus",
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "GetConnectionUnixUser",
                        Some((sender,).to_variant()),
                    )?
                    .get::<(u32,)>()
                    .ok_or("Unknown caller.")?;
                    if uid == 0 {
                        return Err("Not authorized.".into());
                    }
                    let (user, _) = crate::screen::account_for_uid(uid)
                        .ok_or("Unknown caller.")?;
                    let file = self.cfg.ca_paths().principals_file(&user)?;
                    let principals = std::fs::read_to_string(file).unwrap_or_default();
                    if !linked_principal(&principals, &peer) {
                        return Err("This computer is not linked to the requesting peer.".into());
                    }
                    eprintln!("INFO: Power off requested for {user} by linked peer {peer}.");
                    if let Some(r) = &self.cfg.test_root {
                        return std::fs::write(r.join("poweroff"), &peer).map_err(|e| e.to_string());
                    }
                    // Give the SSH request time to return its acknowledgement.
                    std::thread::spawn(|| {
                        std::thread::sleep(Duration::from_millis(500));
                        match std::process::Command::new("/usr/bin/systemctl")
                            .args(["--no-ask-password", "--no-block", "poweroff"])
                            .stdin(std::process::Stdio::null())
                            .output()
                        {
                            Ok(o) if o.status.success() => {}
                            Ok(o) => eprintln!(
                                "WARN: Remote power off failed: {}",
                                String::from_utf8_lossy(&o.stderr).trim()
                            ),
                            Err(e) => eprintln!("WARN: Remote power off failed: {e}"),
                        }
                    });
                    Ok(())
                })();
                match result {
                    Ok(()) => inv.return_value(None),
                    Err(e) => fail(inv, &e),
                }
            }
            "Cancel" => {
                let id = p.get::<(String,)>().map(|x| x.0).unwrap_or_default();
                if let Some(a) = self.active.borrow().as_ref() {
                    if a.id == id && a.sender == sender {
                        a.cancel.store(true, Ordering::SeqCst);
                    }
                }
                inv.return_value(None);
            }
            "WaitForPress" | "HoldPinPrompt" => {
                if let Err(e) = self.start(c, sender, m == "WaitForPress", p, &inv) {
                    fail(inv, &e);
                }
            }
            _ => fail(inv, "Unknown method."),
        }
    }

    fn handle_ca(
        self: &Rc<Self>,
        c: gio::DBusConnection,
        sender: &str,
        m: &str,
        p: Variant,
        inv: gio::DBusMethodInvocation,
    ) {
        self.last.set(Instant::now());
        if let Err(e) = self.cfg.mode(&c, sender) {
            fail(inv, &e);
            return;
        }
        let ca = self.cfg.ca_paths();
        match m {
            "EnsureCa" => match ca.ensure_ca() {
                Ok(k) => inv.return_value(Some(&(k.user_ca_pub, k.host_ca_pub).to_variant())),
                Err(e) => fail(inv, &e),
            },
            "SignUserKey" => {
                let Some((peer_id, pubkey, validity_secs, source_addresses, forced_command)) =
                    p.get::<(String, String, u64, Vec<String>, String)>()
                else {
                    fail(inv, "Bad arguments.");
                    return;
                };
                let req = ammonite_ssh_config::ca::UserSignRequest {
                    peer_id,
                    pubkey,
                    validity_secs,
                    source_addresses,
                    forced_command: if forced_command.is_empty() {
                        None
                    } else {
                        Some(forced_command)
                    },
                };
                match ca.sign_user_key(&req) {
                    Ok(s) => inv.return_value(Some(&(s.cert, s.serial, s.valid_until).to_variant())),
                    Err(e) => fail(inv, &e),
                }
            }
            "SignHostKey" => {
                let Some((principals, validity_secs)) = p.get::<(Vec<String>, u64)>() else {
                    fail(inv, "Bad arguments.");
                    return;
                };
                match ca.sign_host_key(&principals, validity_secs) {
                    Ok(s) => inv.return_value(Some(&(s.cert, s.serial, s.valid_until).to_variant())),
                    Err(e) => fail(inv, &e),
                }
            }
            "SetPeerAccess" => {
                let Some((peer_id, local_user, shell, enabled, revoke_pubkey)) =
                    p.get::<(String, String, bool, bool, String)>()
                else {
                    fail(inv, "Bad arguments.");
                    return;
                };
                let rev = if revoke_pubkey.is_empty() {
                    None
                } else {
                    Some(revoke_pubkey.as_str())
                };
                match ca.set_peer_access(&peer_id, &local_user, shell, enabled, rev) {
                    Ok(()) => inv.return_value(None),
                    Err(e) => fail(inv, &e),
                }
            }
            "SetPasswordAuth" => {
                let Some((enabled,)) = p.get::<(bool,)>() else {
                    fail(inv, "Bad arguments.");
                    return;
                };
                match ca.set_password_auth(enabled) {
                    Ok(()) => inv.return_value(None),
                    Err(e) => fail(inv, &e),
                }
            }
            "CaStatus" => {
                inv.return_value(Some(&(ca.passwords_disabled(),).to_variant()));
            }
            _ => fail(inv, "Unknown CA method."),
        }
    }

    fn start(
        self: &Rc<Self>,
        c: gio::DBusConnection,
        sender: &str,
        press: bool,
        p: Variant,
        inv: &gio::DBusMethodInvocation,
    ) -> Result<()> {
        let (id, secs, prompt) = p.get::<(String, u32, String)>().ok_or("Bad arguments.")?;
        if id.is_empty() || id.len() > 64 || prompt.len() > 4096 {
            return Err("Bad arguments.".into());
        }
        let t = Timing::new(secs)?;
        if self.active.borrow().is_some() {
            return Err("Another confirmation is in progress.".into());
        }
        let mode = self.cfg.mode(&c, sender)?;
        let devs = self.cfg.devices();
        if press != devs.available() {
            return Err(if press {
                "No power button device."
            } else {
                "This computer has a power button."
            }
            .into());
        }
        {
            // Backstop against a caller that keeps the button captured.
            let mut r = self.recent.borrow_mut();
            r.retain(|t| t.elapsed() < Duration::from_secs(600));
            if r.len() >= 10 {
                return Err("Too many confirmation requests.".into());
            }
            r.push(Instant::now());
        }
        let caller = call(
            &c,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixUser",
            Some((sender,).to_variant()),
        )
        .ok()
        .and_then(|v| v.get::<(u32,)>())
        .map(|x| x.0);
        let account = match &mode {
            Mode::Headless(a) => a.clone(),
            Mode::Desktop => caller
                .and_then(|uid| crate::screen::account_for_uid(uid))
                .map(|a| a.0)
                .unwrap_or_else(|| "this computer".into()),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        *self.active.borrow_mut() = Some(Active {
            id,
            sender: sender.into(),
            cancel: cancel.clone(),
        });
        let (tx, rx) = mpsc::channel::<Result<Outcome>>();
        let (cfg, conn) = (self.cfg.clone(), c.clone());
        let screen_conn = c.clone();
        std::thread::spawn(move || {
            let mut screens = Vec::new();
            let mut show = || {
                cfg.console(&account, &prompt);
                if cfg.test_root.is_none() {
                    let greeter = match crate::bus::Logind(screen_conn.clone()).active_session() {
                        Ok(s) => s.filter(|s| s.class == "greeter" && s.uid != 0),
                        Err(e) => {
                            eprintln!("WARN: Cannot check for the GDM login screen: {e}");
                            None
                        }
                    };
                    if let Some(s) = greeter {
                        screens = crate::screen::start(&prompt, secs, vec![s.uid]);
                    }
                }
            };
            let r = if press {
                wait_for_press(&devs, &Logind(conn), t, &cancel, &mut show)
            } else {
                show();
                Ok(hold(t.wait, &cancel))
            };
            crate::screen::finish(screens);
            let _ = tx.send(r);
        });
        let (me, inv, sender) = (self.clone(), inv.clone(), sender.to_string());
        glib::timeout_add_local(Duration::from_millis(30), move || {
            let r = match rx.try_recv() {
                Ok(r) => r,
                Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                Err(_) => Err("Confirmation failed.".into()),
            };
            me.active.borrow_mut().take();
            me.last.set(Instant::now());
            // The session may have locked or changed during the wait.
            let r = match r {
                Ok(Outcome::Pressed) => me.cfg.mode(&c, &sender).map(|_| Outcome::Pressed),
                r => r,
            };
            match r {
                Ok(o) => inv.clone().return_value(Some(&(o.as_str(),).to_variant())),
                Err(e) => fail(inv.clone(), &e),
            }
            glib::ControlFlow::Break
        });
        Ok(())
    }
}

pub fn serve(c: &gio::DBusConnection, cfg: Config) -> Result<()> {
    let idle = cfg.idle;
    let svc = Rc::new(Service {
        cfg: Arc::new(cfg),
        active: RefCell::new(None),
        last: Cell::new(Instant::now()),
        recent: RefCell::new(Vec::new()),
    });
    let node = gio::DBusNodeInfo::for_xml(XML).map_err(|e| e.to_string())?;
    let info = node.lookup_interface(IFACE).ok_or("Missing interface.")?;
    let ca_info = node.lookup_interface(CA_IFACE).ok_or("Missing CA interface.")?;
    let s = svc.clone();
    c.register_object(PATH, &info)
        .method_call(move |c, sender, _, _, m, p, inv| s.handle(c, sender.unwrap_or(""), m, p, inv))
        .build()
        .map_err(|e| e.to_string())?;
    let s_ca = svc.clone();
    c.register_object(PATH, &ca_info)
        .method_call(move |c, sender, _, _, m, p, inv| s_ca.handle_ca(c, sender.unwrap_or(""), m, p, inv))
        .build()
        .map_err(|e| e.to_string())?;
    let s = svc.clone();
    let _sub = c.subscribe_to_signal(
        Some("org.freedesktop.DBus"),
        Some("org.freedesktop.DBus"),
        Some("NameOwnerChanged"),
        Some("/org/freedesktop/DBus"),
        None,
        gio::DBusSignalFlags::NONE,
        move |sig| {
            if let Some((name, _, new)) = sig.parameters.get::<(String, String, String)>() {
                if let Some(a) = s.active.borrow().as_ref() {
                    if new.is_empty() && a.sender == name {
                        a.cancel.store(true, Ordering::SeqCst);
                    }
                }
            }
        },
    );
    own(c, NAME)?;
    let l = glib::MainLoop::new(None, false);
    let l2 = l.clone();
    glib::timeout_add_seconds_local(5, move || {
        if c_closed_or_idle(&svc, idle) {
            l2.quit();
        }
        glib::ControlFlow::Continue
    });
    l.run();
    Ok(())
}

fn c_closed_or_idle(s: &Service, idle: Duration) -> bool {
    s.active.borrow().is_none() && s.last.get().elapsed() > idle
}
