use ammonite_linkd::clipboard::{self, Added, History, Limits};
use ammonite_linkd::{fsutil, search, Result};
use ammonite_ssh_config::store::Store;
use gio::glib::{self, Variant};
use gio::prelude::*;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

const NAME: &str = "com.webaugur.AmmoniteLink.Daemon";
const PATH: &str = "/com/webaugur/AmmoniteLink/Daemon";
const DAEMON: &str = "com.webaugur.AmmoniteLink.Daemon1";
const CLIP: &str = "com.webaugur.AmmoniteLink.Clipboard1";

const XML: &str = r#"<node>
<interface name="com.webaugur.AmmoniteLink.Daemon1">
  <method name="GetVersion"><arg type="s" direction="out"/></method>
  <method name="ListHosts"><arg type="s" direction="out"/></method>
  <method name="RefreshHosts"/>
  <signal name="HostsChanged"/>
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
</interface>
</node>"#;

struct State {
    store: Store,
    dir: PathBuf,
    history: RefCell<History>,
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
        if search::export(&self.dir, &self.store.known_hosts_merged()?)? {
            emit(c, DAEMON, "HostsChanged");
        }
        Ok(())
    }

    fn call(&self, c: &gio::DBusConnection, method: &str, p: &Variant) -> Result<Option<Variant>> {
        match method {
            "GetVersion" => return Ok(Some((env!("CARGO_PKG_VERSION"),).to_variant())),
            "ListHosts" => {
                let mut hosts = self.store.known_hosts_merged()?;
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
                match h.add(
                    &arg::<String>(p, 0)?,
                    data,
                    &arg::<Vec<String>>(p, 2)?,
                    clipboard::now(),
                )? {
                    Added::Stored(id) => out = Some((id, "").to_variant()),
                    Added::Skipped(why) => return Ok(Some(("", why).to_variant())),
                }
            }
            "SetPinned" => h.set_pinned(&arg::<String>(p, 0)?, arg(p, 1)?)?,
            "Delete" => h.delete(&arg::<String>(p, 0)?)?,
            "Clear" => h.clear()?,
            "SetPaused" => h.set_paused(arg(p, 0)?)?,
            _ => return Err(format!("Unknown method {method}.")),
        }
        emit(c, CLIP, "Changed");
        Ok(out)
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let store = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => Store::default_store()?,
        ["--ssh-dir", d] => Store::new(*d),
        ["--version"] => {
            println!("ammonite-linkd {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        ["-h" | "--help"] => {
            println!("Usage: ammonite-linkd [--ssh-dir DIRECTORY]\n\nAmmonite Link user daemon.");
            return Ok(());
        }
        _ => return Err("Unknown arguments. Try --help.".into()),
    };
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
    let state = Rc::new(State {
        store,
        dir,
        history: RefCell::new(history),
    });
    if let Err(err) = state.refresh(&conn) {
        eprintln!("Cannot export hosts: {err}");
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
