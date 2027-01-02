//! Client for ammonite-linkd and the command-line interface.
use ammonite_ssh_config::hosts::Host;
use ammonite_ssh_config::link::Status;
use gtk::prelude::*;
use gtk::{gio, glib};
use serde_json::{json, Value};

pub const NAME: &str = "com.webaugur.AmmoniteLink.Daemon";
pub const PATH: &str = "/com/webaugur/AmmoniteLink/Daemon";
pub const LINK: &str = "com.webaugur.AmmoniteLink.Link1";

fn raw(iface: &str, m: &str, args: Option<glib::Variant>, ms: i32) -> Result<String, String> {
    let c = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .map_err(|e| e.message().to_string())?;
    let r = c
        .call_sync(
            Some(NAME),
            PATH,
            iface,
            m,
            args.as_ref(),
            None,
            gio::DBusCallFlags::NONE,
            ms,
            gio::Cancellable::NONE,
        )
        .map_err(|mut e| {
            gio::DBusError::strip_remote_error(&mut e);
            e.message().to_string()
        })?;
    r.get::<(String,)>()
        .map(|x| x.0)
        .ok_or_else(|| "Unexpected reply from ammonite-linkd.".into())
}

pub fn call(op: &str, args: Value) -> Result<Value, String> {
    let s = raw(
        LINK,
        "Call",
        Some((op, args.to_string()).to_variant()),
        if op == "ping" { 30000 } else { 5000 },
    )?;
    serde_json::from_str(&s).map_err(|e| e.to_string())
}

pub fn status() -> Result<Status, String> {
    serde_json::from_value(call("status", json!({}))?).map_err(|e| e.to_string())
}

pub const USAGE: &str = "Commands:
  ammonite-link ctl status [--json]
  ammonite-link ctl hosts
  ammonite-link ctl sharing on|off
  ammonite-link ctl receive on|off
  ammonite-link ctl ptyxis [on|off]
  ammonite-link ctl waypipe [on|off]
  ammonite-link ctl pair PEER_OR_ADDRESS [CAPABILITY...]
  ammonite-link ctl pin REQUEST PIN
  ammonite-link ctl cancel|decline|block [REQUEST]
  ammonite-link ctl unblock ID
  ammonite-link ctl set HOST input|clipboard|ssh|audio on|off
  ammonite-link ctl input on|off HOST
  ammonite-link ctl edge HOST left|right|top|bottom
  ammonite-link ctl hook enter|leave|refused HOST
  ammonite-link ctl ping HOST
  ammonite-link ctl cert-renew HOST
  ammonite-link ctl cert-revoke HOST
  ammonite-link ctl ssh-restrict HOST on|off
  ammonite-link ctl ssh-passwords on|off
  ammonite-link ctl share HOST [public|documents|both|none]
  ammonite-link ctl audio HOST [on|off]
  ammonite-link ctl clipboard HOST [on|off]
  ammonite-link ctl unpair HOST";

pub fn main(args: &[String]) -> i32 {
    match run(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn onoff(s: &str) -> Result<bool, String> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("Use on or off.".into()),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = match a.as_slice() {
        ["status", "--json"] => call("status", json!({}))?,
        ["status"] => {
            let s = status()?;
            println!(
                "{} ({})",
                s.name,
                if s.id.is_empty() {
                    "no identity yet"
                } else {
                    &s.id
                }
            );
            println!(
                "sharing: {}  receive requests: {}  announced: {}",
                s.sharing, s.receive, s.announced
            );
            if !s.error.is_empty() {
                println!("{}", s.error);
            }
            if !s.active_input.is_empty() {
                println!("input active: {} ({})", s.active_input, s.input_direction);
            }
            if !s.input_error.is_empty() {
                println!("{}", s.input_error);
            }
            for p in &s.peers {
                println!(
                    "found {} {} {}:{} [{}]",
                    p.id,
                    p.name,
                    p.address,
                    p.port,
                    p.caps.join(",")
                );
            }
            for b in &s.blocked {
                println!("blocked {} {} {}", b.id, b.name, b.address);
            }
            if let Some(p) = s.pairing {
                println!(
                    "pairing {} {} with {} ({}) code {} {}",
                    p.request, p.state, p.peer_name, p.method, p.code, p.message
                );
                if !p.pin.is_empty() {
                    println!("PIN {}", p.pin);
                }
            }
            return Ok(());
        }
        ["hosts"] => {
            let hosts: Vec<Host> = serde_json::from_str(&raw(
                "com.webaugur.AmmoniteLink.Daemon1",
                "ListHosts",
                None,
                5000,
            )?)
            .map_err(|e| e.to_string())?;
            for h in hosts {
                let extra = match &h.link {
                    Some(l) => {
                        let now = ammonite_ssh_config::ca::now_unix();
                        let cert_s = if l.cert_valid_until == 0 {
                            "none".to_string()
                        } else if l.cert_valid_until <= now {
                            "expired".to_string()
                        } else {
                            let rem = l.cert_valid_until - now;
                            if rem >= 3600 {
                                format!("{}h", rem / 3600)
                            } else {
                                format!("{}m", (rem / 60).max(1))
                            }
                        };
                        format!(
                            "paired clipboard={} ssh={} ip-pin={} cert={} input={}",
                            l.sharing.clipboard,
                            l.ssh_shell_access,
                            l.ssh_restrict_ip,
                            cert_s,
                            match (l.sharing.input, l.input_control) {
                                (false, _) => "off",
                                (true, true) => l.input_edge.as_str(),
                                (true, false) => "controlled",
                            }
                        )
                    }
                    None => "not paired".into(),
                };
                println!("{} {} {} {}", h.stable_id(), h.name, h.endpoint(), extra);
            }
            return Ok(());
        }
        [op @ ("sharing" | "receive"), v] => call(op, json!({"on": onoff(v)?}))?,
        ["ptyxis"] => call("ptyxis", json!({}))?,
        ["ptyxis", v] => call("ptyxis", json!({"on": onoff(v)?}))?,
        ["waypipe"] => call("waypipe", json!({}))?,
        ["waypipe", v] => call("waypipe", json!({"on": onoff(v)?}))?,
        ["pair", t, caps @ ..] => {
            let caps: Vec<String> = if caps.is_empty() {
                let s = status()?;
                match s.peers.iter().find(|p| p.id == *t) {
                    Some(p) => s.available.into_iter().filter(|c| p.caps.contains(c)).collect(),
                    None => s.available,
                }
            } else {
                caps.iter().map(|c| c.to_string()).collect()
            };
            call("pair", json!({"target": t, "caps": caps}))?
        }
        ["pin", r, p] => call("pin", json!({"request": r, "pin": p}))?,
        [op @ ("cancel" | "decline" | "block"), r] => call(op, json!({"request": r}))?,
        [op @ ("cancel" | "decline" | "block")] => {
            let s = status()?;
            let p = s
                .pairing
                .filter(|p| p.active())
                .ok_or("No pairing is in progress.")?;
            call(op, json!({"request": p.request}))?
        }
        ["unblock", id] => call("unblock", json!({"id": id}))?,
        ["set", h, f, v] => call("set", json!({"host": h, "feature": f, "value": v}))?,
        ["input", v, h] => call("set", json!({"host": h, "feature": "input", "value": v}))?,
        ["edge", h, v] => call("set", json!({"host": h, "feature": "edge", "value": v}))?,
        ["hook", k, h] => call("hook", json!({"kind": k, "host": h}))?,
        ["cert-renew", h] => call("cert_renew", json!({"host": h}))?,
        ["cert-revoke", h] => call("cert_revoke", json!({"host": h}))?,
        ["ssh-restrict", h, v] => {
            let on = if onoff(v)? { "on" } else { "off" };
            call("set", json!({"host": h, "feature": "ssh-restrict", "value": on}))?
        }
        ["ssh-passwords", v] => call("ssh_passwords", json!({"on": onoff(v)?}))?,
        ["clipboard", h] => {
            let hosts: Vec<Host> = serde_json::from_str(&raw(
                "com.webaugur.AmmoniteLink.Daemon1",
                "ListHosts",
                None,
                5000,
            )?)
            .map_err(|e| e.to_string())?;
            let host = hosts.iter().find(|x| x.name.eq_ignore_ascii_case(h) || x.id.as_deref() == Some(*h) || x.stable_id() == *h)
                .ok_or_else(|| format!("No host named {h}."))?;
            let on = host.link.as_ref().map(|l| l.sharing.clipboard).unwrap_or(false);
            println!("clipboard={}", if on { "on" } else { "off" });
            json!({})
        }
        ["clipboard", h, v] => call("set", json!({"host": h, "feature": "clipboard", "value": if onoff(v)? { "on" } else { "off" }}))?,
        ["audio", h] => call("audio", json!({"host": h}))?,
        ["audio", h, v] => call("audio", json!({"host": h, "on": onoff(v)?}))?,
        ["share", h] => call("share", json!({"host": h}))?,
        ["share", h, v] => call("share", json!({"host": h, "offer": v}))?,
        [op @ ("ping" | "unpair"), h] => call(op, json!({"host": h}))?,
        _ => return Err(USAGE.into()),
    };
    if out != json!({}) {
        println!("{out}");
    }
    Ok(())
}
