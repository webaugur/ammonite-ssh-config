//! Fallback pairing notification when the shell extension is not running.
use crate::bus;
use gio::glib::Variant;
use gio::prelude::*;
use std::collections::HashMap;

pub const NAME: &str = "org.freedesktop.Notifications";
pub const PATH: &str = "/org/freedesktop/Notifications";

pub fn show(c: &gio::DBusConnection, title: &str, body: &str, _secs: u32) -> Option<u32> {
    let mut hints: HashMap<String, Variant> = HashMap::new();
    hints.insert("urgency".into(), 2u8.to_variant());
    hints.insert("resident".into(), true.to_variant());
    let actions = vec!["decline", "Decline", "block", "Block This Device"];
    let args = (
        "Ammonite Link",
        0u32,
        "network-workgroup-symbolic",
        title,
        body,
        actions,
        hints,
        // Keep the prompt visible until pairing is accepted, declined or expires.
        0i32,
    )
        .to_variant();
    match bus::call(c, NAME, PATH, NAME, "Notify", Some(args), 3000) {
        Ok(v) => match v.get::<(u32,)>() {
            Some(x) => Some(x.0),
            None => {
                eprintln!("WARN: Pairing notification failed: unexpected reply from the notification service.");
                None
            }
        },
        Err(e) => {
            eprintln!("WARN: Pairing notification failed: {e}");
            None
        }
    }
}

pub fn notice(c: &gio::DBusConnection, title: &str, body: &str) {
    let hints: HashMap<String, Variant> = HashMap::new();
    let actions: Vec<&str> = vec![];
    let args = ("Ammonite Link", 0u32, "input-mouse-symbolic", title, body, actions, hints, 10000i32).to_variant();
    let _ = bus::call(c, NAME, PATH, NAME, "Notify", Some(args), 3000);
}

pub fn close(c: &gio::DBusConnection, id: u32) {
    let _ = bus::call(
        c,
        NAME,
        PATH,
        NAME,
        "CloseNotification",
        Some((id,).to_variant()),
        3000,
    );
}
