use crate::Result;
use gio::glib::{self, Variant};

pub fn connect(addr: &str) -> Result<gio::DBusConnection> {
    let c = gio::DBusConnection::for_address_sync(
        addr,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .map_err(|e| e.to_string())?;
    c.set_exit_on_close(false);
    Ok(c)
}

pub fn message(mut e: glib::Error) -> String {
    gio::DBusError::strip_remote_error(&mut e);
    e.message().to_string()
}

pub fn call(
    c: &gio::DBusConnection,
    dest: &str,
    path: &str,
    iface: &str,
    m: &str,
    args: Option<Variant>,
    ms: i32,
) -> Result<Variant> {
    c.call_sync(
        Some(dest),
        path,
        iface,
        m,
        args.as_ref(),
        None,
        gio::DBusCallFlags::NONE,
        ms,
        gio::Cancellable::NONE,
    )
    .map_err(message)
}
