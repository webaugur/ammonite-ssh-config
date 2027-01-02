use ammonite_link_powerkey::{bus, Result};
use std::time::Duration;

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    match args.as_slice() {
        ["--screen-notify", uid, secs] if !root => {
            let uid = uid.parse::<u32>().map_err(|_| "Bad uid.")?;
            let secs = secs.parse::<u32>().map_err(|_| "Bad timeout.")?;
            ammonite_link_powerkey::screen::notify_child(uid, secs)
        }
        [] if root => {
            let c = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE)
                .map_err(|e| e.to_string())?;
            bus::serve(
                &c,
                bus::Config {
                    test_root: None,
                    idle: Duration::from_secs(60),
                },
            )
        }
        ["--test-root", dir, "--bus", addr] if !root => {
            let c = bus::connect(addr)?;
            bus::serve(
                &c,
                bus::Config {
                    test_root: Some(dir.into()),
                    idle: Duration::from_secs(120),
                },
            )
        }
        _ => Err("ammonite-link-powerkey is started by D-Bus as root.".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ammonite-link-powerkey: {e}");
        std::process::exit(1);
    }
}
