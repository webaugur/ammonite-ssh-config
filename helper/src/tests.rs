use super::*;
use gio::glib::{self, variant::Handle};
use gio::prelude::*;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

struct Fake(File, Arc<Mutex<Vec<&'static str>>>);
impl Grabbed for Fake {
    fn file(&mut self) -> &mut File {
        &mut self.0
    }
}
impl Drop for Fake {
    fn drop(&mut self) {
        self.1.lock().unwrap().push("ungrab");
    }
}

struct Rig {
    dev: Mutex<Option<Fake>>,
    lock: Mutex<Option<OwnedFd>>,
    log: Arc<Mutex<Vec<&'static str>>>,
    deny: bool,
}
impl Buttons for Rig {
    fn available(&self) -> bool {
        true
    }
    fn grab(&self) -> Result<Vec<Box<dyn Grabbed>>> {
        self.log.lock().unwrap().push("grab");
        Ok(vec![Box::new(self.dev.lock().unwrap().take().unwrap())])
    }
}
impl Inhibitor for Rig {
    fn inhibit(&self) -> Result<OwnedFd> {
        if self.deny {
            return Err("denied".into());
        }
        self.log.lock().unwrap().push("inhibit");
        Ok(self.lock.lock().unwrap().take().unwrap())
    }
}

fn rig() -> (Rig, UnixStream, UnixStream) {
    let (a, b) = UnixStream::pair().unwrap();
    let (c, d) = UnixStream::pair().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let r = Rig {
        dev: Mutex::new(Some(Fake(File::from(OwnedFd::from(a)), log.clone()))),
        lock: Mutex::new(Some(c.into())),
        log,
        deny: false,
    };
    (r, b, d)
}

fn t(wait: u64, ignore: u64) -> Timing {
    Timing {
        wait: Duration::from_millis(wait),
        ignore: Duration::from_millis(ignore),
        release: Duration::from_millis(300),
    }
}

fn released(r: &Rig, mut lock: UnixStream) {
    assert_eq!(*r.log.lock().unwrap(), ["inhibit", "grab", "ungrab"]);
    lock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(lock.read(&mut [0u8; 1]).unwrap(), 0, "inhibitor still held");
}

#[test]
fn press_releases_everything() {
    let (r, mut ev, lock) = rig();
    ev.write_all(&encode(1, 30, 1)).unwrap();
    ev.write_all(&encode(1, KEY_POWER, 1)).unwrap();
    ev.write_all(&encode(1, KEY_POWER, 0)).unwrap();
    let mut armed = false;
    assert_eq!(
        wait_for_press(&r, &r, t(2000, 0), &AtomicBool::new(false), || armed = true).unwrap(),
        Outcome::Pressed
    );
    assert!(armed);
    released(&r, lock);
}

#[test]
fn held_button_still_releases() {
    let (r, mut ev, lock) = rig();
    ev.write_all(&encode(1, KEY_POWER, 1)).unwrap();
    assert_eq!(
        wait_for_press(&r, &r, t(2000, 0), &AtomicBool::new(false), || {}).unwrap(),
        Outcome::Pressed
    );
    released(&r, lock);
}

#[test]
fn early_press_and_timeout() {
    let (r, mut ev, lock) = rig();
    ev.write_all(&encode(1, KEY_POWER, 1)).unwrap();
    ev.write_all(&encode(1, KEY_POWER, 0)).unwrap();
    assert_eq!(
        wait_for_press(&r, &r, t(300, 200), &AtomicBool::new(false), || {}).unwrap(),
        Outcome::Timeout
    );
    released(&r, lock);
}

#[test]
fn cancel_and_device_loss() {
    let (r, _ev, lock) = rig();
    let c = AtomicBool::new(false);
    assert_eq!(
        wait_for_press(&r, &r, t(2000, 0), &c, || c.store(true, Ordering::SeqCst)).unwrap(),
        Outcome::Cancelled
    );
    released(&r, lock);
    let (r, ev, lock) = rig();
    drop(ev);
    assert!(wait_for_press(&r, &r, t(2000, 0), &AtomicBool::new(false), || {}).is_err());
    released(&r, lock);
}

#[test]
fn no_grab_without_inhibitor() {
    let (mut r, _ev, _lock) = rig();
    r.deny = true;
    assert!(wait_for_press(&r, &r, t(100, 0), &AtomicBool::new(false), || {}).is_err());
    assert!(r.log.lock().unwrap().is_empty());
    assert!(Timing::new(31).is_err() && Timing::new(0).is_err());
}

#[test]
fn only_dedicated_buttons() {
    let acpi = "8000 10000000000000 0";
    assert_eq!(devices::keys(acpi), [116, 143]);
    assert!(devices::dedicated(
        "/devices/platform/PNP0C0C:00/input/input0/event0",
        acpi
    ));
    assert!(devices::dedicated(
        "/devices/platform/LNXPWRBN:00/input/input1/event1",
        acpi
    ));
    assert!(!devices::dedicated(
        "/devices/virtual/input/input9/event9",
        acpi
    ));
    assert!(!devices::dedicated(
        "/devices/pci0000:00/usb2/input/input24/event23",
        acpi
    ));
    assert!(!devices::dedicated(
        "/devices/platform/gpio-keys/input/input2/event2",
        "10000000000000 fffffffffffffffe"
    ));
}

#[test]
fn authorization() {
    let mut s = Session {
        uid: 1000,
        kind: "wayland".into(),
        class: "user".into(),
        locked: false,
    };
    assert_eq!(authorize(1000, Some(&s), None, || true), Ok(Mode::Desktop));
    assert!(authorize(1000, Some(&s), None, || false).is_err());
    assert!(authorize(1001, Some(&s), Some(("b", 1001)), || true).is_err());
    s.locked = true;
    assert!(authorize(1000, Some(&s), None, || true).is_err());
    assert_eq!(
        authorize_with(1000, Some(&s), Some(("a", 1000)), true, || false),
        Ok(Mode::Headless("a".into()))
    );
    assert_eq!(
        authorize_with(1000, Some(&s), Some(("a", 1000)), false, || false),
        Ok(Mode::Headless("a".into()))
    );
    assert!(authorize_with(1000, Some(&s), None, true, || true).is_err());
    assert!(authorize(1000, None, None, || true).is_err());
    assert_eq!(
        authorize(1000, None, Some(("a", 1000)), || false),
        Ok(Mode::Headless("a".into()))
    );
    assert!(authorize(1001, None, Some(("a", 1000)), || true).is_err());
    assert_eq!(clean("a\x1b[2J\u{202e}b\n"), "a[2Jb\n");
}

struct Kill(std::process::Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn logind_inhibitor_over_dbus() {
    use std::io::BufRead;
    let child = std::process::Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = Kill(child);
    let mut addr = String::new();
    std::io::BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut addr)
        .unwrap();
    let addr = addr.trim().to_string();
    let (tx, rx) = std::sync::mpsc::channel::<(String, UnixStream)>();
    let (ready, up) = std::sync::mpsc::channel();
    let a2 = addr.clone();
    std::thread::spawn(move || {
        let ctx = glib::MainContext::new();
        ctx.with_thread_default(|| {
            let c = bus::connect(&a2).unwrap();
            let xml = r#"<node><interface name="org.freedesktop.login1.Manager"><method name="Inhibit"><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="s" direction="in"/><arg type="h" direction="out"/></method></interface></node>"#;
            let info = gio::DBusNodeInfo::for_xml(xml).unwrap().lookup_interface("org.freedesktop.login1.Manager").unwrap();
            c.register_object("/org/freedesktop/login1", &info)
                .method_call(move |_, _, _, _, _, p, inv| {
                    let (what, _, _, mode) = p.get::<(String, String, String, String)>().unwrap();
                    let (x, y) = UnixStream::pair().unwrap();
                    let fds = gio::UnixFDList::from_array([OwnedFd::from(x)]);
                    inv.return_value_with_unix_fd_list(Some(&(Handle(0),).to_variant()), Some(&fds));
                    tx.send((format!("{what} {mode}"), y)).unwrap();
                })
                .build()
                .unwrap();
            bus::own(&c, "org.freedesktop.login1").unwrap();
            ready.send(()).unwrap();
            glib::MainLoop::new(Some(&ctx), false).run();
        })
        .unwrap();
    });
    up.recv_timeout(Duration::from_secs(5)).unwrap();
    let l = bus::Logind(bus::connect(&addr).unwrap());
    let fd = l.inhibit().unwrap();
    let (what, mut peer) = rx.recv().unwrap();
    assert_eq!(what, "handle-power-key block");
    drop(fd);
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0);
}

#[test]
fn both_power_buttons_remain_grabbed_for_late_duplicate() {
    let (r, mut first, mut lock) = rig();
    let (a, mut second) = UnixStream::pair().unwrap();

    struct Two {
        devs: Mutex<Vec<Box<dyn Grabbed>>>,
        inner: Rig,
    }
    impl Buttons for Two {
        fn available(&self) -> bool {
            true
        }
        fn grab(&self) -> Result<Vec<Box<dyn Grabbed>>> {
            self.inner.log.lock().unwrap().push("grab");
            Ok(std::mem::take(&mut *self.devs.lock().unwrap()))
        }
    }
    impl Inhibitor for Two {
        fn inhibit(&self) -> Result<OwnedFd> {
            self.inner.inhibit()
        }
    }

    let log = r.log.clone();
    let first_dev = r.dev.lock().unwrap().take().unwrap();
    let two = Two {
        devs: Mutex::new(vec![
            Box::new(first_dev),
            Box::new(Fake(File::from(OwnedFd::from(a)), log.clone())),
        ]),
        inner: r,
    };
    let late = std::thread::spawn(move || {
        first.write_all(&encode(1, KEY_POWER, 1)).unwrap();
        first.write_all(&encode(1, KEY_POWER, 0)).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !log.lock().unwrap().contains(&"ungrab"),
            "released before the second device reported the press"
        );
        second.write_all(&encode(1, KEY_POWER, 1)).unwrap();
        second.write_all(&encode(1, KEY_POWER, 0)).unwrap();
    });
    let timing = Timing {
        wait: Duration::from_secs(2),
        ignore: Duration::ZERO,
        release: Duration::from_secs(2),
    };
    assert_eq!(
        wait_for_press(&two, &two, timing, &AtomicBool::new(false), || {}).unwrap(),
        Outcome::Pressed
    );
    late.join().unwrap();
    assert_eq!(
        *two.inner.log.lock().unwrap(),
        ["inhibit", "grab", "ungrab", "ungrab"]
    );
    lock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(lock.read(&mut [0u8; 1]).unwrap(), 0);
}

#[test]
fn failed_grab_refuses_button_pairing_before_prompt() {
    struct Fail;
    impl Buttons for Fail {
        fn available(&self) -> bool {
            true
        }
        fn grab(&self) -> Result<Vec<Box<dyn Grabbed>>> {
            Err("Cannot grab event1: Device or resource busy".into())
        }
    }
    let (r, _ev, mut lock) = rig();
    let mut shown = false;
    let result = wait_for_press(&Fail, &r, t(500, 0), &AtomicBool::new(false), || {
        shown = true
    });
    assert!(result.unwrap_err().contains("Cannot grab event1"));
    assert!(!shown);
    lock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(lock.read(&mut [0u8; 1]).unwrap(), 0);
}
