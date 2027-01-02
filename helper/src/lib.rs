//! One-shot capture of a physical power-button press.
pub mod bus;
pub mod devices;
pub mod screen;

use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, String>;

pub const MAX_WAIT: u32 = 30;
pub const KEY_POWER: u16 = 116;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pressed,
    Timeout,
    Cancelled,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Pressed => "pressed",
            Outcome::Timeout => "timeout",
            Outcome::Cancelled => "cancelled",
        }
    }
}

/// An exclusively grabbed input device delivering struct input_event records.
/// Dropping it releases the grab.
pub trait Grabbed {
    fn file(&mut self) -> &mut File;
}

pub trait Buttons {
    fn available(&self) -> bool;
    fn grab(&self) -> Result<Vec<Box<dyn Grabbed>>>;
}

pub trait Inhibitor {
    /// Closing the descriptor releases the inhibitor.
    fn inhibit(&self) -> Result<OwnedFd>;
}

#[derive(Clone, Copy)]
pub struct Timing {
    pub wait: Duration,
    /// Presses this early are ignored: the user cannot have read the prompt.
    pub ignore: Duration,
    pub release: Duration,
}

impl Timing {
    pub fn new(secs: u32) -> Result<Self> {
        if secs == 0 || secs > MAX_WAIT {
            return Err("Timeout must be between 1 and 30 seconds.".into());
        }
        Ok(Self {
            wait: Duration::from_secs(secs as u64),
            ignore: Duration::from_secs(2),
            release: Duration::from_secs(3),
        })
    }
}

const EVENT: usize = std::mem::size_of::<libc::input_event>();

fn decode(b: &[u8]) -> (u16, u16, i32) {
    let o = EVENT - 8;
    (
        u16::from_ne_bytes([b[o], b[o + 1]]),
        u16::from_ne_bytes([b[o + 2], b[o + 3]]),
        i32::from_ne_bytes([b[o + 4], b[o + 5], b[o + 6], b[o + 7]]),
    )
}

pub fn encode(kind: u16, code: u16, value: i32) -> Vec<u8> {
    let mut b = vec![0u8; EVENT];
    let o = EVENT - 8;
    b[o..o + 2].copy_from_slice(&kind.to_ne_bytes());
    b[o + 2..o + 4].copy_from_slice(&code.to_ne_bytes());
    b[o + 4..].copy_from_slice(&value.to_ne_bytes());
    b
}

/// Keep every grab after a press briefly. Firmware can report one physical
/// press on more than one ACPI power-button device, at slightly different times.
fn settle(devs: &mut [Box<dyn Grabbed>], release: Duration) {
    let quiet = Duration::from_millis(750).min(release);
    let max = Instant::now() + release.max(quiet);
    let mut until = Instant::now() + quiet;
    let mut held = std::collections::HashSet::new();
    loop {
        let now = Instant::now();
        if now >= max || (now >= until && held.is_empty()) {
            break;
        }
        let mut fds: Vec<libc::pollfd> = devs
            .iter_mut()
            .map(|d| libc::pollfd {
                fd: d.file().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: fds is a valid array of pollfd.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 50) };
        if n <= 0 {
            continue;
        }
        for (i, p) in fds.iter().enumerate() {
            if p.revents == 0 {
                continue;
            }
            let mut buf = [0u8; EVENT * 16];
            if let Ok(g) = devs[i].file().read(&mut buf) {
                for ev in buf[..g].chunks_exact(EVENT) {
                    let (kind, code, value) = decode(ev);
                    if kind == 1 && code == KEY_POWER {
                        match value {
                            1 => {
                                held.insert(i);
                                until = Instant::now() + quiet;
                            }
                            0 => {
                                held.remove(&i);
                                until = Instant::now() + quiet;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        // A closed fake or disconnected device must not spin until the deadline.
        if fds
            .iter()
            .any(|p| p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Hold the inhibitor and the grabs until a press, the deadline or cancellation.
/// Everything is released before this returns.
pub fn wait_for_press(
    buttons: &dyn Buttons,
    inhibitor: &dyn Inhibitor,
    t: Timing,
    cancel: &AtomicBool,
    armed: impl FnOnce(),
) -> Result<Outcome> {
    let _lock = inhibitor.inhibit()?;
    let mut devs = buttons.grab()?;
    if devs.is_empty() {
        return Err("No power button device.".into());
    }
    armed();
    let start = Instant::now();
    let mut deadline = start + t.wait;
    let mut down: Option<usize> = None;
    loop {
        let now = Instant::now();
        if down.is_some() && now >= deadline {
            if devs.len() > 1 {
                settle(&mut devs, t.release);
            }
            return Ok(Outcome::Pressed);
        }
        if down.is_none() {
            if cancel.load(Ordering::SeqCst) {
                return Ok(Outcome::Cancelled);
            }
            if now >= deadline {
                return Ok(Outcome::Timeout);
            }
        }
        let mut fds: Vec<libc::pollfd> = devs
            .iter_mut()
            .map(|d| libc::pollfd {
                fd: d.file().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let ms = (deadline - now)
            .min(Duration::from_millis(100))
            .as_millis()
            .max(1) as i32;
        // SAFETY: fds is a valid array of pollfd.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.to_string());
        }
        for (i, p) in fds.iter().enumerate() {
            if p.revents == 0 {
                continue;
            }
            let mut buf = [0u8; EVENT * 16];
            let got = match devs[i].file().read(&mut buf) {
                Ok(0) => return Err("Power button device closed.".into()),
                Ok(g) => g,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e.to_string()),
            };
            for ev in buf[..got].chunks_exact(EVENT) {
                let (kind, code, value) = decode(ev);
                if kind != 1 || code != KEY_POWER {
                    continue;
                }
                match (down, value) {
                    (None, 1) => {
                        let at = Instant::now();
                        if at - start >= t.ignore && at < deadline && !cancel.load(Ordering::SeqCst)
                        {
                            down = Some(i);
                            deadline = at + t.release;
                        }
                    }
                    (Some(d), 0) if d == i => {
                        if devs.len() > 1 {
                            settle(&mut devs, t.release);
                        }
                        return Ok(Outcome::Pressed);
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Keep a PIN prompt up until cancelled or expired.
pub fn hold(wait: Duration, cancel: &AtomicBool) -> Outcome {
    let end = Instant::now() + wait;
    while Instant::now() < end {
        if cancel.load(Ordering::SeqCst) {
            return Outcome::Cancelled;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Outcome::Timeout
}

/// Prompt text from the caller, made safe for a console.
pub fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| *c == '\n' || (!c.is_control() && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')))
        .take(600)
        .collect()
}

#[derive(Clone, Debug, Default)]
pub struct Session {
    pub uid: u32,
    pub kind: String,
    pub class: String,
    pub locked: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Mode {
    Desktop,
    Headless(String),
}

/// Decide whether the caller may receive a pairing prompt now.
pub fn authorize(
    caller: u32,
    active: Option<&Session>,
    headless: Option<(&str, u32)>,
    polkit: impl FnOnce() -> bool,
) -> Result<Mode> {
    authorize_with(caller, active, headless, false, polkit)
}

/// The primary account may also receive pairing requests while its own
/// session is locked, as it can on the GDM login screen.
pub fn authorize_with(
    caller: u32,
    active: Option<&Session>,
    headless: Option<(&str, u32)>,
    _button: bool,
    polkit: impl FnOnce() -> bool,
) -> Result<Mode> {
    if let Some(s) = active {
        if s.class == "user" && matches!(s.kind.as_str(), "wayland" | "x11" | "mir") {
            if s.uid != caller {
                return Err("Another user is using this computer.".into());
            }
            if s.locked {
                return match headless {
                    Some((name, uid)) if uid == caller && uid != 0 => {
                        Ok(Mode::Headless(name.into()))
                    }
                    _ => Err("The screen is locked.".into()),
                };
            }
            if !polkit() {
                return Err("Not authorized.".into());
            }
            return Ok(Mode::Desktop);
        }
    }
    match headless {
        Some((name, uid)) if uid == caller && uid != 0 => Ok(Mode::Headless(name.into())),
        Some(_) => Err("This account does not receive pairing requests.".into()),
        None => Err("No account receives headless pairing requests.".into()),
    }
}

#[cfg(test)]
mod tests;
