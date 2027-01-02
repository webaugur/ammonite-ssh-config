use crate::{Buttons, Grabbed, Result, KEY_POWER};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const EVIOCGRAB: u32 = 0x4004_4590;

/// Decode a sysfs capabilities bitmap (hex longs, most significant first).
pub fn keys(bitmap: &str) -> Vec<u16> {
    let w = usize::BITS as usize;
    let mut out = Vec::new();
    for (i, word) in bitmap.split_whitespace().rev().enumerate() {
        let Ok(v) = usize::from_str_radix(word, 16) else {
            return Vec::new();
        };
        for b in 0..w {
            if v >> b & 1 == 1 {
                out.push((i * w + b) as u16);
            }
        }
    }
    out
}

/// Only dedicated platform power buttons. The path is relative to /sys.
pub fn dedicated(path: &str, bitmap: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.get(1) != Some(&"devices") || parts.get(2) != Some(&"platform") {
        return false;
    }
    let known = parts.iter().any(|p| {
        p.starts_with("PNP0C0C:")
            || p.starts_with("LNXPWRBN:")
            || p.contains("gpio-keys")
            || p.contains("gpio_keys")
    });
    let k = keys(bitmap);
    // KEY_POWER, KEY_SLEEP, KEY_WAKEUP only.
    known && k.contains(&KEY_POWER) && k.iter().all(|c| matches!(c, 116 | 142 | 143))
}

pub fn find(sys: &Path) -> Vec<String> {
    let Ok(root) = fs::canonicalize(sys) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(root.join("class/input")) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            if !name
                .strip_prefix("event")?
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let real = fs::canonicalize(e.path()).ok()?;
            let rel = format!("/{}", real.strip_prefix(&root).ok()?.to_str()?);
            let bits = fs::read_to_string(real.join("device/capabilities/key")).ok()?;
            dedicated(&rel, &bits).then_some(name)
        })
        .collect();
    out.sort();
    out
}

pub struct Evdev {
    pub sys: PathBuf,
    pub dev: PathBuf,
    /// Test mode: FIFOs stand in for devices and grabs are logged here.
    pub fake_log: Option<PathBuf>,
}

impl Evdev {
    pub fn real() -> Self {
        Self {
            sys: "/sys".into(),
            dev: "/dev/input".into(),
            fake_log: None,
        }
    }
    pub fn fake(root: &Path) -> Self {
        Self {
            sys: root.join("sys"),
            dev: root.join("dev"),
            fake_log: Some(root.join("grabs.log")),
        }
    }
}

fn note(log: &Path, s: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log) {
        let _ = f.write_all(format!("{s}\n").as_bytes());
    }
}

struct Dev {
    file: File,
    fake: Option<(PathBuf, String)>,
}

impl Grabbed for Dev {
    fn file(&mut self) -> &mut File {
        &mut self.file
    }
}

impl Drop for Dev {
    fn drop(&mut self) {
        // Closing the descriptor releases the grab; release explicitly too.
        match &self.fake {
            Some((log, name)) => note(log, &format!("release {name}")),
            // SAFETY: valid descriptor, integer argument.
            None => unsafe {
                libc::ioctl(self.file.as_raw_fd(), EVIOCGRAB as _, 0 as libc::c_int);
            },
        }
    }
}

impl Buttons for Evdev {
    fn available(&self) -> bool {
        !find(&self.sys).is_empty()
    }

    fn grab(&self) -> Result<Vec<Box<dyn Grabbed>>> {
        let mut out: Vec<Box<dyn Grabbed>> = Vec::new();
        for name in find(&self.sys) {
            let file = OpenOptions::new()
                .read(true)
                .write(self.fake_log.is_some())
                .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(self.dev.join(&name))
                .map_err(|e| {
                    let msg = format!("Cannot open power button {name}: {e}");
                    eprintln!("WARN: {msg}; releasing all power button grabs.");
                    msg
                })?;
            let fake = match &self.fake_log {
                Some(log) => {
                    note(log, &format!("grab {name}"));
                    Some((log.clone(), name))
                }
                None => {
                    // SAFETY: valid descriptor, integer argument.
                    if unsafe { libc::ioctl(file.as_raw_fd(), EVIOCGRAB as _, 1 as libc::c_int) }
                        < 0
                    {
                        let msg =
                            format!("Cannot grab {name}: {}", std::io::Error::last_os_error());
                        eprintln!("WARN: {msg}; releasing all power button grabs.");
                        return Err(msg);
                    }
                    eprintln!("INFO: Exclusive grab of power button /dev/input/{name}.");
                    None
                }
            };
            out.push(Box::new(Dev { file, fake }));
        }
        Ok(out)
    }
}
