//! Pairing prompts on text consoles and on the GDM login screen.
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};

fn valid_vt(s: &str) -> bool {
    s.strip_prefix("tty")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n != "0")
}

fn vt_from_stat(stat: &str) -> Option<String> {
    // After the parenthesized command name: state, ppid, pgrp, session, tty_nr.
    let rest = &stat[stat.rfind(')')? + 1..];
    let nr: u32 = rest.split_whitespace().nth(4)?.parse().ok()?;
    let major = (nr >> 8) & 0xfff;
    let minor = (nr & 0xff) | ((nr >> 12) & 0xfff00);
    (major == 4 && (1..=63).contains(&minor)).then(|| format!("tty{minor}"))
}

/// /dev/console, the active virtual terminal, and every virtual terminal
/// running a text login (getty or login).
pub fn console_targets() -> Vec<PathBuf> {
    let active = fs::read_to_string("/sys/class/tty/tty0/active").unwrap_or_default();
    let console = fs::read_to_string("/sys/class/tty/console/active").unwrap_or_default();
    let mut logins = BTreeSet::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for e in rd.flatten() {
            let name = e.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let comm = fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            if matches!(comm.trim(), "agetty" | "getty" | "login") {
                if let Ok(stat) = fs::read_to_string(e.path().join("stat")) {
                    if let Some(vt) = vt_from_stat(&stat) {
                        logins.insert(vt);
                    }
                }
            }
        }
    }
    targets(active.trim(), console.trim(), &logins)
}

pub fn targets(active: &str, console: &str, logins: &BTreeSet<String>) -> Vec<PathBuf> {
    let mut vts = logins.clone();
    if valid_vt(active) {
        vts.insert(active.to_string());
    }
    // The system console already prints on the active VT in this case.
    if console.split_whitespace().last() == Some("tty0") && valid_vt(active) {
        vts.remove(active);
    }
    let mut out = vec![PathBuf::from("/dev/console")];
    out.extend(vts.into_iter().map(|v| PathBuf::from("/dev").join(v)));
    out
}

/// Resolve through NSS, because GDM can use dynamically created greeter users.
pub fn account_for_uid(uid: u32) -> Option<(String, u32)> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0 as libc::c_char; 16384];
    // SAFETY: all pointers refer to writable storage of the stated size.
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r returned a valid pw_name stored in buf.
    let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }
        .to_string_lossy()
        .into_owned();
    Some((name, pwd.pw_gid))
}

pub struct Shown {
    child: Child,
    input: Option<ChildStdin>,
}

pub fn start(prompt: &str, secs: u32, uids: Vec<u32>) -> Vec<Shown> {
    let mut out = Vec::new();
    for uid in uids {
        let Some((_, gid)) = account_for_uid(uid) else {
            eprintln!("WARN: Cannot find the GDM greeter account for uid {uid}.");
            continue;
        };
        let mut c = Command::new("/proc/self/exe");
        c.arg("--screen-notify")
            .arg(uid.to_string())
            .arg(secs.to_string())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        // SAFETY: only async-signal-safe system calls are used before exec.
        unsafe {
            c.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        match c.spawn() {
            Ok(mut child) => {
                let mut input = child.stdin.take();
                // Send the prompt over stdin so a PIN never appears in argv.
                let encoded = serde_line(&crate::clean(prompt));
                if let Some(i) = input.as_mut() {
                    if let Err(e) = writeln!(i, "{encoded}").and_then(|_| i.flush()) {
                        eprintln!("WARN: Cannot send pairing prompt to the GDM login screen: {e}");
                    }
                }
                out.push(Shown { child, input });
            }
            Err(e) => eprintln!("WARN: Cannot start the GDM login screen prompt: {e}"),
        }
    }
    out
}

// Hex encoding avoids adding a serialization dependency to the helper.
fn serde_line(s: &str) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char);
    }
    out
}

fn decode_line(s: &str) -> Option<String> {
    let b = s.trim().as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for p in b.chunks(2) {
        let h = std::str::from_utf8(p).ok()?;
        out.push(u8::from_str_radix(h, 16).ok()?);
    }
    String::from_utf8(out).ok()
}

pub fn finish(shown: Vec<Shown>) {
    for mut s in shown {
        drop(s.input.take());
        std::thread::spawn(move || {
            // The child closes its notification; don't leave it running.
            for _ in 0..40 {
                match s.child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
                    Err(_) => break,
                }
            }
            let _ = s.child.kill();
            let _ = s.child.wait();
        });
    }
}

/// Runs as the greeter user. Shows the prompt until the parent closes stdin.
pub fn notify_child(uid: u32, secs: u32) -> crate::Result<()> {
    use gio::glib::prelude::ToVariant;
    use gio::glib::Variant;
    use std::collections::HashMap;

    let stdin = std::io::stdin();
    let mut r = BufReader::new(stdin.lock());
    let mut line = String::new();
    r.by_ref()
        .take(8192)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let text = decode_line(&line).ok_or("Bad screen prompt.")?;
    let (title, body) = text.split_once('\n').unwrap_or(("Ammonite Link", &text));
    let addr = format!("unix:path=/run/user/{uid}/bus");
    let c = crate::bus::connect(&addr)?;
    let mut hints: HashMap<String, Variant> = HashMap::new();
    hints.insert("urgency".into(), 2u8.to_variant());
    hints.insert("resident".into(), true.to_variant());
    let args = (
        "Ammonite Link",
        0u32,
        "network-workgroup-symbolic",
        title,
        body,
        Vec::<String>::new(),
        hints,
        0i32,
    )
        .to_variant();
    let n = "org.freedesktop.Notifications";
    let path = "/org/freedesktop/Notifications";
    let reply = c
        .call_sync(
            Some(n),
            path,
            n,
            "Notify",
            Some(&args),
            None,
            gio::DBusCallFlags::NONE,
            3000,
            gio::Cancellable::NONE,
        )
        .map_err(|e| e.to_string())?;
    let id = reply.get::<(u32,)>().ok_or("Bad notification reply.")?.0;
    eprintln!("INFO: Pairing prompt shown on the GDM login screen.");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut sink);
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(std::time::Duration::from_secs(secs.min(30) as u64 + 5));
    let _ = c.call_sync(
        Some(n),
        path,
        n,
        "CloseNotification",
        Some(&(id,).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        2000,
        gio::Cancellable::NONE,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_and_login_terminals() {
        let logins = BTreeSet::from(["tty2".to_string(), "tty3".to_string()]);
        assert_eq!(
            targets("tty1", "tty0", &logins),
            [
                PathBuf::from("/dev/console"),
                PathBuf::from("/dev/tty2"),
                PathBuf::from("/dev/tty3")
            ]
        );
        assert_eq!(
            targets("tty1", "ttyS0", &logins),
            [
                PathBuf::from("/dev/console"),
                PathBuf::from("/dev/tty1"),
                PathBuf::from("/dev/tty2"),
                PathBuf::from("/dev/tty3")
            ]
        );
        assert!(!valid_vt("tty1/../mem"));
    }

    #[test]
    fn screen_prompt_encoding() {
        assert_eq!(decode_line(&serde_line("a\nb")), Some("a\nb".to_string()));
    }
}
