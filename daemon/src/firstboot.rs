//! First-boot identity, generated beside the sshd host keys.
//!
//! The identity is independent of the SSH host key: the user daemon has to hold
//! its private half, and root's SSH host key must never be readable by a user.
use crate::crypto::{self, Dh};
use crate::fsutil::{private_dir, write_private};
use crate::Result;
use ammonite_ssh_config::account::{system_primary, Account};
use std::fs;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

pub const STATE: &str = "/var/lib/ammonite-link";

/// Generate once. The fingerprint file remains as the marker afterwards.
pub fn keygen(dir: &Path) -> Result<String> {
    private_dir(dir)?;
    if dir == Path::new(STATE) {
        let _ = ammonite_ssh_config::ca::CaPaths::system().ensure_ca();
    }
    let marker = dir.join("fingerprint");
    if let Ok(f) = fs::read_to_string(&marker) {
        return Ok(f.trim().into());
    }
    let k = Dh::generate();
    write_private(
        &dir.join("identity"),
        Zeroizing::new(crypto::hex(&k.secret()[..])).as_bytes(),
    )?;
    let fp = crypto::fingerprint(&k.public());
    write_private(&marker, format!("{fp}\n").as_bytes())?;
    Ok(fp)
}

/// Hand the staged identity to the primary account and drop the staged copy.
/// "deliver" returns the fingerprint now in use.
pub fn provision(
    dir: &Path,
    acct: Option<&Account>,
    deliver: impl FnOnce(&Account, &str) -> Result<String>,
) -> Result<bool> {
    let staged = dir.join("identity");
    let Some(a) = acct else { return Ok(false) };
    if !staged.exists() {
        return Ok(false);
    }
    let key = Zeroizing::new(fs::read_to_string(&staged).map_err(|e| e.to_string())?);
    let fp = deliver(a, key.trim())?;
    write_private(&dir.join("fingerprint"), format!("{fp}\n").as_bytes())?;
    fs::remove_file(&staged).map_err(|e| e.to_string())?;
    Ok(true)
}

fn deliver(a: &Account, key: &str) -> Result<String> {
    // Write into the home directory with the user's own rights.
    let mut c = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .arg("--adopt-identity")
        .uid(a.uid)
        .gid(a.gid)
        .env_clear()
        .env("HOME", &a.home)
        .env("USER", &a.name)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    c.stdin
        .take()
        .ok_or("no stdin")?
        .write_all(key.as_bytes())
        .map_err(|e| e.to_string())?;
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!("Cannot install the identity for {}.", a.name));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().into())
}

/// Every machine is assumed headless: keep the primary account's daemon
/// running from boot. Done once, so an admin can undo it.
pub fn wants_linger(dir: &Path) -> bool {
    !dir.join("linger-set").exists()
}

pub fn system_provision() -> Result<()> {
    let dir = Path::new(STATE);
    private_dir(dir)?;
    let acct = system_primary();
    provision(dir, acct.as_ref(), deliver)?;
    if let Some(a) = acct {
        if wants_linger(dir) {
            let ok = Command::new("/usr/bin/loginctl")
                .args(["enable-linger", &a.name])
                .status()
                .map_err(|e| e.to_string())?
                .success();
            if !ok {
                return Err(format!("Cannot enable lingering for {}.", a.name));
            }
            write_private(&dir.join("linger-set"), a.name.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::Secrets;

    #[test]
    fn generated_once_and_handed_over() {
        let t = tempfile::tempdir().unwrap();
        let (one, two) = (t.path().join("one"), t.path().join("two"));
        let fp = keygen(&one).unwrap();
        assert_eq!(keygen(&one).unwrap(), fp);
        assert_ne!(keygen(&two).unwrap(), fp);
        assert!(!provision(&one, None, |_, _| unreachable!()).unwrap());
        let a = Account {
            name: "user".into(),
            uid: 1000,
            gid: 1000,
            home: "/".into(),
        };
        let s = Secrets::open(&t.path().join(".ssh")).unwrap();
        assert!(provision(&one, Some(&a), |_, k| Ok(crypto::fingerprint(
            &s.adopt(k)?.public()
        )))
        .unwrap());
        assert_eq!(crypto::fingerprint(&s.identity().unwrap().public()), fp);
        assert!(!one.join("identity").exists());
        assert_eq!(keygen(&one).unwrap(), fp);
        assert!(!one.join("identity").exists());
        // An existing user identity is kept.
        provision(&two, Some(&a), |_, k| {
            Ok(crypto::fingerprint(&s.adopt(k)?.public()))
        })
        .unwrap();
        assert_eq!(keygen(&two).unwrap(), fp);
        assert!(wants_linger(&one));
        fs::write(one.join("linger-set"), "user").unwrap();
        assert!(!wants_linger(&one));
    }
}
