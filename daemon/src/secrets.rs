//! Identity and per-pair secrets in 0600 files inside a 0700 directory beside
//! the host store (~/.ssh/ammonite-link).
//!
//! Files rather than the Secret Service: libsecret is not a dependency, headless
//! machines have no unlocked keyring, and the same directory already holds the
//! user's SSH keys under the same protection.
use crate::crypto::{self, Dh, Key};
use crate::fsutil::{private_dir, write_private};
use crate::Result;
use ammonite_ssh_config::link::valid_id;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Secrets {
    dir: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct PairFile {
    secret: String,
}

fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let m = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.is_file() || m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} must be a private file (mode 0600).",
            path.display()
        ));
    }
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

impl Secrets {
    pub fn open(ssh_dir: &Path) -> Result<Self> {
        if !ssh_dir.exists() {
            private_dir(ssh_dir)?;
        }
        let dir = ssh_dir.join("ammonite-link");
        private_dir(&dir)?;
        Ok(Self { dir })
    }

    pub fn identity(&self) -> Result<Dh> {
        let p = self.dir.join("identity");
        if p.exists() {
            let d = read(&p)?;
            return Ok(Dh::from_bytes(crypto::unhex32(
                String::from_utf8_lossy(&d).trim(),
            )?));
        }
        let k = Dh::generate();
        write_private(&p, Zeroizing::new(crypto::hex(&k.secret()[..])).as_bytes())?;
        Ok(k)
    }

    /// Install an identity generated at first boot, unless one exists.
    pub fn adopt(&self, key: &str) -> Result<Dh> {
        let p = self.dir.join("identity");
        if !p.exists() {
            let k = Dh::from_bytes(crypto::unhex32(key.trim())?);
            write_private(&p, Zeroizing::new(crypto::hex(&k.secret()[..])).as_bytes())?;
        }
        self.identity()
    }

    fn pair_dir(&self, r: &str) -> Result<PathBuf> {
        if !valid_id(r) {
            return Err("Invalid secret reference.".into());
        }
        Ok(self.dir.join(format!("pair-{r}")))
    }

    /// Store a new pair secret and generate this side's SSH key for the pair.
    /// Returns (reference, SSH public key).
    pub fn create(&self, secret: &[u8; 32]) -> Result<(String, String)> {
        let r = crypto::hex(&crypto::random::<8>());
        let d = self.pair_dir(&r)?;
        private_dir(&d)?;
        let res = (|| {
            let body = Zeroizing::new(
                serde_json::to_vec(&PairFile {
                    secret: crypto::hex(secret),
                })
                .map_err(|e| e.to_string())?,
            );
            write_private(&d.join("secret.json"), &body)?;
            let key = d.join("ssh_key");
            let st = Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C", "ammonite-link", "-f"])
                .arg(&key)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map_err(|e| format!("ssh-keygen: {e}"))?;
            if !st.success() {
                return Err("ssh-keygen failed.".to_string());
            }
            let public = fs::read_to_string(d.join("ssh_key.pub")).map_err(|e| e.to_string())?;
            Ok(public.trim().to_string())
        })();
        match res {
            Ok(p) => Ok((r, p)),
            Err(e) => {
                let _ = fs::remove_dir_all(&d);
                Err(e)
            }
        }
    }

    pub fn ssh_key_path(&self, r: &str) -> Result<PathBuf> {
        Ok(self.pair_dir(r)?.join("ssh_key"))
    }

    pub fn get(&self, r: &str) -> Result<Key> {
        let d = read(&self.pair_dir(r)?.join("secret.json"))?;
        let f: PairFile =
            serde_json::from_slice(&d).map_err(|_| "Damaged pair secret.".to_string())?;
        Ok(Zeroizing::new(crypto::unhex32(&f.secret)?))
    }

    /// Independent key for one feature.
    pub fn feature_key(&self, r: &str, feature: &str) -> Result<Key> {
        Ok(crypto::derive(&self.get(r)?[..], b"features", feature))
    }

    pub fn delete(&self, r: &str) -> Result<()> {
        match fs::remove_dir_all(self.pair_dir(r)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_private() {
        let t = tempfile::tempdir().unwrap();
        let s = Secrets::open(&t.path().join(".ssh")).unwrap();
        assert_eq!(
            s.identity().unwrap().public(),
            s.identity().unwrap().public()
        );
        let (r, public) = s.create(&[7; 32]).unwrap();
        assert!(public.starts_with("ssh-ed25519 "));
        assert_eq!(*s.get(&r).unwrap(), [7; 32]);
        assert_ne!(
            *s.feature_key(&r, "a").unwrap(),
            *s.feature_key(&r, "b").unwrap()
        );
        let d = s.pair_dir(&r).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&s.dir), 0o700);
        assert_eq!(mode(&d.join("secret.json")), 0o600);
        assert_eq!(mode(&d.join("ssh_key")), 0o600);
        assert!(s.get("../x").is_err());
        s.delete(&r).unwrap();
        assert!(s.get(&r).is_err());
    }
}
