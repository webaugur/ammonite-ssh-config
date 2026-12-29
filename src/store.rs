use crate::public_key::{self, PublicKey};
use crate::{Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use zeroize::Zeroizing;

pub const BACKUP_DIR: &str = "ammonite-key-backups";
const ASKPASS_ENV: &str = "AMMONITE_SSH_CONFIG_ASKPASS_SOCKET";
const MAX_KEY_FILE: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    Rsa4096,
    EcdsaP256,
}

impl KeyType {
    pub const ALL: [KeyType; 3] = [KeyType::Ed25519, KeyType::Rsa4096, KeyType::EcdsaP256];
    pub fn label(self) -> &'static str {
        match self {
            KeyType::Ed25519 => "Ed25519 (recommended)",
            KeyType::Rsa4096 => "RSA 4096",
            KeyType::EcdsaP256 => "ECDSA P-256",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub name: String,
    pub key_type: String,
    pub fingerprint: String,
    pub comment: String,
    pub public_key: Option<String>,
    pub has_private: bool,
    pub encrypted: bool,
}

#[derive(Clone, Debug)]
pub struct Rotation {
    pub backup: PathBuf,
    pub authorized_updated: bool,
    pub warning: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
    askpass: PathBuf,
}

pub fn is_private(data: &[u8]) -> bool {
    let head = &data[..data.len().min(128)];
    let text = String::from_utf8_lossy(head);
    let first = text.trim_start().lines().next().unwrap_or("").trim();
    first.starts_with("-----BEGIN ") && first.ends_with(" PRIVATE KEY-----")
}

fn reserved(name: &str) -> bool {
    matches!(
        name,
        "config"
            | "authorized_keys"
            | "authorized_keys2"
            | "known_hosts"
            | "known_hosts.old"
            | "environment"
            | "rc"
            | crate::hosts::HOSTS_FILE
            | crate::hosts::HOSTS_BACKUP
            | BACKUP_DIR
            | "ammonite-link"
    )
}

pub fn validate_new_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 100
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err("Use a name of up to 100 letters, numbers, dots, underscores or hyphens, starting with a letter or number.".into());
    }
    if reserved(name) || name.ends_with(".pub") {
        return Err(format!("“{name}” is reserved. Choose another key name."));
    }
    Ok(())
}

fn check_text(label: &str, value: &str) -> Result<()> {
    if value.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(format!(
            "{label} cannot contain line breaks or NUL characters."
        ));
    }
    Ok(())
}

pub(crate) fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

pub(crate) fn read_regular(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).ctx(&format!("Cannot read {}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{} is not a regular file. Symbolic links are not modified.",
            path.display()
        ));
    }
    if meta.len() > MAX_KEY_FILE {
        return Err(format!("{} is too large.", path.display()));
    }
    let mut f = File::open(path).ctx(&format!("Cannot read {}", path.display()))?;
    let mut data = Zeroizing::new(Vec::new());
    f.read_to_end(&mut data)
        .ctx(&format!("Cannot read {}", path.display()))?;
    Ok(data)
}

pub fn read_import_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    // The user explicitly chose this file, so following a link here is fine.
    let f = File::open(path).ctx("Cannot open the selected file")?;
    let meta = f.metadata().ctx("Cannot inspect the selected file")?;
    if !meta.is_file() {
        return Err("The selected file is not a regular file.".into());
    }
    let mut data = Zeroizing::new(Vec::new());
    f.take(MAX_KEY_FILE + 1)
        .read_to_end(&mut data)
        .ctx("Cannot read the selected file")?;
    if data.len() as u64 > MAX_KEY_FILE {
        return Err("The selected file is too large to be an SSH key.".into());
    }
    Ok(data)
}

/// Entry point used when ssh-keygen invokes this executable as SSH_ASKPASS.
pub fn askpass_main() -> Option<i32> {
    let socket = std::env::var_os(ASKPASS_ENV)?;
    let result = (|| -> std::io::Result<()> {
        let mut stream = UnixStream::connect(socket)?;
        let mut secret = Zeroizing::new(Vec::new());
        stream.read_to_end(&mut secret)?;
        if secret.is_empty() {
            return Err(std::io::Error::other("no passphrase"));
        }
        let mut out = std::io::stdout().lock();
        out.write_all(&secret)?;
        out.write_all(b"\n")?;
        out.flush()
    })();
    Some(if result.is_ok() { 0 } else { 1 })
}

/// Passes a passphrase to ssh-keygen over a private Unix socket, so it never
/// appears in the process arguments, environment, or on disk.
struct Askpass {
    socket: PathBuf,
    _dir: tempfile::TempDir,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Askpass {
    fn start(passphrase: &str) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("ammonite-ask-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .ctx("Cannot create a private askpass directory")?;
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).ctx("Cannot start askpass")?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let secret = Zeroizing::new(passphrase.as_bytes().to_vec());
        let thread = std::thread::spawn(move || {
            let mut served = 0;
            for conn in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut conn) = conn {
                    served += 1;
                    if served <= 4 {
                        let _ = conn.write_all(&secret);
                    }
                }
            }
        });
        Ok(Self {
            socket,
            _dir: dir,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Askpass {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            askpass: std::env::current_exe()
                .unwrap_or_else(|_| PathBuf::from("/usr/bin/ammonite-ssh-config")),
        }
    }

    pub fn default_store() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .ok_or("HOME is not set.")?;
        Ok(Self::new(PathBuf::from(home).join(".ssh")))
    }

    /// Integration tests run in a separate test executable; point askpass at the app binary.
    pub fn with_askpass(mut self, path: impl Into<PathBuf>) -> Self {
        self.askpass = path.into();
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn private_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn public_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.pub"))
    }

    pub(crate) fn lock(&self) -> Result<File> {
        if !exists(&self.dir) {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)
                .ctx("Cannot create the SSH directory")?;
        }
        let meta = fs::symlink_metadata(&self.dir).ctx("Cannot inspect the SSH directory")?;
        if !meta.is_dir() {
            return Err(format!(
                "{} is not a directory or is a symbolic link.",
                self.dir.display()
            ));
        }
        let f = File::open(&self.dir).ctx("Cannot open the SSH directory")?;
        f.lock().ctx("Cannot lock the SSH directory")?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .ctx("Cannot set SSH directory permissions")?;
        Ok(f)
    }

    fn staging(&self) -> Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .prefix(".ammonite-staging-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.dir)
            .ctx("Cannot create a temporary directory")
    }

    pub(crate) fn temp_file(&self, data: &[u8], mode: u32) -> Result<tempfile::NamedTempFile> {
        let mut t = tempfile::Builder::new()
            .prefix(".ammonite-tmp-")
            .permissions(fs::Permissions::from_mode(mode))
            .tempfile_in(&self.dir)
            .ctx("Cannot create a temporary file")?;
        t.write_all(data).ctx("Cannot write a temporary file")?;
        t.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .ctx("Cannot set file permissions")?;
        t.as_file().sync_all().ctx("Cannot save a temporary file")?;
        Ok(t)
    }

    pub(crate) fn sync_dir(&self) {
        if let Ok(f) = File::open(&self.dir) {
            let _ = f.sync_all();
        }
    }

    fn keygen(&self, args: &[&std::ffi::OsStr], passphrase: Option<&str>) -> Result<String> {
        let mut cmd = Command::new("/usr/bin/ssh-keygen");
        cmd.args(args)
            .env("LC_ALL", "C")
            .env_remove(ASKPASS_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let server = match passphrase {
            Some(p) if !p.is_empty() => {
                let s = Askpass::start(p)?;
                cmd.env("SSH_ASKPASS", &self.askpass)
                    .env("SSH_ASKPASS_REQUIRE", "force")
                    .env(ASKPASS_ENV, &s.socket);
                Some(s)
            }
            _ => {
                cmd.env("SSH_ASKPASS_REQUIRE", "never");
                None
            }
        };
        let out = cmd.output().ctx("Cannot run ssh-keygen")?;
        drop(server);
        if !out.status.success() {
            // ssh-keygen errors do not contain private key material.
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() {
                "ssh-keygen failed.".into()
            } else {
                err
            });
        }
        String::from_utf8(out.stdout).map_err(|_| "ssh-keygen returned invalid text.".into())
    }

    fn derive(&self, path: &Path, passphrase: &str) -> Result<PublicKey> {
        use std::ffi::OsStr;
        let plain = self.keygen(
            &[
                OsStr::new("-y"),
                OsStr::new("-P"),
                OsStr::new(""),
                OsStr::new("-f"),
                path.as_os_str(),
            ],
            None,
        );
        let out = match plain {
            Ok(o) => o,
            Err(e) => {
                if passphrase.is_empty() {
                    return Err(format!("Cannot read this private key. If it is encrypted, enter its passphrase. ({e})"));
                }
                self.keygen(
                    &[OsStr::new("-y"), OsStr::new("-f"), path.as_os_str()],
                    Some(passphrase),
                )
                .map_err(|_| {
                    "Cannot read this private key. Check the passphrase and the key format."
                        .to_string()
                })?
            }
        };
        public_key::parse_single(&out, false)
    }

    fn generate(
        &self,
        staging: &Path,
        kind: KeyType,
        comment: &str,
        passphrase: &str,
    ) -> Result<(Zeroizing<Vec<u8>>, String)> {
        use std::ffi::OsStr;
        check_text("Comment", comment)?;
        check_text("Passphrase", passphrase)?;
        let path = staging.join("key");
        let mut args: Vec<&OsStr> = vec![OsStr::new("-q")];
        match kind {
            KeyType::Ed25519 => args.extend([OsStr::new("-t"), OsStr::new("ed25519")]),
            KeyType::Rsa4096 => args.extend([
                OsStr::new("-t"),
                OsStr::new("rsa"),
                OsStr::new("-b"),
                OsStr::new("4096"),
            ]),
            KeyType::EcdsaP256 => args.extend([
                OsStr::new("-t"),
                OsStr::new("ecdsa"),
                OsStr::new("-b"),
                OsStr::new("256"),
            ]),
        }
        args.extend([
            OsStr::new("-C"),
            OsStr::new(comment),
            OsStr::new("-f"),
            path.as_os_str(),
        ]);
        if passphrase.is_empty() {
            args.extend([OsStr::new("-N"), OsStr::new("")]);
        }
        self.keygen(&args, Some(passphrase))?;
        let private = read_regular(&path)?;
        let public = fs::read_to_string(staging.join("key.pub"))
            .ctx("Cannot read the generated public key")?;
        let public = public_key::parse_single(&public, false)?.to_openssh();
        Ok((private, public))
    }

    fn ensure_available(&self, name: &str) -> Result<()> {
        validate_new_name(name)?;
        for p in [self.private_path(name), self.public_path(name)] {
            if exists(&p) {
                return Err(format!(
                    "{} already exists. Choose another name; existing keys are never overwritten.",
                    p.display()
                ));
            }
        }
        Ok(())
    }

    fn install_new(&self, name: &str, private: Option<&[u8]>, public: &str) -> Result<()> {
        self.ensure_available(name)?;
        let priv_path = self.private_path(name);
        let pub_path = self.public_path(name);
        let pub_data = format!("{}\n", public.trim_end());
        let pub_tmp = self.temp_file(pub_data.as_bytes(), 0o644)?;
        if let Some(data) = private {
            let t = self.temp_file(data, 0o600)?;
            t.persist_noclobber(&priv_path)
                .map_err(|e| format!("Cannot save {}: {}", priv_path.display(), e.error))?;
        }
        if let Err(e) = pub_tmp.persist_noclobber(&pub_path) {
            if private.is_some() {
                let _ = fs::remove_file(&priv_path);
            }
            return Err(format!("Cannot save {}: {}", pub_path.display(), e.error));
        }
        self.sync_dir();
        Ok(())
    }

    pub fn create(
        &self,
        name: &str,
        kind: KeyType,
        comment: &str,
        passphrase: &str,
    ) -> Result<KeyInfo> {
        let _lock = self.lock()?;
        self.ensure_available(name)?;
        let staging = self.staging()?;
        let (private, public) = self.generate(staging.path(), kind, comment, passphrase)?;
        self.install_new(name, Some(&private), &public)?;
        self.get(name)
    }

    pub fn import(&self, name: &str, data: &[u8], passphrase: &str) -> Result<KeyInfo> {
        validate_new_name(name)?;
        check_text("Passphrase", passphrase)?;
        let _lock = self.lock()?;
        self.ensure_available(name)?;
        if is_private(data) {
            let staging = self.staging()?;
            let path = staging.path().join("key");
            write_exclusive(&path, data, 0o600)?;
            let public = self.derive(&path, passphrase)?;
            self.install_new(name, Some(data), &public.to_openssh())?;
        } else {
            let text = std::str::from_utf8(data)
                .map_err(|_| "This file is not an OpenSSH private or public key.".to_string())?;
            let public = public_key::parse_single(text, false)?;
            self.install_new(name, None, &public.to_openssh())?;
        }
        self.get(name)
    }

    fn inspect(&self, name: &str) -> Option<KeyInfo> {
        if reserved(name) || name.starts_with('.') {
            return None;
        }
        let pp = self.private_path(name);
        let up = self.public_path(name);
        let private = if exists(&pp) {
            read_regular(&pp).ok().filter(|d| is_private(d))
        } else {
            None
        };
        let public_file = if exists(&up) {
            read_regular(&up)
                .ok()
                .and_then(|d| String::from_utf8(d.to_vec()).ok())
                .and_then(|s| public_key::parse_single(&s, false).ok())
        } else {
            None
        };

        if let Some(data) = private {
            use std::ffi::OsStr;
            let plain = self
                .keygen(
                    &[
                        OsStr::new("-y"),
                        OsStr::new("-P"),
                        OsStr::new(""),
                        OsStr::new("-f"),
                        pp.as_os_str(),
                    ],
                    None,
                )
                .ok()
                .and_then(|s| public_key::parse_single(&s, false).ok());
            let encrypted = plain.is_none();
            let mut public = plain
                .clone()
                .or_else(|| public_key::from_openssh_private(&data));
            if let Some(pf) = public_file {
                match &mut public {
                    Some(p) if p.same_key(&pf) => {
                        if !pf.comment.is_empty() {
                            p.comment = pf.comment;
                        }
                    }
                    None => public = Some(pf),
                    _ => {}
                }
            }
            return Some(match public {
                Some(p) => KeyInfo {
                    name: name.to_string(),
                    key_type: p.key_type.clone(),
                    fingerprint: p.fingerprint.clone(),
                    comment: p.comment.clone(),
                    public_key: Some(p.to_openssh()),
                    has_private: true,
                    encrypted,
                },
                None => KeyInfo {
                    name: name.to_string(),
                    key_type: "Unknown".into(),
                    fingerprint: String::new(),
                    comment: String::new(),
                    public_key: None,
                    has_private: true,
                    encrypted,
                },
            });
        }
        if exists(&pp) {
            // An unrelated file occupies the private-key name; don't treat the pair as a key.
            return None;
        }
        public_file.map(|p| KeyInfo {
            name: name.to_string(),
            key_type: p.key_type.clone(),
            fingerprint: p.fingerprint.clone(),
            comment: p.comment.clone(),
            public_key: Some(p.to_openssh()),
            has_private: false,
            encrypted: false,
        })
    }

    pub fn list(&self) -> Result<Vec<KeyInfo>> {
        if !exists(&self.dir) {
            return Ok(Vec::new());
        }
        let mut names = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&self.dir).ctx("Cannot list the SSH directory")? {
            let entry = entry.ctx("Cannot list the SSH directory")?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') || reserved(&name) {
                continue;
            }
            if let Some(base) = name.strip_suffix(".pub") {
                if !base.is_empty() {
                    names.insert(base.to_string());
                }
            } else {
                names.insert(name);
            }
        }
        Ok(names.iter().filter_map(|n| self.inspect(n)).collect())
    }

    pub fn get(&self, name: &str) -> Result<KeyInfo> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err("Invalid key name.".into());
        }
        self.inspect(name)
            .ok_or_else(|| format!("Key “{name}” was not found."))
    }

    fn current(&self, expected: &KeyInfo) -> Result<KeyInfo> {
        let now = self.get(&expected.name)?;
        if &now != expected {
            return Err(format!(
                "Key “{}” changed on disk. Refresh the list and try again.",
                expected.name
            ));
        }
        for p in [self.private_path(&now.name), self.public_path(&now.name)] {
            if exists(&p) {
                read_regular(&p)?;
            }
        }
        Ok(now)
    }

    fn new_backup_dir(&self, name: &str) -> Result<PathBuf> {
        let root = self.dir.join(BACKUP_DIR);
        if !exists(&root) {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .ctx("Cannot create the key backup directory")?;
        }
        let meta = fs::symlink_metadata(&root).ctx("Cannot inspect the key backup directory")?;
        if !meta.is_dir() {
            return Err("The key backup location is not a directory.".into());
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .ctx("Cannot set backup permissions")?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let safe: String = name
            .chars()
            .take(60)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let d = tempfile::Builder::new()
            .prefix(&format!("{safe}-{secs}-"))
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&root)
            .ctx("Cannot create a key backup")?;
        Ok(d.keep())
    }

    fn backup_copy(&self, name: &str) -> Result<PathBuf> {
        let backup = self.new_backup_dir(name)?;
        let result = (|| {
            let pp = self.private_path(name);
            let up = self.public_path(name);
            if exists(&pp) {
                let d = read_regular(&pp)?;
                write_exclusive(&backup.join(name), &d, 0o600)?;
            }
            if exists(&up) {
                let d = read_regular(&up)?;
                write_exclusive(&backup.join(format!("{name}.pub")), &d, 0o644)?;
            }
            if let Ok(f) = File::open(&backup) {
                let _ = f.sync_all();
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(backup),
            Err(e) => {
                let _ = fs::remove_dir_all(&backup);
                Err(e)
            }
        }
    }

    /// Replace a key with a newly generated one under the same file name, so
    /// existing ~/.ssh/config entries keep referring to the current key.
    /// The previous key is always kept in a backup directory.
    pub fn rotate(
        &self,
        expected: &KeyInfo,
        kind: KeyType,
        passphrase: &str,
        swap_authorized: bool,
    ) -> Result<Rotation> {
        let _lock = self.lock()?;
        let old = self.current(expected)?;
        let staging = self.staging()?;
        let (private, public) = self.generate(staging.path(), kind, &old.comment, passphrase)?;
        let new_public = public_key::parse_single(&public, false)?;
        let old_public = old
            .public_key
            .as_deref()
            .and_then(|s| public_key::parse_single(s, false).ok());

        // Validate authorized_keys before changing anything if a swap was requested.
        if swap_authorized {
            self.read_authorized_raw()?;
        }

        let backup = self.backup_copy(&old.name)?;
        let pp = self.private_path(&old.name);
        let up = self.public_path(&old.name);
        let priv_tmp = self.temp_file(&private, 0o600)?;
        let pub_tmp = self.temp_file(format!("{public}\n").as_bytes(), 0o644)?;

        priv_tmp.persist(&pp).map_err(|e| {
            format!(
                "Cannot save the replacement key: {}. The previous key is backed up in {}.",
                e.error,
                backup.display()
            )
        })?;
        if let Err(e) = pub_tmp.persist(&up) {
            let restored = self.restore_private(&old.name, &backup);
            return Err(format!(
                "Cannot save the replacement public key: {}. {} Backup: {}.",
                e.error,
                if restored {
                    "The previous key was restored."
                } else {
                    "Restore the previous key from the backup."
                },
                backup.display()
            ));
        }
        self.sync_dir();

        let mut authorized_updated = false;
        let mut warning = None;
        if swap_authorized {
            if let Some(op) = old_public {
                match self.swap_authorized_locked(&op, &new_public) {
                    Ok(changed) => authorized_updated = changed,
                    Err(e) => {
                        warning = Some(format!(
                            "The key was rotated, but authorized_keys could not be updated: {e}"
                        ))
                    }
                }
            }
        }
        Ok(Rotation {
            backup,
            authorized_updated,
            warning,
        })
    }

    fn restore_private(&self, name: &str, backup: &Path) -> bool {
        let pp = self.private_path(name);
        let bp = backup.join(name);
        if exists(&bp) {
            match read_regular(&bp).and_then(|d| self.temp_file(&d, 0o600)) {
                Ok(t) => t.persist(&pp).is_ok(),
                Err(_) => false,
            }
        } else {
            fs::remove_file(&pp).is_ok()
        }
    }

    /// Remove a key from the active list by moving it into the backup directory.
    /// The caller must obtain confirmation first.
    pub fn remove(&self, expected: &KeyInfo, confirmed: bool) -> Result<PathBuf> {
        if !confirmed {
            return Err("Removing a key requires confirmation.".into());
        }
        let _lock = self.lock()?;
        let old = self.current(expected)?;
        let backup = self.backup_copy(&old.name)?;
        let pp = self.private_path(&old.name);
        let up = self.public_path(&old.name);
        if exists(&pp) {
            fs::remove_file(&pp).ctx("Cannot remove the private key")?;
        }
        if exists(&up) {
            if let Err(e) = fs::remove_file(&up) {
                let restored = self.restore_private(&old.name, &backup);
                return Err(format!(
                    "Cannot remove the public key: {e}. {} Backup: {}.",
                    if restored {
                        "The previous key was restored."
                    } else {
                        "Restore the key from the backup."
                    },
                    backup.display()
                ));
            }
        }
        self.sync_dir();
        Ok(backup)
    }
}

fn write_exclusive(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .ctx(&format!("Cannot create {}", path.display()))?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .ctx("Cannot set file permissions")?;
    f.write_all(data)
        .ctx(&format!("Cannot write {}", path.display()))?;
    f.sync_all().ctx(&format!("Cannot save {}", path.display()))
}

impl Store {
    pub(crate) fn askpass_path(&self) -> &Path {
        &self.askpass
    }

    pub(crate) fn verify_private(&self, path: &Path, passphrase: &str) -> Result<()> {
        read_regular(path)?;
        self.derive(path, passphrase).map(|_| ())
    }

    /// Save a replacement under a separate name until every selected host has
    /// accepted it. The original key remains active in the meantime.
    pub fn create_pending(&self, expected: &KeyInfo, passphrase: &str) -> Result<KeyInfo> {
        let _lock = self.lock()?;
        let old = self.current(expected)?;
        let base: String = old.name.chars().take(80).collect();
        let mut name = format!("{base}_new");
        let mut i = 2;
        while exists(&self.private_path(&name)) || exists(&self.public_path(&name)) {
            name = format!("{base}_new{i}");
            i += 1;
        }
        validate_new_name(&name)?;
        let staging = self.staging()?;
        let (private, public) =
            self.generate(staging.path(), KeyType::Ed25519, &old.comment, passphrase)?;
        self.install_new(&name, Some(&private), &public)?;
        self.get(&name)
    }

    /// Activate a previously distributed replacement and archive the old key.
    pub fn activate_pending(
        &self,
        expected: &KeyInfo,
        pending: &KeyInfo,
        swap_local: bool,
    ) -> Result<(PathBuf, Option<String>)> {
        let _lock = self.lock()?;
        let old = self.current(expected)?;
        let new = self.current(pending)?;
        let private = read_regular(&self.private_path(&new.name))?;
        let public = public_key::parse_single(
            new.public_key
                .as_deref()
                .ok_or("Replacement public key is missing.")?,
            false,
        )?;
        let backup = self.backup_copy(&old.name)?;
        let pp = self.private_path(&old.name);
        let up = self.public_path(&old.name);
        let priv_tmp = self.temp_file(&private, 0o600)?;
        let pub_tmp = self.temp_file(format!("{}\n", public.to_openssh()).as_bytes(), 0o644)?;
        priv_tmp
            .persist(&pp)
            .map_err(|e| format!("Cannot save replacement key: {}", e.error))?;
        if let Err(e) = pub_tmp.persist(&up) {
            self.restore_private(&old.name, &backup);
            return Err(format!("Cannot save replacement public key: {}", e.error));
        }
        let mut warnings = Vec::new();
        for p in [self.private_path(&new.name), self.public_path(&new.name)] {
            if let Err(e) = fs::remove_file(&p) {
                warnings.push(format!(
                    "Could not remove temporary key file {}: {e}.",
                    p.display()
                ));
            }
        }
        if swap_local {
            if let Some(op) = old
                .public_key
                .as_deref()
                .and_then(|s| public_key::parse_single(s, false).ok())
            {
                if let Err(e) = self.swap_authorized_locked(&op, &public) {
                    warnings.push(format!("Local authorized_keys was not updated: {e}."));
                }
            }
        }
        self.sync_dir();
        Ok((
            backup,
            if warnings.is_empty() {
                None
            } else {
                Some(warnings.join(" "))
            },
        ))
    }
}
