use crate::hosts::{expand_home, Host};
use crate::public_key::{self, PublicKey};
use crate::store::{exists, read_regular, KeyInfo, Store};
use crate::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const REMOTE_ASKPASS: &str = "AMMONITE_SSH_REMOTE_ASKPASS_SOCKET";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    Trusted,
    Unknown,
    Changed,
}

#[derive(Clone, Debug)]
pub struct HostCheck {
    pub host: Host,
    pub trust: Trust,
    pub old: Vec<PublicKey>,
    pub pinned: PublicKey,
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub path: PathBuf,
    pub passphrase: Zeroizing<String>,
}

pub trait Interaction: Send {
    /// Ask the user to trust an unknown or changed host key.
    fn trust(&mut self, check: &HostCheck) -> bool;
    /// Ask for a login password when no key could authenticate.
    fn password(&mut self, host: &Host) -> Option<Zeroizing<String>>;
    /// Ask whether to replace a stored MAC address after a hardware change.
    fn hardware_changed(&mut self, _host: &Host, _old: &str, _new: &str) -> bool {
        false
    }
    fn progress(&mut self, _message: &str) {}
}

#[derive(Clone, Debug)]
pub struct HostResult {
    pub host: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub results: Vec<HostResult>,
    pub summary: String,
    pub success: bool,
}

pub fn askpass_main() -> Option<i32> {
    let socket = std::env::var_os(REMOTE_ASKPASS)?;
    let result = (|| -> std::io::Result<()> {
        let mut s = UnixStream::connect(socket)?;
        let prompt = std::env::args().nth(1).unwrap_or_default();
        s.write_all(prompt.as_bytes())?;
        s.shutdown(std::net::Shutdown::Write)?;
        let mut data = Zeroizing::new(Vec::new());
        s.read_to_end(&mut data)?;
        if data.first() != Some(&1) {
            return Err(std::io::Error::other("authentication cancelled"));
        }
        let mut out = std::io::stdout().lock();
        out.write_all(&data[1..])?;
        out.write_all(b"\n")?;
        out.flush()
    })();
    Some(if result.is_ok() { 0 } else { 1 })
}

struct Server {
    path: PathBuf,
    _dir: tempfile::TempDir,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(
        passphrase: Option<Zeroizing<String>>,
        password: Option<Zeroizing<String>>,
    ) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("ammonite-ssh-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .ctx("Cannot create askpass directory")?;
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).ctx("Cannot start askpass")?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut count = 0;
            for conn in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut c) = conn else { continue };
                let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
                let mut prompt = Vec::new();
                let _ = (&mut c).take(8192).read_to_end(&mut prompt);
                let prompt = String::from_utf8_lossy(&prompt).to_lowercase();
                count += 1;
                let answer =
                    if count > 4 || prompt.contains("yes/no") || prompt.contains("fingerprint") {
                        None
                    } else if prompt.contains("enter passphrase") {
                        passphrase.as_ref()
                    } else if prompt.contains("password") {
                        password.as_ref()
                    } else {
                        None
                    };
                match answer {
                    Some(a) => {
                        let mut data = Zeroizing::new(vec![1u8]);
                        data.extend_from_slice(a.as_bytes());
                        let _ = c.write_all(&data);
                    }
                    None => {
                        let _ = c.write_all(&[0]);
                    }
                }
            }
        });
        Ok(Self {
            path,
            _dir: dir,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct Output {
    success: bool,
    stdout: Vec<u8>,
    stderr: String,
}

fn execute(cmd: &mut Command, input: &[u8], timeout: Duration) -> Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ctx("Cannot start SSH command")?;
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = out.read_to_end(&mut v);
        v
    });
    let err_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.read_to_end(&mut v);
        v
    });
    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(30)),
            _ => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let _ = writer.join();
    let stdout = out_t.join().unwrap_or_default();
    let stderr = err_t.join().unwrap_or_default();
    if timed_out {
        return Err("SSH connection timed out.".into());
    }
    Ok(Output {
        success: status.map(|s| s.success()).unwrap_or(false),
        stdout,
        stderr: String::from_utf8_lossy(&stderr).trim().to_string(),
    })
}

fn known_lines(path: &Path, name: &str) -> Result<Vec<usize>> {
    if !exists(path) {
        return Ok(Vec::new());
    }
    read_regular(path)?;
    let out = Command::new("/usr/bin/ssh-keygen")
        .args(["-F", name, "-f"])
        .arg(path)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
        .ctx("Cannot read known_hosts")?;
    if !out.status.success() && out.status.code() != Some(1) {
        return Err(format!(
            "Cannot read known_hosts: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = Vec::new();
    for l in text.lines() {
        if l.starts_with("# Host ") {
            if let Some((_, n)) = l.rsplit_once(" found: line ") {
                if let Ok(n) = n.trim().parse::<usize>() {
                    if n > 0 {
                        lines.push(n - 1);
                    }
                }
            }
        }
    }
    Ok(lines)
}

fn parse_known(line: &[u8]) -> Option<(String, PublicKey)> {
    let s = std::str::from_utf8(line).ok()?.trim();
    let mut f = s.split_whitespace();
    let first = f.next()?;
    let (marker, _hosts) = if first.starts_with('@') {
        (first.to_string(), f.next()?)
    } else {
        (String::new(), first)
    };
    let ty = f.next()?;
    let data = f.next()?;
    let key = public_key::parse_line(&format!("{ty} {data}"), false)?;
    Some((marker, key))
}

fn known_keys(store: &Store, host: &Host) -> Result<(Vec<PublicKey>, Vec<PublicKey>)> {
    let path = store.dir().join("known_hosts");
    let indices = known_lines(&path, &host.known_name())?;
    if indices.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let data = read_regular(&path)?;
    let lines: Vec<&[u8]> = data.split_inclusive(|b| *b == b'\n').collect();
    let mut known = Vec::new();
    let mut revoked = Vec::new();
    for i in indices {
        if let Some((marker, key)) = lines.get(i).and_then(|l| parse_known(l)) {
            match marker.as_str() {
                "" => known.push(key),
                "@revoked" => revoked.push(key),
                _ => {}
            }
        }
    }
    Ok((known, revoked))
}

pub fn check_host(store: &Store, host: &Host) -> Result<HostCheck> {
    host.validate()?;

    let known = known_keys(store, host)?.0;
    // Request one host key type at a time. Requesting every type opens several
    // unauthenticated connections, which OpenSSH PerSourcePenalties can block.
    let mut types: Vec<&str> = Vec::new();
    for k in &known {
        let t = match k.key_type.as_str() {
            "ssh-ed25519" => "ed25519",
            "ssh-rsa" => "rsa",
            x if x.starts_with("ecdsa-sha2-") => "ecdsa",
            _ => continue,
        };
        if !types.contains(&t) {
            types.push(t);
        }
    }
    for t in ["ed25519", "ecdsa", "rsa"] {
        if !types.contains(&t) {
            types.push(t);
        }
    }
    let mut presented = Vec::new();
    for t in types {
        let mut cmd = Command::new("/usr/bin/ssh-keyscan");
        cmd.args([
            "-T",
            "5",
            "-t",
            t,
            "-p",
            &host.port.to_string(),
            &host.address,
        ]);
        let out = execute(&mut cmd, b"", Duration::from_secs(12))?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 3 {
                if let Some(k) = public_key::parse_line(&format!("{} {}", f[1], f[2]), false) {
                    presented.push(k);
                }
            }
        }
        if !presented.is_empty() {
            break;
        }
        // Don't repeat attempts when the server cannot be reached at all.
        if std::net::ToSocketAddrs::to_socket_addrs(&(host.address.as_str(), host.port))
            .ok()
            .and_then(|mut a| a.next())
            .is_none()
        {
            break;
        }
    }
    if presented.is_empty() {
        return Err(format!(
            "Cannot retrieve the SSH host key from {}.",
            host.endpoint()
        ));
    }
    let (known, revoked) = known_keys(store, host)?;
    if presented
        .iter()
        .any(|p| revoked.iter().any(|r| r.same_key(p)))
    {
        return Err(format!(
            "{} presented a revoked SSH host key.",
            host.endpoint()
        ));
    }
    if let Some(k) = presented
        .iter()
        .find(|p| known.iter().any(|k| k.same_key(p)))
    {
        return Ok(HostCheck {
            host: host.clone(),
            trust: Trust::Trusted,
            old: known.clone(),
            pinned: k.clone(),
        });
    }
    let pinned = presented
        .iter()
        .find(|k| k.key_type == "ssh-ed25519")
        .unwrap_or(&presented[0])
        .clone();
    Ok(HostCheck {
        host: host.clone(),
        trust: if known.is_empty() {
            Trust::Unknown
        } else {
            Trust::Changed
        },
        old: known,
        pinned,
    })
}

/// Save a host key after the user explicitly accepted it.
pub fn accept_host(store: &Store, check: &HostCheck) -> Result<()> {
    let _lock = store.lock()?;
    let (known, revoked) = known_keys(store, &check.host)?;
    if known != check.old {
        return Err("known_hosts changed while waiting for confirmation. Try again.".into());
    }
    if revoked.iter().any(|r| r.same_key(&check.pinned)) {
        return Err("This SSH host key is revoked.".into());
    }
    let path = store.dir().join("known_hosts");
    let before = if exists(&path) {
        read_regular(&path)?.to_vec()
    } else {
        Vec::new()
    };
    let name = check.host.known_name();
    let indices = known_lines(&path, &name)?;
    let mut after = Vec::new();
    for (i, line) in before.split_inclusive(|b| *b == b'\n').enumerate() {
        if indices.contains(&i) {
            if let Some((marker, _)) = parse_known(line) {
                if marker.is_empty() {
                    let s = String::from_utf8_lossy(line);
                    let trimmed = s.trim_start();
                    let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
                    let hosts = &trimmed[..end];
                    let remaining: Vec<&str> = hosts
                        .split(',')
                        .filter(|h| !h.eq_ignore_ascii_case(&name))
                        .collect();
                    if hosts.starts_with("|1|") || remaining.is_empty() {
                        continue;
                    }
                    after.extend_from_slice(remaining.join(",").as_bytes());
                    after.extend_from_slice(trimmed[end..].as_bytes());
                    continue;
                }
            }
        }
        after.extend_from_slice(line);
    }
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    after.extend_from_slice(
        format!("{} {} {}\n", name, check.pinned.key_type, check.pinned.data).as_bytes(),
    );
    let t = store.temp_file(&after, 0o600)?;
    t.persist(&path)
        .map_err(|e| format!("Cannot save known_hosts: {}", e.error))?;
    store.sync_dir();
    Ok(())
}

#[derive(Clone)]
enum Auth {
    Key(Identity),
    Password(Zeroizing<String>),
}

struct Connection<'a> {
    store: &'a Store,
    check: HostCheck,
    pin_dir: tempfile::TempDir,
}

impl<'a> Connection<'a> {
    fn new(store: &'a Store, check: HostCheck) -> Result<Self> {
        let pin_dir = tempfile::Builder::new()
            .prefix("ammonite-pin-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .ctx("Cannot create host key file")?;
        let content = format!(
            "ammonite-pinned {} {}\n",
            check.pinned.key_type, check.pinned.data
        );
        fs::write(pin_dir.path().join("known_hosts"), content).ctx("Cannot write host key file")?;
        Ok(Self {
            store,
            check,
            pin_dir,
        })
    }

    fn run(&self, auth: &Auth, script: &str) -> Result<Output> {
        let h = &self.check.host;
        let pin = self.pin_dir.path().join("known_hosts");
        let mut cmd = Command::new("/usr/bin/ssh");
        cmd.args([
            "-F",
            "/dev/null",
            "-T",
            "-p",
            &h.port.to_string(),
            "-l",
            &h.user,
        ]);
        let mut opts = vec![
            "ConnectTimeout=8".to_string(),
            "ConnectionAttempts=1".into(),
            "ServerAliveInterval=5".into(),
            "ServerAliveCountMax=2".into(),
            "StrictHostKeyChecking=yes".into(),
            "UpdateHostKeys=no".into(),
            format!("UserKnownHostsFile=\"{}\"", pin.display()),
            "GlobalKnownHostsFile=/dev/null".into(),
            "HostKeyAlias=ammonite-pinned".into(),
            "IdentitiesOnly=yes".into(),
            "IdentityAgent=none".into(),
            "ControlMaster=no".into(),
            "ControlPath=none".into(),
            "ForwardAgent=no".into(),
            "ClearAllForwardings=yes".into(),
            "NumberOfPasswordPrompts=1".into(),
            "LogLevel=ERROR".into(),
        ];
        let server = match auth {
            Auth::Key(k) => {
                cmd.arg("-i").arg(&k.path);
                opts.push("PreferredAuthentications=publickey".into());
                opts.push("PasswordAuthentication=no".into());
                opts.push("KbdInteractiveAuthentication=no".into());
                Server::start(Some(k.passphrase.clone()), None)?
            }
            Auth::Password(p) => {
                opts.push("PubkeyAuthentication=no".into());
                opts.push("PreferredAuthentications=password,keyboard-interactive".into());
                Server::start(None, Some(p.clone()))?
            }
        };
        for o in opts {
            cmd.arg("-o").arg(o);
        }
        cmd.arg("--").arg(&h.address).arg("/bin/sh -s");
        cmd.env("LC_ALL", "C")
            .env("SSH_ASKPASS", self.store.askpass_path())
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(REMOTE_ASKPASS, &server.path);
        let out = execute(&mut cmd, script.as_bytes(), Duration::from_secs(30));
        drop(server);
        out
    }
}

const READ_SCRIPT: &str = r#"set -eu
d="$HOME/.ssh"
f="$d/authorized_keys"
if [ -L "$d" ] || [ -L "$f" ]; then
  echo "Remote .ssh or authorized_keys is a symbolic link; it was not changed." >&2
  exit 1
fi
data=
if [ -e "$f" ]; then
  if [ ! -f "$f" ]; then
    echo "Remote authorized_keys is not a regular file." >&2
    exit 1
  fi
  data=$(base64 < "$f" | tr -d '\n')
fi
printf '\nAMMONITE-DATA:%s\n' "$data"
"#;

fn decode_remote(out: &Output) -> Result<Vec<u8>> {
    if !out.success {
        return Err(if out.stderr.is_empty() {
            "SSH command failed.".into()
        } else {
            out.stderr.clone()
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("AMMONITE-DATA:"))
        .ok_or("The remote server returned an unexpected response.")?;
    STANDARD
        .decode(line.trim())
        .ctx("Cannot decode remote authorized_keys")
}

fn write_script(before: &[u8], after: &[u8]) -> String {
    let b = STANDARD.encode(before);
    let a = STANDARD.encode(after);
    format!(
        r#"set -eu
umask 077
d="$HOME/.ssh"
f="$d/authorized_keys"
if [ -L "$d" ] || [ -L "$f" ]; then
  echo "Remote .ssh or authorized_keys is a symbolic link; it was not changed." >&2
  exit 1
fi
mkdir -p "$d"
chmod 700 "$d"
lock="$d/.ammonite-authorized.lock"
n=0
until mkdir "$lock" 2>/dev/null; do
  n=$((n + 1))
  if [ "$n" -ge 5 ]; then
    echo "Remote authorized_keys is locked by another update." >&2
    exit 1
  fi
  sleep 1
done
tmp=
cleanup() {{
  if [ -n "$tmp" ]; then rm -f "$tmp"; fi
  rmdir "$lock" 2>/dev/null || true
}}
trap cleanup EXIT
tmp=$(mktemp "$d/.ammonite-authorized.XXXXXX")
current=
if [ -L "$f" ]; then
  echo "Remote authorized_keys is a symbolic link." >&2
  exit 1
elif [ -e "$f" ]; then
  current=$(base64 < "$f" | tr -d '\n')
fi
expected=$(cat <<'AMMONITE_EXPECTED'
{b}
AMMONITE_EXPECTED
)
if [ "$current" != "$expected" ]; then
  echo "Remote authorized_keys changed during the update. Try again." >&2
  exit 1
fi
base64 -d > "$tmp" <<'AMMONITE_NEW'
{a}
AMMONITE_NEW
chmod 600 "$tmp"
mv -f "$tmp" "$f"
tmp=
printf '\nAMMONITE-WRITTEN\n'
"#
    )
}

fn parsed(line: &[u8]) -> Option<PublicKey> {
    std::str::from_utf8(line)
        .ok()
        .and_then(|s| public_key::parse_line(s, true))
}

/// Add a public key, preserving all existing bytes. When replacing an old key,
/// carry over any restrictions that applied to that old key.
pub fn with_added_key(before: &[u8], new: &PublicKey, old: Option<&PublicKey>) -> Vec<u8> {
    let lines: Vec<&[u8]> = before.split_inclusive(|b| *b == b'\n').collect();
    if lines
        .iter()
        .filter_map(|l| parsed(l))
        .any(|k| k.same_key(new))
    {
        return before.to_vec();
    }
    let mut additions: Vec<String> = Vec::new();
    if let Some(old) = old {
        for k in lines.iter().filter_map(|l| parsed(l)) {
            if k.same_key(old) && !k.options.is_empty() {
                let line = format!("{} {}", k.options, new.to_openssh());
                if !additions.contains(&line) {
                    additions.push(line);
                }
            }
        }
    }
    if additions.is_empty() {
        additions.push(new.to_openssh());
    }
    let mut after = before.to_vec();
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    for a in additions {
        after.extend_from_slice(a.as_bytes());
        after.push(b'\n');
    }
    after
}

pub fn without_key(before: &[u8], old: &PublicKey) -> Vec<u8> {
    let mut after = Vec::new();
    for line in before.split_inclusive(|b| *b == b'\n') {
        if parsed(line).map(|k| k.same_key(old)).unwrap_or(false) {
            continue;
        }
        after.extend_from_slice(line);
    }
    after
}

fn update(conn: &Connection, auth: &Auth, before: &[u8], after: &[u8]) -> Result<()> {
    if before == after {
        return Ok(());
    }
    let out = conn.run(auth, &write_script(before, after))?;
    if out.success && String::from_utf8_lossy(&out.stdout).contains("AMMONITE-WRITTEN") {
        Ok(())
    } else {
        Err(if out.stderr.is_empty() {
            "Cannot update remote authorized_keys.".into()
        } else {
            out.stderr
        })
    }
}

fn public(k: &KeyInfo) -> Result<PublicKey> {
    let p = k
        .public_key
        .as_deref()
        .ok_or("This key has no available public key.")?;
    public_key::parse_single(p, false)
}

fn identity_for(store: &Store, key: &KeyInfo, passphrase: &str) -> Result<Identity> {
    if !key.has_private {
        return Err(format!(
            "“{}” is a public key only. Choose a key with a private key.",
            key.name
        ));
    }
    let path = store.dir().join(&key.name);
    store.verify_private(&path, passphrase)?;
    Ok(Identity {
        path,
        passphrase: Zeroizing::new(passphrase.to_string()),
    })
}

fn candidates(store: &Store, host: &Host, primary: &Identity) -> Vec<Identity> {
    let mut out = vec![primary.clone()];
    let mut add = |p: PathBuf, pass: &str| {
        if out.len() < 4 && p.is_file() && !out.iter().any(|i| i.path == p) {
            out.push(Identity {
                path: p,
                passphrase: Zeroizing::new(pass.to_string()),
            });
        }
    };
    if let Some(id) = &host.identity {
        let mut s = id.clone();
        if let Some(home) = std::env::var_os("HOME") {
            s = s.replace("%d", &home.to_string_lossy());
        }
        let p = expand_home(&s);
        add(p, &primary.passphrase);
    }
    if let Ok(keys) = store.list() {
        for k in keys {
            if k.has_private && !k.encrypted {
                add(store.dir().join(&k.name), "");
            }
        }
    }
    out
}

fn authenticate<'a>(
    conn: &Connection<'a>,
    primary: &Identity,
    interaction: &mut dyn Interaction,
) -> Result<(Auth, Vec<u8>)> {
    let mut last = String::new();
    for id in candidates(conn.store, &conn.check.host, primary) {
        let auth = Auth::Key(id);
        let out = conn.run(&auth, READ_SCRIPT)?;
        if out.success {
            return Ok((auth, decode_remote(&out)?));
        }
        last = out.stderr;
        if !is_auth_failure(&last) {
            return Err(if last.is_empty() {
                "The SSH server closed the connection.".into()
            } else {
                last
            });
        }
    }
    if let Some(password) = interaction.password(&conn.check.host) {
        let auth = Auth::Password(password);
        let out = conn.run(&auth, READ_SCRIPT)?;
        return Ok((auth, decode_remote(&out)?));
    }
    Err(if last.is_empty() {
        "Authentication failed.".into()
    } else {
        last
    })
}

fn is_auth_failure(s: &str) -> bool {
    let s = s.to_lowercase();
    s.contains("permission denied")
        || s.contains("too many authentication failures")
        || s.contains("authentication failed")
}

fn verify(conn: &Connection, id: &Identity) -> Result<()> {
    let out = conn.run(&Auth::Key(id.clone()), "printf '\\nAMMONITE-VERIFIED\\n'\n")?;
    if out.success && String::from_utf8_lossy(&out.stdout).contains("AMMONITE-VERIFIED") {
        Ok(())
    } else {
        Err(format!(
            "Login with the new key failed: {}",
            if out.stderr.is_empty() {
                "unexpected response"
            } else {
                &out.stderr
            }
        ))
    }
}

fn trusted<'a>(
    store: &'a Store,
    host: &Host,
    interaction: &mut dyn Interaction,
) -> Result<Connection<'a>> {
    crate::wake::prepare(store, host, interaction)?;
    let check = check_host(store, host)?;
    if check.trust != Trust::Trusted {
        if !interaction.trust(&check) {
            return Err(if check.trust == Trust::Changed {
                "Changed host key was not accepted. Nothing was sent to this host.".into()
            } else {
                "Host key was not accepted. Nothing was sent to this host.".into()
            });
        }
        accept_host(store, &check)?;
    }
    Connection::new(store, check)
}

pub enum Action {
    Distribute,
    Regenerate {
        new_passphrase: Zeroizing<String>,
        swap_local_authorized: bool,
    },
}

pub fn run(
    store: &Store,
    key: &KeyInfo,
    passphrase: &str,
    hosts: &[Host],
    action: Action,
    interaction: &mut dyn Interaction,
) -> Result<Report> {
    if hosts.is_empty() {
        return Err("Select at least one host.".into());
    }
    if store.get(&key.name)? != *key {
        return Err("The selected key changed on disk. Refresh and try again.".into());
    }
    let original = identity_for(store, key, passphrase)?;
    let original_pub = public(key)?;

    let pending = match &action {
        Action::Distribute => None,
        Action::Regenerate { new_passphrase, .. } => {
            Some(store.create_pending(key, new_passphrase)?)
        }
    };
    let (target_pub, target_id) = match &pending {
        Some(p) => {
            let pass = match &action {
                Action::Regenerate { new_passphrase, .. } => new_passphrase.as_str(),
                Action::Distribute => "",
            };
            (public(p)?, identity_for(store, p, pass)?)
        }
        None => (original_pub.clone(), original.clone()),
    };

    let mut report = Report::default();
    let mut verified: Vec<Option<Connection>> = Vec::new();

    // Ask about host identities before changing any host.
    let mut connections = Vec::new();
    for h in hosts {
        connections.push(trusted(store, h, interaction));
    }

    for (h, c) in hosts.iter().zip(connections) {
        let result = (|| -> Result<Connection> {
            let c = c?;
            let (auth, before) = authenticate(&c, &original, interaction)?;
            let old = if pending.is_some() {
                Some(&original_pub)
            } else {
                None
            };
            let after = with_added_key(&before, &target_pub, old);
            update(&c, &auth, &before, &after)?;
            verify(&c, &target_id)?;
            Ok(c)
        })();
        match result {
            Ok(c) => {
                report.results.push(HostResult {
                    host: h.name.clone(),
                    ok: true,
                    message: "Key installed and login verified.".into(),
                });
                verified.push(Some(c));
            }
            Err(e) => {
                report.results.push(HostResult {
                    host: h.name.clone(),
                    ok: false,
                    message: e,
                });
                verified.push(None);
            }
        }
    }

    let all_ok = verified.iter().all(|v| v.is_some());
    let Some(pending) = pending else {
        report.success = all_ok;
        report.summary = if all_ok {
            format!("Distributed “{}” to all selected hosts.", key.name)
        } else {
            format!("Distribution of “{}” failed on some hosts.", key.name)
        };
        return Ok(report);
    };

    if !all_ok {
        report.success = false;
        report.summary = format!(
            "The previous key “{}” remains active locally and on all hosts. The replacement key was saved as “{}” because it may already be installed on some hosts.",
            key.name, pending.name
        );
        return Ok(report);
    }

    let swap_local = matches!(
        action,
        Action::Regenerate {
            swap_local_authorized: true,
            ..
        }
    );
    let activation = match store.activate_pending(key, &pending, swap_local) {
        Ok(a) => a,
        Err(e) => {
            report.summary = format!(
                "Could not activate the replacement key locally: {e}. The previous key was not removed from remote hosts. Replacement key: “{}”.",
                pending.name
            );
            return Ok(report);
        }
    };

    let mut retired_all = true;
    for (i, c) in verified.iter().enumerate() {
        let Some(c) = c else { continue };
        let auth = Auth::Key(Identity {
            path: store.dir().join(&key.name),
            passphrase: target_id.passphrase.clone(),
        });
        let result = (|| {
            let before = decode_remote(&c.run(&auth, READ_SCRIPT)?)?;
            let after = without_key(&before, &original_pub);
            update(c, &auth, &before, &after)
        })();
        match result {
            Ok(()) => report.results[i].message = "New key verified; previous key removed.".into(),
            Err(e) => {
                retired_all = false;
                report.results[i].ok = false;
                report.results[i].message =
                    format!("New key verified, but the previous key could not be removed: {e}");
            }
        }
    }
    report.success = retired_all && activation.1.is_none();
    report.summary = format!(
        "Replaced “{}”. The previous key is saved in {}.{}",
        key.name,
        activation.0.display(),
        activation.1.map(|w| format!(" {w}")).unwrap_or_default()
    );
    Ok(report)
}
