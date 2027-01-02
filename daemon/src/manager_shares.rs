//! SSH folder sharing for paired machines (Chain Link 0.5.9).
//!
//! Each side stores, per paired peer, which of its own folders it offers that
//! peer (Public, Documents, both or none; default Public). The two daemons
//! exchange offers over the authenticated Link channel, and the accessing side
//! keeps one GTK bookmark per offered folder, pointing at
//! sftp://ammonite-link-<peer>/<remote path>.
use super::ptyxis::{machine_label, managed_aliases, safe_alias};
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

static LOCK: Mutex<()> = Mutex::new(());

pub(super) const OFFERS: [&str; 4] = ["public", "documents", "both", "none"];

pub(super) fn valid_offer(s: &str) -> bool {
    OFFERS.contains(&s)
}

fn offers_public(offer: &str) -> bool {
    matches!(offer, "public" | "both")
}

fn offers_documents(offer: &str) -> bool {
    matches!(offer, "documents" | "both")
}

/// What this machine offers a peer. Missing means the default, Public.
pub(super) fn local_offer(l: &Link) -> String {
    l.extra
        .get("share_offer")
        .and_then(|v| v.as_str())
        .filter(|s| valid_offer(s))
        .unwrap_or("public")
        .to_string()
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct ShareInfo {
    /// Folders the sender offers the receiver.
    pub offer: String,
    pub public: String,
    pub documents: String,
    /// Folders the receiver offers the sender, as the sender last learned them.
    pub peer_offer: String,
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn config_home() -> Option<PathBuf> {
    match std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
        Some(p) if p.is_absolute() => Some(p),
        _ => home().map(|h| h.join(".config")),
    }
}

/// Resolve an XDG user directory the way xdg-user-dir does: read
/// $XDG_CONFIG_HOME/user-dirs.dirs, expand $HOME, fall back to $HOME/<fallback>.
pub(super) fn xdg_user_dir(key: &str, fallback: &str) -> Option<PathBuf> {
    let home = home()?;
    let configured = config_home()
        .and_then(|c| std::fs::read_to_string(c.join("user-dirs.dirs")).ok())
        .and_then(|text| {
            let prefix = format!("XDG_{key}_DIR=");
            text.lines()
                .map(str::trim)
                .filter(|l| l.starts_with(&prefix))
                .last()
                .map(|l| l[prefix.len()..].trim().to_string())
        })
        .and_then(|v| {
            let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"'))?;
            let mut out = String::new();
            let mut esc = false;
            for c in v.chars() {
                if esc {
                    out.push(c);
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else {
                    out.push(c);
                }
            }
            let p = if out == "$HOME" {
                home.clone()
            } else if let Some(rest) = out.strip_prefix("$HOME/") {
                home.join(rest)
            } else {
                PathBuf::from(out)
            };
            p.is_absolute().then_some(p)
        });
    Some(configured.unwrap_or_else(|| home.join(fallback)))
}

fn valid_remote_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 4096 && !p.chars().any(char::is_control)
}

fn percent_encode(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn uri_of(line: &str) -> &str {
    line.split(' ').next().unwrap_or("")
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct BookmarkState {
    /// Bookmark URIs written by Chain Link.
    owned: BTreeSet<String>,
}

fn bookmarks_path() -> Option<PathBuf> {
    config_home().map(|c| c.join("gtk-3.0").join("bookmarks"))
}

fn state_path(data: &Path) -> PathBuf {
    data.join("share-bookmarks.json")
}

fn load_state(path: &Path) -> Result<BookmarkState> {
    match std::fs::read(path) {
        Ok(d) => {
            serde_json::from_slice(&d).map_err(|e| format!("Cannot read {}: {e}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BookmarkState::default()),
        Err(e) => Err(format!("Cannot read {}: {e}", path.display())),
    }
}

fn save_state(path: &Path, state: &BookmarkState) -> Result<()> {
    crate::fsutil::private_dir(path.parent().ok_or("No data directory.")?)?;
    write_private(
        path,
        &serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?,
    )
}

/// Replace the bookmarks file atomically, keeping its permissions.
fn write_bookmarks(path: &Path, text: &str) -> Result<()> {
    let dir = path.parent().ok_or("No bookmarks directory.")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mode = std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o664);
    let tmp = dir.join(format!(".bookmarks.ammonite-link.{}", std::process::id()));
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).ok();
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// desired: ordered (uri, label). Only lines whose URI is recorded as owned
/// are changed or removed; every other line is kept byte for byte.
fn reconcile_bookmarks(path: &Path, state_file: &Path, desired: &[(String, String)]) -> Result<()> {
    let mut state = load_state(state_file)?;
    let original = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("Cannot read {}: {e}", path.display())),
    };
    let wanted: BTreeMap<&str, &str> = desired
        .iter()
        .map(|(u, l)| (u.as_str(), l.as_str()))
        .collect();
    let lines: Vec<String> = original.lines().map(str::to_string).collect();
    let mut owned = state.owned.clone();
    let mut seen_owned = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();
    for line in lines {
        let uri = uri_of(&line).to_string();
        if !owned.contains(&uri) {
            out.push(line);
            continue;
        }
        match wanted.get(uri.as_str()) {
            Some(label) if seen_owned.insert(uri.clone()) => {
                out.push(format!("{uri} {label}"));
            }
            _ => {
                if !wanted.contains_key(uri.as_str()) {
                    owned.remove(&uri);
                }
            }
        }
    }
    let present: BTreeSet<String> = out.iter().map(|l| uri_of(l).to_string()).collect();
    for (uri, label) in desired {
        if seen_owned.contains(uri) {
            continue;
        }
        if present.contains(uri) {
            // The user already bookmarked this location; leave their line alone.
            owned.remove(uri);
            continue;
        }
        // Record ownership before writing the line.
        owned.insert(uri.clone());
        let mut s = state.clone();
        s.owned = owned.clone();
        save_state(state_file, &s)?;
        out.push(format!("{uri} {label}"));
        seen_owned.insert(uri.clone());
    }
    let mut text = out.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    if text != original {
        write_bookmarks(path, &text)?;
    }
    if owned != state.owned {
        state.owned = owned;
        save_state(state_file, &state)?;
    }
    Ok(())
}

impl Manager {
    fn share_paths(&self) -> (Option<PathBuf>, Option<PathBuf>) {
        (
            xdg_user_dir("PUBLICSHARE", "Public"),
            xdg_user_dir("DOCUMENTS", "Documents"),
        )
    }

    /// Create ~/Public (the XDG public share folder) when it is missing.
    fn ensure_public_dir(&self) {
        if let Some(p) = self.share_paths().0 {
            if !p.exists() {
                if let Err(e) = std::fs::create_dir_all(&p) {
                    eprintln!("WARN: Cannot create {}: {e}", p.display());
                }
            }
        }
    }

    fn my_share_info(&self, l: &Link) -> ShareInfo {
        let (public, documents) = self.share_paths();
        let offer = local_offer(l);
        if offers_public(&offer) {
            self.ensure_public_dir();
        }
        let peer_offer = l
            .extra
            .get("share_peer_offer")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        ShareInfo {
            offer,
            public: public
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            documents: documents
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            peer_offer,
        }
    }

    /// Store what the peer offers us. Returns true if it changed.
    fn remember_peer_share(&self, peer: &str, info: &ShareInfo) -> Result<bool> {
        if !valid_offer(&info.offer) {
            return Ok(false);
        }
        let Some((h, l)) = self.by_peer(peer) else {
            return Ok(false);
        };
        let get = |k: &str| {
            l.extra
                .get(k)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let public = if valid_remote_path(&info.public) {
            info.public.clone()
        } else {
            String::new()
        };
        let documents = if valid_remote_path(&info.documents) {
            info.documents.clone()
        } else {
            String::new()
        };
        if get("share_peer_offer") == info.offer
            && get("share_peer_public") == public
            && get("share_peer_documents") == documents
        {
            return Ok(false);
        }
        let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.cfg.store.update_host(&h.stable_id(), |host| {
            if let Some(link) = host.link.as_mut() {
                link.extra
                    .insert("share_peer_offer".into(), json!(info.offer));
                link.extra.insert("share_peer_public".into(), json!(public));
                link.extra
                    .insert("share_peer_documents".into(), json!(documents));
            }
            Ok(())
        })?;
        Ok(true)
    }

    /// Incoming "share" request from a paired peer.
    pub(super) fn handle_share(&self, peer: &str, payload: &str) -> Result<String> {
        let info: ShareInfo =
            serde_json::from_str(payload).map_err(|_| "Bad share information.".to_string())?;
        let changed = self.remember_peer_share(peer, &info)?;
        let (_, l) = self.by_peer(peer).ok_or("Not paired.")?;
        let reply = self.my_share_info(&l);
        if changed {
            self.changed();
            self.sync_share_bookmarks();
        }
        serde_json::to_string(&reply).map_err(|e| e.to_string())
    }

    /// Ask one peer what it offers, and tell it what we offer.
    fn exchange_share(&self, h: &Host, l: &Link) -> Result<()> {
        let payload = serde_json::to_string(&self.my_share_info(l)).map_err(|e| e.to_string())?;
        let raw = self.request(h, l, "share", &payload, None)?;
        if raw == "unsupported" {
            return Ok(());
        }
        let info: ShareInfo =
            serde_json::from_str(&raw).map_err(|_| format!("Bad share reply from {}.", h.name))?;
        if self.remember_peer_share(&l.peer_id, &info)? {
            self.changed();
        }
        Ok(())
    }

    fn desired_share_bookmarks(&self) -> Result<Vec<(String, String)>> {
        let dir = self.cfg.store.dir();
        let config = std::fs::read_to_string(dir.join("config")).unwrap_or_default();
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for h in self.cfg.store.saved_hosts()? {
            let Some(l) = h.link.as_ref() else { continue };
            if !seen.insert(l.peer_id.clone()) {
                continue;
            }
            let offer = l
                .extra
                .get("share_peer_offer")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if offer.is_empty() || offer == "none" {
                continue;
            }
            let aliases = managed_aliases(&config, &l.peer_id);
            let Ok(cert) = ammonite_ssh_config::ca::user_cert_path(dir, &l.peer_id) else {
                continue;
            };
            if aliases.is_empty() || !cert.is_file() {
                continue;
            }
            let stable = format!("ammonite-link-{}", l.peer_id);
            let alias = aliases.iter().find(|a| **a == stable).unwrap_or(&aliases[0]);
            if !safe_alias(alias) {
                continue;
            }
            let label = machine_label(&h, l, &aliases);
            let path = |k: &str| {
                l.extra
                    .get(k)
                    .and_then(|v| v.as_str())
                    .filter(|p| valid_remote_path(p))
                    .map(str::to_string)
            };
            if offers_public(offer) {
                if let Some(p) = path("share_peer_public") {
                    out.push((
                        format!("sftp://{alias}{}", percent_encode(p.trim_end_matches('/'))),
                        format!("🔗 {label} Public"),
                    ));
                }
            }
            if offers_documents(offer) {
                if let Some(p) = path("share_peer_documents") {
                    out.push((
                        format!("sftp://{alias}{}", percent_encode(p.trim_end_matches('/'))),
                        format!("🔗 {label} Documents"),
                    ));
                }
            }
        }
        Ok(out)
    }

    pub(super) fn sync_share_bookmarks(&self) {
        if !self.shares_started.load(Ordering::SeqCst) {
            return;
        }
        let Some(path) = bookmarks_path() else { return };
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let result = self
            .desired_share_bookmarks()
            .and_then(|d| reconcile_bookmarks(&path, &state_path(&self.cfg.data), &d));
        if let Err(e) = result {
            eprintln!("WARN: Cannot update file manager bookmarks: {e}");
        }
    }

    fn share_status(&self, id: &str) -> Result<Value> {
        let (h, l) = self.by_host(id)?;
        let (public, documents) = self.share_paths();
        Ok(json!({
            "host": h.name,
            "offer": local_offer(&l),
            "peer_offer": l.extra.get("share_peer_offer").cloned().unwrap_or(Value::Null),
            "public": public.map(|p| p.to_string_lossy().into_owned()),
            "documents": documents.map(|p| p.to_string_lossy().into_owned()),
        }))
    }

    /// ctl share HOST [public|documents|both|none]
    pub(super) fn share_setting(&self, id: &str, offer: Option<&str>) -> Result<Value> {
        if let Some(offer) = offer {
            if !valid_offer(offer) {
                return Err("Use public, documents, both or none.".into());
            }
            let (h, _) = self.by_host(id)?;
            {
                let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.cfg.store.update_host(&h.stable_id(), |host| {
                    let link = host.link.as_mut().ok_or("This host is not paired.")?;
                    link.extra.insert("share_offer".into(), json!(offer));
                    Ok(())
                })?;
            }
            if offers_public(offer) {
                self.ensure_public_dir();
            }
            // Tell the peer now; the periodic exchange retries if it is offline.
            if let Ok((h, l)) = self.by_host(id) {
                let _ = self.exchange_share(&h, &l);
            }
            self.changed();
            self.sync_share_bookmarks();
        }
        self.share_status(id)
    }

    /// Remember the folder choice made in the pairing dialog.
    pub(super) fn set_pending_share(&self, offer: Option<&str>) -> Result<()> {
        if let Some(o) = offer {
            if !valid_offer(o) {
                return Err("Use public, documents, both or none.".into());
            }
        }
        *self
            .pending_share
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = offer.map(str::to_string);
        Ok(())
    }

    /// Called after pairing is recorded. The initiator applies its dialog choice.
    pub(super) fn apply_pairing_share(&self, peer: &str, initiator: bool) {
        let pending = self
            .pending_share
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if initiator {
            if let Some(offer) = pending {
                if let Some((h, _)) = self.by_peer(peer) {
                    let _g = self.store_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = self.cfg.store.update_host(&h.stable_id(), |host| {
                        if let Some(link) = host.link.as_mut() {
                            link.extra.insert("share_offer".into(), json!(offer));
                        }
                        Ok(())
                    });
                }
            }
        }
        self.ensure_public_dir();
    }

    pub fn start_shares(self: &Arc<Self>) {
        // SAFETY: getuid has no preconditions.
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        if self.shares_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        std::thread::spawn(move || {
            let mut tick: u64 = 0;
            loop {
                let Some(m) = weak.upgrade() else { return };
                if tick % 30 == 0 {
                    for (h, l) in m.paired() {
                        let _ = m.exchange_share(&h, &l);
                    }
                }
                if tick == 0 {
                    m.ensure_public_dir();
                }
                m.sync_share_bookmarks();
                drop(m);
                std::thread::sleep(Duration::from_secs(3));
                tick += 3;
            }
        });
    }
}

#[cfg(test)]
pub(super) fn test_reconcile(
    path: &Path,
    state_file: &Path,
    desired: &[(String, String)],
) -> Result<()> {
    reconcile_bookmarks(path, state_file, desired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bookmarks_touch_only_owned_lines() {
        let t = tempfile::tempdir().unwrap();
        let bm = t.path().join("bookmarks");
        let st = t.path().join("state.json");
        let user = "sftp://thumper.local/home/user user@Thumper\nfile:///home/user/Documents Documents\n";
        std::fs::write(&bm, user).unwrap();
        let a = (
            "sftp://ammonite-link-abc/home/user/Public".to_string(),
            "🔗 Thumper Public".to_string(),
        );
        let d = (
            "sftp://ammonite-link-abc/home/user/Documents".to_string(),
            "🔗 Thumper Documents".to_string(),
        );
        test_reconcile(&bm, &st, &[a.clone(), d.clone()]).unwrap();
        let got = std::fs::read_to_string(&bm).unwrap();
        assert!(got.starts_with(user), "{got}");
        assert!(got.contains("sftp://ammonite-link-abc/home/user/Public 🔗 Thumper Public\n"));
        assert!(got.contains("sftp://ammonite-link-abc/home/user/Documents 🔗 Thumper Documents\n"));

        // Switch to Documents only: Public line goes, user lines stay.
        test_reconcile(&bm, &st, &[d.clone()]).unwrap();
        let got = std::fs::read_to_string(&bm).unwrap();
        assert_eq!(got, format!("{user}{} {}\n", d.0, d.1));

        // Unpair or none: all owned lines go.
        test_reconcile(&bm, &st, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&bm).unwrap(), user);
        assert!(load_state(&st).unwrap().owned.is_empty());

        // A user bookmark with the same URI is never adopted or removed.
        std::fs::write(&bm, format!("{user}{} mine\n", a.0)).unwrap();
        test_reconcile(&bm, &st, &[a.clone()]).unwrap();
        test_reconcile(&bm, &st, &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&bm).unwrap(),
            format!("{user}{} mine\n", a.0)
        );
    }

    #[test]
    fn encoding_and_offers() {
        assert_eq!(percent_encode("/home/a b/P#1"), "/home/a%20b/P%231");
        assert!(valid_offer("both") && !valid_offer("all"));
        assert!(offers_public("public") && !offers_public("documents"));
        assert!(offers_documents("both") && !offers_documents("none"));
    }
}
