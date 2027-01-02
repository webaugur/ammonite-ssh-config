//! Terminal (Ptyxis) profiles owned by Chain Link.
use super::*;
use gio::glib::prelude::ToVariant;
use gio::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

static LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct PtyxisState {
    #[serde(default = "enabled_default")]
    enabled: bool,
    /// Link peer id -> UUID of the Ptyxis profile owned by Chain Link.
    #[serde(default)]
    owned: BTreeMap<String, String>,
}

fn enabled_default() -> bool {
    true
}

impl Default for PtyxisState {
    fn default() -> Self {
        Self {
            enabled: true,
            owned: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Desired {
    label: String,
    command: String,
}

fn valid_uuid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

pub(super) fn safe_alias(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':'))
}

pub(super) fn managed_aliases(config: &str, peer: &str) -> Vec<String> {
    let begin = format!("# BEGIN ammonite-link {peer}");
    let end = format!("# END ammonite-link {peer}");
    let mut inside = false;
    let mut aliases = Vec::new();
    let mut complete = false;
    for line in config.lines().map(str::trim) {
        if line == begin {
            inside = true;
        } else if inside && line == end {
            complete = true;
            break;
        } else if inside {
            if let Some(rest) = line.strip_prefix("Host ") {
                aliases = rest
                    .split_whitespace()
                    .filter(|a| safe_alias(a))
                    .map(str::to_string)
                    .collect();
            }
        }
    }
    if complete {
        aliases
    } else {
        Vec::new()
    }
}

pub(super) fn machine_label(h: &Host, l: &Link, aliases: &[String]) -> String {
    let name = h.name.trim();
    if !name.is_empty() && name.parse::<IpAddr>().is_err() {
        return name.chars().filter(|c| !c.is_control()).collect();
    }
    if !l.peer_host.trim().is_empty() && l.peer_host.parse::<IpAddr>().is_err() {
        return l
            .peer_host
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .collect();
    }
    let names: Vec<&String> = aliases
        .iter()
        .filter(|a| {
            !a.contains('.') && a.parse::<IpAddr>().is_err() && !a.starts_with("ammonite-link-")
        })
        .collect();
    if let Some(first) = names.first() {
        // The managed list contains the lowercase name followed by the original case.
        return names
            .iter()
            .rev()
            .find(|n| n.eq_ignore_ascii_case(first))
            .unwrap_or(first)
            .to_string();
    }
    h.address.clone()
}

struct Ptyxis {
    root: gio::Settings,
    schema: gio::SettingsSchema,
    backend: Option<gio::SettingsBackend>,
}

impl Ptyxis {
    fn open(backend: Option<&gio::SettingsBackend>) -> Option<Self> {
        let source = gio::SettingsSchemaSource::default()?;
        let root_schema = source.lookup("org.gnome.Ptyxis", true)?;
        let schema = source.lookup("org.gnome.Ptyxis.Profile", true)?;
        if !root_schema.has_key("profile-uuids")
            || !["label", "custom-command", "use-custom-command"]
                .iter()
                .all(|k| schema.has_key(k))
        {
            return None;
        }
        let root = gio::Settings::new_full(&root_schema, backend, None);
        Some(Self {
            root,
            schema,
            backend: backend.cloned(),
        })
    }

    fn installed(backend: Option<&gio::SettingsBackend>) -> Option<Self> {
        if !PathBuf::from("/usr/bin/ptyxis").is_file() {
            return None;
        }
        Self::open(backend)
    }

    fn profile(&self, uuid: &str) -> gio::Settings {
        let path = format!("/org/gnome/Ptyxis/Profiles/{uuid}/");
        gio::Settings::new_full(&self.schema, self.backend.as_ref(), Some(&path))
    }

    fn list(&self) -> Vec<String> {
        self.root
            .value("profile-uuids")
            .get::<Vec<String>>()
            .unwrap_or_default()
    }

    fn set_list(&self, list: &[String]) -> Result<()> {
        self.root
            .set_value("profile-uuids", &list.to_vec().to_variant())
            .map_err(|e| format!("Cannot update Ptyxis profiles: {e}"))
    }
}

fn set_string(s: &gio::Settings, key: &str, value: &str) -> Result<bool> {
    if s.string(key).as_str() == value {
        return Ok(false);
    }
    s.set_string(key, value)
        .map_err(|e| format!("Cannot set Ptyxis {key}: {e}"))?;
    Ok(true)
}

fn waypipe_disabled_path(dir: &std::path::Path) -> PathBuf {
    dir.join("waypipe-disabled")
}

fn load(path: &std::path::Path) -> Result<PtyxisState> {
    let state: PtyxisState = match std::fs::read(path) {
        Ok(data) => serde_json::from_slice(&data)
            .map_err(|e| format!("Cannot read {}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PtyxisState::default(),
        Err(e) => return Err(format!("Cannot read {}: {e}", path.display())),
    };
    let mut seen = BTreeSet::new();
    for uuid in state.owned.values() {
        if !valid_uuid(uuid) || !seen.insert(uuid) {
            return Err("Invalid Chain Link Ptyxis profile ownership record.".into());
        }
    }
    Ok(state)
}

fn save(path: &std::path::Path, state: &PtyxisState) -> Result<()> {
    write_private(
        path,
        &serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?,
    )
}

fn reconcile(
    p: &Ptyxis,
    path: &std::path::Path,
    state: &mut PtyxisState,
    desired: &BTreeMap<String, Desired>,
) -> Result<()> {
    let empty = BTreeMap::new();
    let desired = if state.enabled { desired } else { &empty };

    let stale: Vec<(String, String)> = state
        .owned
        .iter()
        .filter(|(peer, _)| !desired.contains_key(*peer))
        .map(|(a, b)| (a.clone(), b.clone()))
        .collect();

    if !stale.is_empty() {
        let removed: BTreeSet<&str> = stale.iter().map(|(_, u)| u.as_str()).collect();
        let current = p.list();
        let next: Vec<String> = current
            .iter()
            .filter(|u| !removed.contains(u.as_str()))
            .cloned()
            .collect();
        if next != current {
            p.set_list(&next)?;
        }
        for (peer, uuid) in &stale {
            let profile = p.profile(uuid);
            for key in p.schema.list_keys() {
                if profile.user_value(key.as_str()).is_some() {
                    profile.reset(key.as_str());
                }
            }
            let mut updated = state.clone();
            updated.owned.remove(peer);
            save(path, &updated)?;
            *state = updated;
        }
    }

    let existing = p.list();
    // Let Ptyxis create its first local profile itself. Otherwise a remote
    // profile could become the fallback default on a fresh account.
    let owned: BTreeSet<String> = state.owned.values().cloned().collect();
    let has_user_profile = existing.iter().any(|u| !owned.contains(u));

    let mut additions = Vec::new();
    for (peer, d) in desired {
        let (uuid, created) = match state.owned.get(peer) {
            Some(u) => (u.clone(), false),
            None => {
                if !has_user_profile {
                    continue;
                }
                let uuid = loop {
                    let u = crypto::hex(&crypto::random::<16>());
                    if !existing.contains(&u) && !state.owned.values().any(|x| x == &u) {
                        break u;
                    }
                };
                // Record ownership before writing anything to Ptyxis.
                let mut updated = state.clone();
                updated.owned.insert(peer.clone(), uuid.clone());
                save(path, &updated)?;
                *state = updated;
                (uuid, true)
            }
        };
        let profile = p.profile(&uuid);
        if created {
            // Give a new remote profile the user's current appearance, without
            // modifying the default profile or any other user profile.
            let default = p
                .root
                .settings_schema()
                .filter(|s| s.has_key("default-profile-uuid"))
                .map(|_| p.root.string("default-profile-uuid").to_string())
                .unwrap_or_default();
            if valid_uuid(&default) && existing.contains(&default) {
                let source = p.profile(&default);
                for key in [
                    "palette",
                    "opacity",
                    "bold-is-bright",
                    "custom-links",
                    "scrollback-lines",
                    "limit-scrollback",
                ] {
                    if p.schema.has_key(key) {
                        if let Some(v) = source.user_value(key) {
                            profile
                                .set_value(key, &v)
                                .map_err(|e| format!("Cannot set Ptyxis {key}: {e}"))?;
                        }
                    }
                }
            }
        }
        set_string(&profile, "label", &d.label)?;
        set_string(&profile, "custom-command", &d.command)?;
        if !profile.boolean("use-custom-command") && created {
            profile
                .set_boolean("use-custom-command", true)
                .map_err(|e| format!("Cannot set Ptyxis use-custom-command: {e}"))?;
        } else if !profile.boolean("use-custom-command")
            && profile.user_value("use-custom-command").is_none()
        {
            profile
                .set_boolean("use-custom-command", true)
                .map_err(|e| format!("Cannot set Ptyxis use-custom-command: {e}"))?;
        }
        if !existing.contains(&uuid) {
            additions.push(uuid);
        }
    }

    if !additions.is_empty() {
        gio::Settings::sync();
        // Read again just before appending to retain profiles added meanwhile.
        let mut current = p.list();
        for uuid in additions {
            if !current.contains(&uuid) {
                current.push(uuid);
            }
        }
        p.set_list(&current)?;
    }
    gio::Settings::sync();
    Ok(())
}

impl Manager {
    fn ptyxis_path(&self) -> PathBuf {
        self.cfg.data.join("ptyxis-profiles.json")
    }

    fn desired_ptyxis_profiles(&self) -> Result<BTreeMap<String, Desired>> {
        let dir = self.cfg.store.dir();
        let config = match std::fs::read_to_string(dir.join("config")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("Cannot read SSH config: {e}")),
        };
        let mut out = BTreeMap::new();
        for h in self.cfg.store.saved_hosts()? {
            let Some(l) = h.link.as_ref() else { continue };
            let aliases = managed_aliases(&config, &l.peer_id);
            let Ok(cert) = ammonite_ssh_config::ca::user_cert_path(dir, &l.peer_id) else {
                continue;
            };
            if aliases.is_empty() || !cert.is_file() || h.validate().is_err() {
                continue;
            }
            let label = machine_label(&h, l, &aliases);
            let stable = format!("ammonite-link-{}", l.peer_id);
            // The dedicated Link alias is least likely to be overridden by an
            // earlier SSH config block.
            let alias = aliases
                .iter()
                .find(|a| **a == stable)
                .or_else(|| aliases.iter().find(|a| a.eq_ignore_ascii_case(&label)))
                .unwrap_or(&aliases[0]);
            // Use the absolute adapter so Terminal gets forwarding, the private
            // session bus and the remote fallback even before PATH is refreshed.
            let command = if waypipe_disabled_path(&self.cfg.data)
                .symlink_metadata()
                .is_err()
            {
                format!("waypipe --no-gpu --ssh-bin /usr/lib/ammonite-link/waypipe-session ssh {alias}")
            } else {
                format!("ssh {alias}")
            };
            out.entry(l.peer_id.clone()).or_insert(Desired {
                label: format!("🔗 {label}"),
                command,
            });
        }
        Ok(out)
    }

    fn sync_ptyxis_with(&self, state: &mut PtyxisState, p: Option<Ptyxis>) -> Result<()> {
        let Some(p) = p else { return Ok(()) };
        let desired = if state.enabled {
            self.desired_ptyxis_profiles()?
        } else {
            BTreeMap::new()
        };
        if desired.is_empty() && state.owned.is_empty() {
            return Ok(());
        }
        reconcile(&p, &self.ptyxis_path(), state, &desired)
    }

    pub(super) fn ptyxis_setting(self: &Arc<Self>, on: Option<bool>) -> Result<Value> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.ptyxis_path();
        let mut state = load(&path)?;
        if let Some(on) = on {
            state.enabled = on;
            save(&path, &state)?;
        }
        if on.is_some() && self.cfg_ptyxis_allowed() {
            self.sync_ptyxis_with(&mut state, Ptyxis::installed(None))?;
        }
        Ok(json!({
            "enabled": state.enabled,
            "profiles": state.owned.len(),
        }))
    }

    pub(super) fn waypipe_setting(self: &Arc<Self>, on: Option<bool>) -> Result<Value> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = waypipe_disabled_path(&self.cfg.data);
        match on {
            Some(false) => {
                crate::fsutil::private_dir(&self.cfg.data)?;
                write_private(&path, b"disabled\n")?;
            }
            Some(true) => match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Cannot enable Wayland forwarding: {e}")),
            },
            None => {}
        }
        if on.is_some() && self.cfg_ptyxis_allowed() {
            let mut state = load(&self.ptyxis_path())?;
            self.sync_ptyxis_with(&mut state, Ptyxis::installed(None))?;
        }
        Ok(json!({ "enabled": path.symlink_metadata().is_err() }))
    }

    fn cfg_ptyxis_allowed(&self) -> bool {
        self.ptyxis_started.load(Ordering::SeqCst)
    }

    /// Start only in the running user daemon, never in unit tests.
    pub fn start_ptyxis(self: &Arc<Self>) {
        // SAFETY: getuid has no preconditions.
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        if self.ptyxis_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        std::thread::spawn(move || {
            let mut last_error = String::new();
            loop {
                let Some(m) = weak.upgrade() else { return };
                let result = {
                    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    (|| {
                        let Some(p) = Ptyxis::installed(None) else {
                            return Ok(());
                        };
                        let mut state = load(&m.ptyxis_path())?;
                        m.sync_ptyxis_with(&mut state, Some(p))
                    })()
                };
                match result {
                    Ok(()) => last_error.clear(),
                    Err(e) => {
                        if e != last_error {
                            eprintln!("WARN: Cannot synchronize Ptyxis profiles: {e}");
                            last_error = e;
                        }
                    }
                }
                drop(m);
                std::thread::sleep(Duration::from_secs(3));
            }
        });
    }
}

#[cfg(test)]
impl Manager {
    pub(super) fn assert_ptyxis_pairing_lifecycle(self: &Arc<Self>, host: &str, peer: &str) {
        assert_eq!(std::env::var("GSETTINGS_BACKEND").as_deref(), Ok("memory"));
        let backend = gio::memory_settings_backend_new();
        let p = Ptyxis::open(Some(&backend)).unwrap();
        p.set_list(&["user1".to_string()]).unwrap();
        p.root.set_string("default-profile-uuid", "user1").unwrap();
        let path = self.ptyxis_path();
        let mut state = load(&path).unwrap();

        self.sync_ptyxis_with(&mut state, Ptyxis::open(Some(&backend)))
            .unwrap();
        let uuid = state.owned[peer].clone();
        assert_eq!(p.list(), vec!["user1".to_string(), uuid.clone()]);
        assert_eq!(p.profile(&uuid).string("label").as_str(), "🔗 Thumper");
        assert_eq!(
            p.profile(&uuid).string("custom-command").as_str(),
            format!(
                "waypipe --no-gpu --ssh-bin /usr/lib/ammonite-link/waypipe-session ssh ammonite-link-{peer}"
            )
        );

        assert_eq!(
            self.waypipe_setting(None).unwrap(),
            json!({"enabled": true})
        );
        assert_eq!(
            self.waypipe_setting(Some(false)).unwrap(),
            json!({"enabled": false})
        );
        assert_eq!(
            self.desired_ptyxis_profiles().unwrap()[peer].command,
            format!("ssh ammonite-link-{peer}")
        );
        self.sync_ptyxis_with(&mut state, Ptyxis::open(Some(&backend)))
            .unwrap();
        assert_eq!(
            p.profile(&uuid).string("custom-command").as_str(),
            format!("ssh ammonite-link-{peer}")
        );
        assert_eq!(
            self.waypipe_setting(Some(true)).unwrap(),
            json!({"enabled": true})
        );
        self.sync_ptyxis_with(&mut state, Ptyxis::open(Some(&backend)))
            .unwrap();
        assert_eq!(
            p.profile(&uuid).string("custom-command").as_str(),
            format!(
                "waypipe --no-gpu --ssh-bin /usr/lib/ammonite-link/waypipe-session ssh ammonite-link-{peer}"
            )
        );

        // Removing the saved host removes only its managed profile.
        let hosts = self.cfg.store.saved_hosts().unwrap();
        assert!(hosts.iter().any(|h| h.stable_id() == host));
        let saved = std::fs::read(
            self.cfg
                .store
                .dir()
                .join(ammonite_ssh_config::hosts::HOSTS_FILE),
        )
        .unwrap();
        let host_file = self
            .cfg
            .store
            .dir()
            .join(ammonite_ssh_config::hosts::HOSTS_FILE);
        std::fs::write(&host_file, b"[]").unwrap();
        self.sync_ptyxis_with(&mut state, Ptyxis::open(Some(&backend)))
            .unwrap();
        assert_eq!(p.list(), vec!["user1".to_string()]);
        std::fs::write(&host_file, saved).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptyxis_profiles_preserve_user_profiles() {
        assert_eq!(
            std::env::var("GSETTINGS_BACKEND").as_deref(),
            Ok("memory"),
            "run this test inside sandbox-gui with an isolated GSettings backend"
        );
        let backend = gio::memory_settings_backend_new();
        let p = Ptyxis::open(Some(&backend)).expect("Ptyxis schemas are required for this test");
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("ptyxis-profiles.json");
        let mut state = load(&path).unwrap();
        assert!(state.enabled);

        let user1 = p.profile("user1");
        let user2 = p.profile("user2");
        user1.set_string("label", "1").unwrap();
        p.profile("user3")
            .set_string("label", "🔗 Thumper")
            .unwrap();
        user2.set_string("label", "2").unwrap();
        user2.set_string("palette", "UNIX Solaris").unwrap();
        p.root.set_string("default-profile-uuid", "user2").unwrap();

        let mut desired = BTreeMap::new();
        desired.insert(
            "peer-a".into(),
            Desired {
                label: "🔗 Thumper".into(),
                command: "ssh ammonite-link-peer-a".into(),
            },
        );
        desired.insert(
            "peer-b".into(),
            Desired {
                label: "🔗 Tower".into(),
                command: "ssh ammonite-link-peer-b".into(),
            },
        );

        // Wait for Ptyxis to initialize a local profile on a fresh account.
        reconcile(&p, &path, &mut state, &desired).unwrap();
        assert!(p.list().is_empty());

        p.set_list(&["user1".into(), "user2".into()]).unwrap();
        reconcile(&p, &path, &mut state, &desired).unwrap();
        let a = state.owned["peer-a"].clone();
        let b = state.owned["peer-b"].clone();
        assert_eq!(
            p.list(),
            vec!["user1".to_string(), "user2".into(), a.clone(), b.clone()]
        );
        assert_eq!(p.profile(&a).string("label").as_str(), "🔗 Thumper");
        assert_eq!(
            p.profile(&a).string("custom-command").as_str(),
            "ssh ammonite-link-peer-a"
        );
        assert!(p.profile(&a).boolean("use-custom-command"));
        assert_eq!(p.profile(&a).string("palette").as_str(), "UNIX Solaris");

        // The user reorders profiles and adds another one.
        let reordered = vec![
            "user2".to_string(),
            a.clone(),
            "user1".into(),
            b.clone(),
            "user3".into(),
        ];
        p.set_list(&reordered).unwrap();
        state = load(&path).unwrap();

        desired.get_mut("peer-b").unwrap().label = "🔗 Tower5810".into();
        desired.remove("peer-a");
        reconcile(&p, &path, &mut state, &desired).unwrap();
        assert_eq!(
            p.list(),
            vec![
                "user2".to_string(),
                "user1".into(),
                b.clone(),
                "user3".into()
            ]
        );
        assert_eq!(p.profile(&b).string("label").as_str(), "🔗 Tower5810");
        assert!(p.profile(&a).user_value("label").is_none());

        let before = p.list();
        reconcile(&p, &path, &mut state, &desired).unwrap();
        assert_eq!(p.list(), before);

        state.enabled = false;
        save(&path, &state).unwrap();
        reconcile(&p, &path, &mut state, &desired).unwrap();
        assert_eq!(
            p.list(),
            vec!["user2".to_string(), "user1".into(), "user3".into()]
        );
        assert!(!load(&path).unwrap().enabled);
        assert!(state.owned.is_empty());

        state.enabled = true;
        reconcile(&p, &path, &mut state, &desired).unwrap();
        assert_eq!(p.list().len(), 4);
        desired.clear();
        reconcile(&p, &path, &mut state, &desired).unwrap();
        assert_eq!(
            p.list(),
            vec!["user2".to_string(), "user1".into(), "user3".into()]
        );

        assert_eq!(user1.string("label").as_str(), "1");
        assert_eq!(p.profile("user3").string("label").as_str(), "🔗 Thumper");
        assert_eq!(user2.string("label").as_str(), "2");
        assert_eq!(user2.string("palette").as_str(), "UNIX Solaris");
        assert!(!user2.boolean("use-custom-command"));
        assert_eq!(p.root.string("default-profile-uuid").as_str(), "user2");

        std::fs::write(&path, b"broken").unwrap();
        assert!(load(&path).is_err());

        let config = [
            "# BEGIN ammonite-link abc",
            "Host thumper Thumper ammonite-link-abc",
            "# END ammonite-link abc",
        ]
        .join("\n");
        assert_eq!(
            managed_aliases(&config, "abc"),
            ["thumper", "Thumper", "ammonite-link-abc"]
        );
        assert!(!safe_alias("-oProxyCommand=x"));
        assert!(!safe_alias("host;id"));
    }
}
