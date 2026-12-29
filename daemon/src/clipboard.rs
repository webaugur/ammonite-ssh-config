//! Local clipboard history in private files.
use crate::fsutil::{private_dir, write_private};
use crate::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const MAX_TEXT: usize = 1024 * 1024;
pub const MAX_IMAGE: usize = 10 * 1024 * 1024;
pub const TEXT: &str = "text/plain;charset=utf-8";

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_entries: usize,
    pub max_bytes: u64,
    pub max_age_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 200,
            max_bytes: 100 * 1024 * 1024,
            max_age_secs: 30 * 86400,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub mime: String,
    pub size: u64,
    pub time: u64,
    pub pinned: bool,
    pub preview: String,
    #[serde(default)]
    pub path: String,
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    paused: bool,
    entries: Vec<Entry>,
}

#[derive(Debug, PartialEq)]
pub enum Added {
    Stored(String),
    Skipped(&'static str),
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Hints that password managers attach to copied secrets.
pub fn is_sensitive(offered: &[String]) -> bool {
    const HINTS: [&str; 8] = [
        "x-kde-passwordmanagerhint",
        "application/x-nspasteboard-concealed-type",
        "org.nspasteboard.concealedtype",
        "org.nspasteboard.transienttype",
        "application/x-keepassxc",
        "excludeclipboardcontentfrommonitorprocessing",
        "clipboard viewer ignore",
        "application/x-password",
    ];
    offered.iter().any(|m| {
        let m = m.to_ascii_lowercase();
        HINTS
            .iter()
            .any(|h| m == *h || m.starts_with(&format!("{h};")))
            || m.contains("passwordmanager")
            || m.contains("concealed")
    })
}

fn extension(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        _ => "txt",
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

pub struct History {
    dir: PathBuf,
    limits: Limits,
    index: Index,
}

impl History {
    pub fn open(dir: &Path, limits: Limits) -> Result<Self> {
        private_dir(dir)?;
        let file = dir.join("index.json");
        let index = match fs::read(&file) {
            Ok(d) => match serde_json::from_slice::<Index>(&d) {
                Ok(i) => i,
                Err(_) => {
                    // Keep the damaged index and start empty rather than fail to start.
                    fs::rename(&file, dir.join("index.json.damaged")).map_err(|e| e.to_string())?;
                    Index::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Index::default(),
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        let mut h = Self {
            dir: dir.into(),
            limits,
            index,
        };
        let d = h.dir.clone();
        h.index.entries.retain(|e| valid_id(&e.id));
        for e in &mut h.index.entries {
            e.path = d
                .join(format!("{}.{}", e.id, extension(&e.mime)))
                .to_string_lossy()
                .into();
        }
        h.index.entries.retain(|e| Path::new(&e.path).is_file());
        h.prune(now())?;
        Ok(h)
    }

    fn save(&self) -> Result<()> {
        let d = serde_json::to_vec(&self.index).map_err(|e| e.to_string())?;
        write_private(&self.dir.join("index.json"), &d)
    }

    fn drop_where(&mut self, mut gone: impl FnMut(&Entry) -> bool) -> usize {
        let before = self.index.entries.len();
        self.index.entries.retain(|e| {
            if gone(e) {
                let _ = fs::remove_file(&e.path);
                false
            } else {
                true
            }
        });
        before - self.index.entries.len()
    }

    fn enforce(&mut self, now: u64) -> usize {
        let l = self.limits.clone();
        let (mut n, mut bytes) = (0usize, 0u64);
        self.drop_where(|e| {
            if e.pinned {
                return false;
            }
            n += 1;
            bytes += e.size;
            n > l.max_entries || bytes > l.max_bytes || now.saturating_sub(e.time) > l.max_age_secs
        })
    }

    pub fn prune(&mut self, now: u64) -> Result<bool> {
        if self.enforce(now) > 0 {
            self.save()?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn add(&mut self, mime: &str, data: &[u8], offered: &[String], now: u64) -> Result<Added> {
        if self.index.paused {
            return Ok(Added::Skipped("paused"));
        }
        if is_sensitive(offered) {
            return Ok(Added::Skipped("sensitive"));
        }
        let base = mime
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let (mime, preview) = match base.as_str() {
            "text/plain" | "utf8_string" => {
                if data.len() > MAX_TEXT {
                    return Ok(Added::Skipped("too large"));
                }
                let Ok(t) = std::str::from_utf8(data) else {
                    return Ok(Added::Skipped("invalid"));
                };
                if t.trim().is_empty() {
                    return Ok(Added::Skipped("empty"));
                }
                let p: String = t
                    .split_whitespace()
                    .flat_map(|w| w.chars().chain([' ']))
                    .filter(|c| !c.is_control())
                    .take(160)
                    .collect();
                (TEXT, p.trim_end().to_string())
            }
            "image/png" | "image/jpeg" => {
                if data.len() > MAX_IMAGE {
                    return Ok(Added::Skipped("too large"));
                }
                let (m, label, ok) = if base == "image/png" {
                    (
                        "image/png",
                        "PNG image",
                        data.starts_with(b"\x89PNG\r\n\x1a\n"),
                    )
                } else {
                    (
                        "image/jpeg",
                        "JPEG image",
                        data.starts_with(&[0xff, 0xd8, 0xff]),
                    )
                };
                if !ok {
                    return Ok(Added::Skipped("invalid"));
                }
                (m, format!("{label} ({} KiB)", data.len().div_ceil(1024)))
            }
            _ => return Ok(Added::Skipped("unsupported")),
        };
        let mut hash = Sha256::new();
        hash.update(mime.as_bytes());
        hash.update([0]);
        hash.update(data);
        let id: String = hash.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let entry = match self.index.entries.iter().position(|e| e.id == id) {
            Some(i) => Entry {
                time: now,
                ..self.index.entries.remove(i)
            },
            None => {
                let path = self.dir.join(format!("{id}.{}", extension(mime)));
                write_private(&path, data)?;
                Entry {
                    id: id.clone(),
                    mime: mime.into(),
                    size: data.len() as u64,
                    time: now,
                    pinned: false,
                    preview,
                    path: path.to_string_lossy().into(),
                }
            }
        };
        self.index.entries.insert(0, entry);
        self.enforce(now);
        self.save()?;
        Ok(Added::Stored(id))
    }

    /// Pinned entries first, then newest first.
    pub fn list(&self, query: &str, limit: usize) -> Vec<Entry> {
        let terms: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        let all = &self.index.entries;
        all.iter()
            .filter(|e| e.pinned)
            .chain(all.iter().filter(|e| !e.pinned))
            .filter(|e| {
                if terms.is_empty() {
                    return true;
                }
                let mut hay = e.preview.to_lowercase();
                if terms.iter().all(|t| hay.contains(t.as_str())) {
                    return true;
                }
                if e.mime == TEXT && e.size > e.preview.len() as u64 {
                    if let Ok(d) = fs::read(&e.path) {
                        hay = String::from_utf8_lossy(&d).to_lowercase();
                    }
                }
                terms.iter().all(|t| hay.contains(t.as_str()))
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn get(&self, id: &str) -> Result<(String, Vec<u8>)> {
        let e = self
            .index
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or("No such clipboard entry.")?;
        Ok((
            e.mime.clone(),
            fs::read(&e.path).map_err(|e| e.to_string())?,
        ))
    }

    pub fn set_pinned(&mut self, id: &str, pinned: bool) -> Result<()> {
        let e = self
            .index
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or("No such clipboard entry.")?;
        e.pinned = pinned;
        if !pinned {
            // Give an unpinned old entry a fresh lifetime instead of dropping it at once.
            e.time = e.time.max(now());
        }
        self.enforce(now());
        self.save()
    }

    pub fn delete(&mut self, id: &str) -> Result<()> {
        if self.drop_where(|e| e.id == id) == 0 {
            return Err("No such clipboard entry.".into());
        }
        self.save()
    }

    /// Removes everything that is not pinned.
    pub fn clear(&mut self) -> Result<()> {
        self.drop_where(|e| !e.pinned);
        self.save()
    }

    pub fn paused(&self) -> bool {
        self.index.paused
    }

    pub fn set_paused(&mut self, p: bool) -> Result<()> {
        self.index.paused = p;
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn open() -> (tempfile::TempDir, History) {
        let t = tempfile::tempdir().unwrap();
        let h = History::open(&t.path().join("c"), Limits::default()).unwrap();
        (t, h)
    }
    fn add(h: &mut History, s: &str) -> String {
        match h.add("text/plain", s.as_bytes(), &[], now()).unwrap() {
            Added::Stored(id) => id,
            o => panic!("{o:?}"),
        }
    }
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

    #[test]
    fn stores_privately_and_reloads() {
        let (_t, mut h) = open();
        let a = add(&mut h, "one\ntwo");
        let Added::Stored(b) = h.add("image/png", PNG, &[], now()).unwrap() else {
            panic!()
        };
        assert_eq!(add(&mut h, "one\ntwo"), a);
        let l = h.list("", 10);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].preview, "one two");
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&h.dir), 0o700);
        assert_eq!(mode(&h.dir.join("index.json")), 0o600);
        assert_eq!(mode(Path::new(&l[1].path)), 0o600);
        let h2 = History::open(&h.dir, Limits::default()).unwrap();
        assert_eq!(h2.get(&b).unwrap(), ("image/png".to_string(), PNG.to_vec()));
    }

    #[test]
    fn skips() {
        let (_t, mut h) = open();
        let hint = vec![
            "text/plain".to_string(),
            "x-kde-passwordManagerHint".to_string(),
        ];
        assert_eq!(
            h.add("text/plain", b"pw", &hint, now()).unwrap(),
            Added::Skipped("sensitive")
        );
        assert_eq!(
            h.add("text/plain", b"  ", &[], now()).unwrap(),
            Added::Skipped("empty")
        );
        assert_eq!(
            h.add("image/png", b"nope", &[], now()).unwrap(),
            Added::Skipped("invalid")
        );
        assert_eq!(
            h.add("text/html", b"x", &[], now()).unwrap(),
            Added::Skipped("unsupported")
        );
        assert_eq!(
            h.add("text/plain", &vec![b'a'; MAX_TEXT + 1], &[], now())
                .unwrap(),
            Added::Skipped("too large")
        );
        h.set_paused(true).unwrap();
        assert_eq!(
            h.add("text/plain", b"x", &[], now()).unwrap(),
            Added::Skipped("paused")
        );
        assert!(h.list("", 10).is_empty());
    }

    #[test]
    fn limits_spare_pins() {
        let (_t, mut h) = open();
        h.limits.max_entries = 2;
        let a = add(&mut h, "a");
        h.set_pinned(&a, true).unwrap();
        let b = add(&mut h, "b");
        add(&mut h, "c");
        add(&mut h, "d");
        assert!(h.get(&b).is_err());
        assert_eq!(h.list("", 10).len(), 3);
        assert_eq!(h.list("", 10)[0].id, a);
        h.limits.max_bytes = 1;
        add(&mut h, "e");
        assert_eq!(h.list("", 10).len(), 2);
        assert!(h.prune(now() + 31 * 86400).unwrap());
        assert_eq!(h.list("", 10).len(), 1);
    }

    #[test]
    fn search_delete_clear() {
        let (_t, mut h) = open();
        let a = add(&mut h, &format!("{} Needle", "x".repeat(300)));
        let b = add(&mut h, "other");
        assert_eq!(h.list("needle", 10)[0].id, a);
        h.set_pinned(&a, true).unwrap();
        add(&mut h, "third");
        h.delete(&b).unwrap();
        assert!(h.delete(&b).is_err());
        h.clear().unwrap();
        assert_eq!(h.list("", 10).len(), 1);
    }
}
