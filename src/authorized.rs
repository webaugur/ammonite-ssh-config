use crate::public_key::{self, PublicKey};
use crate::store::{exists, read_regular, Store};
use crate::Result;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedEntry {
    /// Index of the line in authorized_keys.
    pub line: usize,
    pub raw: Vec<u8>,
    pub key: PublicKey,
}

impl Store {
    pub fn authorized_path(&self) -> PathBuf {
        self.dir().join("authorized_keys")
    }

    pub(crate) fn read_authorized_raw(&self) -> Result<Vec<u8>> {
        let p = self.authorized_path();
        if !exists(&p) {
            return Ok(Vec::new());
        }
        Ok(read_regular(&p)?.to_vec())
    }

    pub fn authorized(&self) -> Result<Vec<AuthorizedEntry>> {
        Ok(parse(&self.read_authorized_raw()?))
    }

    pub fn is_authorized(&self, public: &str) -> Result<bool> {
        let k = public_key::parse_single(public, false)?;
        Ok(self.authorized()?.iter().any(|e| e.key.same_key(&k)))
    }

    fn write_authorized(&self, before: &[u8], after: &[u8]) -> Result<()> {
        let p = self.authorized_path();
        let t = self.temp_file(after, 0o600)?;
        if self.read_authorized_raw()? != before {
            return Err("authorized_keys changed on disk. Refresh the list and try again.".into());
        }
        t.persist(&p)
            .map_err(|e| format!("Cannot save {}: {}", p.display(), e.error))?;
        self.sync_dir();
        Ok(())
    }

    pub fn add_authorized(&self, text: &str) -> Result<()> {
        let key = public_key::parse_single(text, true)?;
        let _lock = self.lock()?;
        let before = self.read_authorized_raw()?;
        if parse(&before).iter().any(|e| e.key.same_key(&key)) {
            return Err("This key is already authorized.".into());
        }
        let mut after = before.clone();
        if !after.is_empty() && !after.ends_with(b"\n") {
            after.push(b'\n');
        }
        after.extend_from_slice(text.trim().as_bytes());
        after.push(b'\n');
        self.write_authorized(&before, &after)
    }

    pub fn remove_authorized(&self, entry: &AuthorizedEntry, confirmed: bool) -> Result<()> {
        if !confirmed {
            return Err("Removing an authorized key requires confirmation.".into());
        }
        let _lock = self.lock()?;
        let before = self.read_authorized_raw()?;
        let lines: Vec<&[u8]> = before.split_inclusive(|b| *b == b'\n').collect();
        if lines.get(entry.line).copied() != Some(entry.raw.as_slice()) {
            return Err("authorized_keys changed on disk. Refresh the list and try again.".into());
        }
        let mut after = Vec::with_capacity(before.len());
        for (i, line) in lines.iter().enumerate() {
            if i != entry.line {
                after.extend_from_slice(line);
            }
        }
        self.write_authorized(&before, &after)
    }

    /// Replace or remove the one authorized_keys line that pairing created for
    /// a peer. Lines that pairing did not create are never touched.
    pub fn set_link_key(&self, peer: &str, public: &str, line: Option<&str>) -> Result<()> {
        if !crate::link::valid_id(peer) {
            return Err("Invalid peer id.".into());
        }
        let key = public_key::parse_single(public, false)?;
        let tag = format!("ammonite-link:{peer}");
        let _lock = self.lock()?;
        let before = self.read_authorized_raw()?;
        let mut after = Vec::with_capacity(before.len() + 200);
        for raw in before.split_inclusive(|b| *b == b'\n') {
            let parsed = std::str::from_utf8(raw).ok().and_then(|s| public_key::parse_line(s, true));
            match parsed {
                Some(k) if k.same_key(&key) => {
                    if k.comment != tag {
                        if line.is_some() {
                            return Err("This key is already authorized.".into());
                        }
                        after.extend_from_slice(raw);
                    }
                }
                _ => after.extend_from_slice(raw),
            }
        }
        if let Some(l) = line {
            let k = public_key::parse_single(l, true)?;
            if !k.same_key(&key) || k.comment != tag {
                return Err("Mismatched pairing key.".into());
            }
            if !after.is_empty() && !after.ends_with(b"\n") {
                after.push(b'\n');
            }
            after.extend_from_slice(l.trim().as_bytes());
            after.push(b'\n');
        }
        if after == before {
            return Ok(());
        }
        self.write_authorized(&before, &after)
    }

    pub(crate) fn swap_authorized_locked(&self, old: &PublicKey, new: &PublicKey) -> Result<bool> {
        let before = self.read_authorized_raw()?;
        let mut after = Vec::with_capacity(before.len());
        let mut changed = false;
        for line in before.split_inclusive(|b| *b == b'\n') {
            let parsed = std::str::from_utf8(line)
                .ok()
                .and_then(|s| public_key::parse_line(s, true));
            match parsed {
                Some(k) if k.same_key(old) => {
                    after.extend_from_slice(&line[..k.start]);
                    after.extend_from_slice(format!("{} {}", new.key_type, new.data).as_bytes());
                    after.extend_from_slice(&line[k.end..]);
                    changed = true;
                }
                _ => after.extend_from_slice(line),
            }
        }
        if changed {
            self.write_authorized(&before, &after)?;
        }
        Ok(changed)
    }
}

fn parse(data: &[u8]) -> Vec<AuthorizedEntry> {
    data.split_inclusive(|b| *b == b'\n')
        .enumerate()
        .filter_map(|(line, raw)| {
            let s = std::str::from_utf8(raw).ok()?;
            let key = public_key::parse_line(s, true)?;
            Some(AuthorizedEntry {
                line,
                raw: raw.to_vec(),
                key,
            })
        })
        .collect()
}
