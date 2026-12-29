use crate::Result;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub fn data_dir() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        Some(p) if p.is_absolute() => p,
        _ => PathBuf::from(
            std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .ok_or("HOME is not set.")?,
        )
        .join(".local/share"),
    };
    Ok(base.join("ammonite-link"))
}

pub fn private_dir(dir: &Path) -> Result<()> {
    let e = |e: std::io::Error| format!("{}: {e}", dir.display());
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(e)?;
    if !fs::symlink_metadata(dir).map_err(e)?.is_dir() {
        return Err(format!("{} is not a directory.", dir.display()));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(e)
}

/// Atomically replace a file with mode 0600.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let e = |e: std::io::Error| format!("{}: {e}", path.display());
    let dir = path.parent().ok_or("No parent directory.")?;
    let mut t = tempfile::Builder::new()
        .prefix(".tmp-")
        .permissions(fs::Permissions::from_mode(0o600))
        .tempfile_in(dir)
        .map_err(e)?;
    t.write_all(data).map_err(e)?;
    t.as_file().sync_all().map_err(e)?;
    t.persist(path).map_err(|x| e(x.error))?;
    Ok(())
}
