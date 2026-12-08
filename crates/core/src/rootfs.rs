//! Filesystem access relative to an alternate root (`--root`).
//!
//! Every host file read by the modules goes through these helpers. Without a
//! root they are plain `std::fs` calls. With a root, an absolute path such as
//! `/etc/ssh/sshd_config` is read from `<root>/etc/ssh/sshd_config`, which
//! audits an offline image, a mounted disk or a test fixture tree.
//!
//! Paths already under the root (e.g. returned by [`read_dir`]) are kept as
//! is, so they can be passed back to these helpers. Relative paths are never
//! rerooted.
//!
//! Commands (`sshd -T`, `sysctl -a`, `systemctl`...) inspect the running host
//! and not the root: [`live`] tells the modules they must not run them.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Set the alternate root directory. Only the first call is kept.
pub fn set_root(root: PathBuf) {
    let _ = ROOT.set(root);
}

/// The alternate root, `None` when auditing the running host.
pub fn root() -> Option<&'static Path> {
    ROOT.get().map(PathBuf::as_path)
}

/// Resolve `path` against `root`, see [`resolve`].
pub fn resolve_in(root: Option<&Path>, path: &Path) -> PathBuf {
    match root {
        Some(root) if path.is_absolute() && !path.starts_with(root) => {
            root.join(path.strip_prefix("/").unwrap_or(path))
        }
        _ => path.to_path_buf(),
    }
}

/// Resolve `path` against the alternate root, if any.
pub fn resolve<P: AsRef<Path>>(path: P) -> PathBuf {
    resolve_in(root(), path.as_ref())
}

/// Error message of the checks relying on the running host.
pub const NOT_LIVE: &str = "requires the running host, not available with --root";

/// Whether the running host is audited. Commands and live kernel state are
/// only available then.
pub fn is_live() -> bool {
    root().is_none()
}

/// `Ok` when the running host is audited, otherwise an error explaining that
/// the data source is not available with `--root`.
pub fn live() -> Result<(), String> {
    if is_live() {
        Ok(())
    } else {
        Err(NOT_LIVE.to_string())
    }
}

/// [`Path`] methods resolved against the alternate root.
pub trait Rooted {
    /// This path under the alternate root.
    fn rooted(&self) -> PathBuf;
}

impl<P: AsRef<Path> + ?Sized> Rooted for P {
    fn rooted(&self) -> PathBuf {
        resolve(self.as_ref())
    }
}

pub fn read_to_string<P: AsRef<Path>>(path: P) -> io::Result<String> {
    fs::read_to_string(resolve(path))
}

pub fn read<P: AsRef<Path>>(path: P) -> io::Result<Vec<u8>> {
    fs::read(resolve(path))
}

/// Strip the alternate root from a resolved path: `<root>/etc/foo` becomes
/// `/etc/foo`, so paths found under the root read like host paths.
pub fn unresolve_in(root: Option<&Path>, path: &Path) -> PathBuf {
    match root.and_then(|root| path.strip_prefix(root).ok()) {
        Some(rel) => Path::new("/").join(rel),
        None => path.to_path_buf(),
    }
}

/// A directory entry whose [`path`](DirEntry::path) is relative to the
/// alternate root, like the path given to [`read_dir`].
pub struct DirEntry(fs::DirEntry);

impl DirEntry {
    /// Path of the entry as seen from the audited system.
    pub fn path(&self) -> PathBuf {
        unresolve_in(root(), &self.0.path())
    }

    pub fn file_name(&self) -> std::ffi::OsString {
        self.0.file_name()
    }

    pub fn file_type(&self) -> io::Result<fs::FileType> {
        self.0.file_type()
    }

    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        self.0.metadata()
    }
}

/// Iterator of [`read_dir`].
pub struct ReadDir(fs::ReadDir);

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|entry| entry.map(DirEntry))
    }
}

/// List a directory, entry paths stay relative to the alternate root.
pub fn read_dir<P: AsRef<Path>>(path: P) -> io::Result<ReadDir> {
    fs::read_dir(resolve(path)).map(ReadDir)
}

pub fn metadata<P: AsRef<Path>>(path: P) -> io::Result<fs::Metadata> {
    fs::metadata(resolve(path))
}

pub fn symlink_metadata<P: AsRef<Path>>(path: P) -> io::Result<fs::Metadata> {
    fs::symlink_metadata(resolve(path))
}

pub fn read_link<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
    fs::read_link(resolve(path))
}

pub fn canonicalize<P: AsRef<Path>>(path: P) -> io::Result<PathBuf> {
    fs::canonicalize(resolve(path))
}

pub fn open<P: AsRef<Path>>(path: P) -> io::Result<fs::File> {
    fs::File::open(resolve(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_in() {
        let root = Path::new("/tmp/fixture");
        assert_eq!(
            resolve_in(None, Path::new("/etc/passwd")),
            Path::new("/etc/passwd")
        );
        assert_eq!(
            resolve_in(Some(root), Path::new("/etc/passwd")),
            Path::new("/tmp/fixture/etc/passwd")
        );
        // already under the root, e.g. returned by read_dir
        assert_eq!(
            resolve_in(Some(root), Path::new("/tmp/fixture/etc/passwd")),
            Path::new("/tmp/fixture/etc/passwd")
        );
        assert_eq!(
            resolve_in(Some(root), Path::new("etc/passwd")),
            Path::new("etc/passwd")
        );
        assert_eq!(
            resolve_in(Some(root), Path::new("/")),
            Path::new("/tmp/fixture")
        );
    }
}
