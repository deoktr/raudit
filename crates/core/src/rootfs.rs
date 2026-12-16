//! Path helpers of the alternate root (`--root`), see [`Ctx`](crate::context::Ctx)
//! for the filesystem access itself.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Error message of the checks relying on the running host.
pub const NOT_LIVE: &str = "requires the running host, not available with --root";

/// Resolve `path` against `root`: an absolute path is read under the root,
/// unless it already is under it. Relative paths are never rerooted.
pub fn resolve_in(root: Option<&Path>, path: &Path) -> PathBuf {
    match root {
        Some(root) if path.is_absolute() && !path.starts_with(root) => {
            root.join(path.strip_prefix("/").unwrap_or(path))
        }
        _ => path.to_path_buf(),
    }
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
/// alternate root, like the path given to `Ctx::read_dir`.
pub struct DirEntry {
    entry: fs::DirEntry,
    root: Option<Arc<Path>>,
}

impl DirEntry {
    /// Path of the entry as seen from the audited system.
    pub fn path(&self) -> PathBuf {
        unresolve_in(self.root.as_deref(), &self.entry.path())
    }

    pub fn file_name(&self) -> std::ffi::OsString {
        self.entry.file_name()
    }

    pub fn file_type(&self) -> io::Result<fs::FileType> {
        self.entry.file_type()
    }

    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        self.entry.metadata()
    }
}

/// Iterator of `Ctx::read_dir`.
pub struct ReadDir {
    dir: fs::ReadDir,
    root: Option<Arc<Path>>,
}

impl ReadDir {
    pub(crate) fn new(dir: fs::ReadDir, root: Option<Arc<Path>>) -> Self {
        ReadDir { dir, root }
    }
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        let root = &self.root;
        self.dir.next().map(|entry| {
            entry.map(|entry| DirEntry {
                entry,
                root: root.clone(),
            })
        })
    }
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
