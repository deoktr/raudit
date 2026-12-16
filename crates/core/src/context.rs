//! Per-audit context handed to every check, dependency and skip rule.
//!
//! A [`Ctx`] holds everything a run reads besides the host itself: the
//! alternate root (`--root`), the users selected with `--user` and the host
//! state collected by the dependencies. It is created for one run and dropped
//! with it, so runs are independent of each other and leave nothing behind.
//!
//! Every host file read goes through the filesystem methods of the context.
//! Without a root they are plain `std::fs` calls. With a root, an absolute
//! path such as `/etc/ssh/sshd_config` is read from
//! `<root>/etc/ssh/sshd_config`, which audits an offline image, a mounted disk
//! or a test fixture tree. Paths already under the root (e.g. returned by
//! [`Ctx::read_dir`]) are kept as is, relative paths are never rerooted.
//!
//! Commands (`sshd -T`, `systemctl`...) inspect the running host and not the
//! root: [`Ctx::live`] tells the modules they must not run them.

use std::any::Any;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::rootfs::{self, ReadDir};

/// Context of one audit run.
#[derive(Default)]
pub struct Ctx {
    root: Option<Arc<Path>>,
    users: Option<Vec<String>>,
    wanted: Arc<[&'static str]>,
    states: StateStore,
}

impl Ctx {
    /// Context auditing the running host, every user.
    pub fn new() -> Self {
        Self::default()
    }

    /// Audit the system found under `root` instead of the running host.
    pub fn with_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.root = Some(Arc::from(root.into()));
        self
    }

    /// Only audit the own configuration of these users.
    pub fn with_users(mut self, users: Vec<String>) -> Self {
        self.users = Some(users);
        self
    }

    /// Keys the registered checks query in large sources (kernel build
    /// options...), see [`Registry::want`](crate::check::Registry::want).
    pub fn with_wanted(mut self, wanted: impl Into<Arc<[&'static str]>>) -> Self {
        self.wanted = wanted.into();
        self
    }

    /// Keys declared with [`Registry::want`](crate::check::Registry::want),
    /// sorted and deduplicated. Empty means every key is wanted.
    pub fn wanted(&self) -> &[&'static str] {
        &self.wanted
    }

    /// The alternate root, `None` when auditing the running host.
    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// Users explicitly selected with `--user`, `None` when not given.
    pub fn audit_users(&self) -> Option<&[String]> {
        self.users.as_deref()
    }

    /// Whether the running host is audited. Commands and live kernel state are
    /// only available then.
    pub fn is_live(&self) -> bool {
        self.root.is_none()
    }

    /// `Ok` when the running host is audited, otherwise an error explaining
    /// that the data source is not available with `--root`.
    pub fn live(&self) -> Result<(), String> {
        if self.is_live() {
            Ok(())
        } else {
            Err(rootfs::NOT_LIVE.to_string())
        }
    }

    /// Resolve `path` against the alternate root, if any.
    pub fn resolve<P: AsRef<Path>>(&self, path: P) -> PathBuf {
        rootfs::resolve_in(self.root(), path.as_ref())
    }

    /// Strip the alternate root from a resolved path: `<root>/etc/foo` becomes
    /// `/etc/foo`, so paths found under the root read like host paths.
    pub fn unresolve<P: AsRef<Path>>(&self, path: P) -> PathBuf {
        rootfs::unresolve_in(self.root(), path.as_ref())
    }

    pub fn read_to_string<P: AsRef<Path>>(&self, path: P) -> io::Result<String> {
        fs::read_to_string(self.resolve(path))
    }

    pub fn read<P: AsRef<Path>>(&self, path: P) -> io::Result<Vec<u8>> {
        fs::read(self.resolve(path))
    }

    /// List a directory, entry paths stay relative to the alternate root.
    pub fn read_dir<P: AsRef<Path>>(&self, path: P) -> io::Result<ReadDir> {
        fs::read_dir(self.resolve(path)).map(|dir| ReadDir::new(dir, self.root.clone()))
    }

    pub fn metadata<P: AsRef<Path>>(&self, path: P) -> io::Result<fs::Metadata> {
        fs::metadata(self.resolve(path))
    }

    pub fn symlink_metadata<P: AsRef<Path>>(&self, path: P) -> io::Result<fs::Metadata> {
        fs::symlink_metadata(self.resolve(path))
    }

    pub fn read_link<P: AsRef<Path>>(&self, path: P) -> io::Result<PathBuf> {
        fs::read_link(self.resolve(path))
    }

    pub fn canonicalize<P: AsRef<Path>>(&self, path: P) -> io::Result<PathBuf> {
        fs::canonicalize(self.resolve(path))
    }

    pub fn open<P: AsRef<Path>>(&self, path: P) -> io::Result<fs::File> {
        fs::File::open(self.resolve(path))
    }

    pub(crate) fn states(&self) -> &StateStore {
        &self.states
    }
}

/// [`Path`] methods resolved against the alternate root of a context.
pub trait Rooted {
    /// This path under the alternate root of `ctx`.
    fn rooted(&self, ctx: &Ctx) -> PathBuf;
}

impl<P: AsRef<Path> + ?Sized> Rooted for P {
    fn rooted(&self, ctx: &Ctx) -> PathBuf {
        ctx.resolve(self.as_ref())
    }
}

/// Collected value of a [`State`](crate::check::State), or why it is missing.
pub(crate) type Slot = OnceLock<Result<Box<dyn Any + Send + Sync>, String>>;

/// Host state collected during a run, one slot per `State` key.
#[derive(Default)]
pub(crate) struct StateStore {
    // Slots are boxed and never removed before the store is dropped, so a
    // reference to one stays valid while the map grows.
    slots: Mutex<HashMap<usize, Box<Slot>>>,
}

impl StateStore {
    /// The slot of `key`, created empty on first use.
    pub(crate) fn slot(&self, key: usize) -> &Slot {
        let mut slots = self.slots.lock().unwrap();
        let slot: *const Slot = &**slots.entry(key).or_default();
        // SAFETY: the slot is heap allocated, never moved nor dropped until
        // `self` is, so it outlives the returned borrow of `self`.
        unsafe { &*slot }
    }

    /// The slot of `key`, `None` when it was never created.
    pub(crate) fn get(&self, key: usize) -> Option<&Slot> {
        let slots = self.slots.lock().unwrap();
        let slot: *const Slot = &**slots.get(&key)?;
        // SAFETY: see `slot`.
        Some(unsafe { &*slot })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve() {
        let ctx = Ctx::new();
        assert_eq!(ctx.resolve("/etc/passwd"), Path::new("/etc/passwd"));

        let ctx = Ctx::new().with_root("/tmp/fixture");
        assert_eq!(
            ctx.resolve("/etc/passwd"),
            Path::new("/tmp/fixture/etc/passwd")
        );
        assert_eq!("/etc".rooted(&ctx), Path::new("/tmp/fixture/etc"));
        assert_eq!(ctx.unresolve("/tmp/fixture/etc"), Path::new("/etc"));
        assert!(!ctx.is_live());
    }
}
