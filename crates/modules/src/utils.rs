//! Helpers shared by the host data collection modules.

use raudit_core::Ctx;
use std::env;
use std::ffi::CStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use raudit_core::Rooted;

/// Length of a `struct utsname` field, `UTS_LEN` characters plus the null byte.
const UTS_FIELD_LEN: usize = 65;

/// Information about the running kernel, `struct utsname` in C.
#[repr(C)]
struct Utsname {
    sysname: [u8; UTS_FIELD_LEN],
    nodename: [u8; UTS_FIELD_LEN],
    release: [u8; UTS_FIELD_LEN],
    version: [u8; UTS_FIELD_LEN],
    machine: [u8; UTS_FIELD_LEN],
    domainname: [u8; UTS_FIELD_LEN],
}

unsafe extern "C" {
    fn uname(buf: *mut Utsname) -> i32;
}

/// Resolve an executable name against `$PATH`. Returns the first matching
/// regular file with an execute bit set, or None if the binary is not found.
///
/// Like a shell lookup, a non-executable file of the same name is skipped, so
/// the `skip_no_*` predicates agree with what `Command` can actually spawn.
pub fn which(ctx: &Ctx, bin: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = ctx.resolve(dir.join(bin));
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Whether `path` is a regular file (following symlinks) with an execute bit.
fn is_executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Get the machine hardware name with the `uname` syscall, like `uname -m`.
///
/// Returns the name reported by the kernel, `x86_64`, `aarch64`, `armv7l`,
/// `riscv64`, `ppc64le`, `s390x` and so on.
pub fn get_arch() -> Result<String, String> {
    let mut buf = Utsname {
        sysname: [0; UTS_FIELD_LEN],
        nodename: [0; UTS_FIELD_LEN],
        release: [0; UTS_FIELD_LEN],
        version: [0; UTS_FIELD_LEN],
        machine: [0; UTS_FIELD_LEN],
        domainname: [0; UTS_FIELD_LEN],
    };

    // SAFETY: `buf` is a zeroed `struct utsname` of the exact size the kernel
    // writes and stays valid for the whole call.
    if unsafe { uname(&mut buf) } != 0 {
        return Err("uname syscall failed".to_string());
    }

    CStr::from_bytes_until_nul(&buf.machine)
        .map(|machine| machine.to_string_lossy().into_owned())
        .map_err(|_| "uname returned an unterminated machine name".to_string())
}

/// Check that a comma-separated algorithm list (e.g. `KexAlgorithms`,
/// `Ciphers`, `MACs`) only contains algorithms from `allowed`.
///
/// `allowed` is an "at most" list: algorithms from it may be missing, but any
/// algorithm not in it makes the check fail.
pub fn check_algos_value(val: &str, allowed: &str) -> raudit_core::check::CheckReturn {
    let allowed: Vec<&str> = allowed.split(',').map(str::trim).collect();
    let extra: Vec<&str> = val
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty() && !allowed.contains(a))
        .collect();
    if extra.is_empty() {
        (raudit_core::check::CheckState::Pass, None)
    } else {
        (
            raudit_core::check::CheckState::Fail,
            Some(format!("not allowed: `{}`", extra.join(","))),
        )
    }
}

/// Whether a file exists in a sub directory of `dir`, without following the
/// link: its target may be absolute, outside `--root`.
fn linked_in(ctx: &Ctx, dir: &str, file: &str) -> bool {
    ctx.read_dir(dir).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|entry| ctx.symlink_metadata(entry.path().join(file)).is_ok())
    })
}

/// Whether a systemd unit (`name.service`, `name.socket`...) is enabled: a
/// `*.wants/` or `*.requires/` link in `/etc/systemd/system`.
pub fn unit_enabled(ctx: &Ctx, unit: &str) -> bool {
    linked_in(ctx, "/etc/systemd/system", unit)
}

/// Whether a service is enabled at boot: a systemd `*.wants/` link or an
/// OpenRC runlevel link.
pub fn service_enabled(ctx: &Ctx, name: &str) -> bool {
    unit_enabled(ctx, &format!("{}.service", name)) || linked_in(ctx, "/etc/runlevels", name)
}

/// Assignments of a systemd configuration file (`resolved.conf`,
/// `journald.conf`...) with its drop-ins, in the order they are applied.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct SystemdConf {
    pub entries: Vec<(String, String)>,
}

impl SystemdConf {
    /// Last value assigned to a key.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Values of a list setting: an empty assignment resets the list.
    pub fn list(&self, key: &str) -> Vec<&str> {
        let mut values = Vec::new();
        for (_, v) in self.entries.iter().filter(|(k, _)| k == key) {
            if v.is_empty() {
                values.clear();
            } else {
                values.extend(v.split_whitespace());
            }
        }
        values
    }
}

/// Assignments of the `[section]` of a systemd configuration file.
pub fn parse_systemd_section(content: &str, section: &str) -> Vec<(String, String)> {
    let header = format!("[{}]", section);
    let mut in_section = false;
    let mut entries = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            in_section = line == header;
            continue;
        }
        if in_section && let Some((k, v)) = line.split_once('=') {
            entries.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    entries
}

/// Read a systemd configuration file `name` (`resolved.conf`) of the
/// `systemd` folder and its `name.d` drop-ins, in the order systemd applies
/// them: the first main file found, then the drop-ins sorted by file name
/// across folders, a name in an earlier folder masking the same name in a
/// later one.
pub fn read_systemd_conf(ctx: &Ctx, name: &str, section: &str) -> Result<SystemdConf, String> {
    const BASES: &[&str] = &[
        "/etc/systemd",
        "/run/systemd",
        "/usr/local/lib/systemd",
        "/usr/lib/systemd",
    ];
    let mut files: Vec<PathBuf> = BASES
        .iter()
        .map(|b| PathBuf::from(b).join(name))
        .find(|p| ctx.metadata(p).is_ok())
        .into_iter()
        .collect();
    let mut dropins: std::collections::BTreeMap<String, PathBuf> = Default::default();
    for base in BASES {
        let Ok(entries) = ctx.read_dir(format!("{}/{}.d", base, name)) else {
            continue;
        };
        for path in entries.filter_map(Result::ok).map(|e| e.path()) {
            if path.extension().is_some_and(|e| e == "conf")
                && let Some(file) = path.file_name().and_then(|n| n.to_str())
            {
                dropins.entry(file.to_string()).or_insert(path);
            }
        }
    }
    files.extend(dropins.into_values());

    let mut conf = SystemdConf::default();
    for file in files {
        let content = ctx
            .read_to_string(&file)
            .map_err(|err| format!("failed to read `{}`: {}", file.display(), err))?;
        conf.entries
            .extend(parse_systemd_section(&content, section));
    }
    Ok(conf)
}

/// Normalize a systemd boolean to `yes` or `no`, other values lowercased.
pub fn systemd_bool(value: &str) -> String {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "y" | "true" | "t" | "on" => "yes".to_string(),
        "0" | "no" | "n" | "false" | "f" | "off" => "no".to_string(),
        other => other.to_string(),
    }
}

/// Pass when `ok`, fail with the message otherwise.
pub fn pass_or_fail(
    ok: bool,
    fail_message: impl FnOnce() -> String,
) -> raudit_core::check::CheckReturn {
    if ok {
        (raudit_core::check::CheckState::Pass, None)
    } else {
        (raudit_core::check::CheckState::Fail, Some(fail_message()))
    }
}

/// Why a file fails a permission check: not owned by root (when
/// `check_owner`), a bit of `mask` set in its mode, or not readable.
pub fn file_failure(ctx: &Ctx, path: &Path, check_owner: bool, mask: u32) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    match ctx.metadata(path) {
        Ok(m) if check_owner && m.uid() != 0 => {
            Some(format!("`{}` is owned by uid {}", path.display(), m.uid()))
        }
        Ok(m) if m.mode() & mask != 0 => Some(format!(
            "`{}` has permissions {:o}",
            path.display(),
            m.mode() & 0o7777
        )),
        Ok(_) => None,
        Err(err) => Some(format!("`{}`: {}", path.display(), err)),
    }
}

/// First path of `paths` that exists (a file installed by a package, at
/// one of its locations across distributions).
pub fn first_existing<'a>(ctx: &Ctx, paths: &[&'a str]) -> Option<&'a str> {
    paths.iter().copied().find(|p| ctx.metadata(p).is_ok())
}

/// Regular files matching `pattern`, sorted by name: a `*` in the file name
/// matches any characters. A pattern without `*` is returned as-is, whether
/// the file exists or not.
pub fn glob(ctx: &Ctx, pattern: &str) -> Vec<PathBuf> {
    let path = Path::new(pattern);
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let Some((prefix, suffix)) = name.split_once('*') else {
        return vec![path.to_path_buf()];
    };
    let dir = path.parent().unwrap_or(Path::new("/"));
    let mut paths: Vec<PathBuf> = ctx
        .read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| {
                    let n = entry.file_name().to_string_lossy().into_owned();
                    n.len() >= prefix.len() + suffix.len()
                        && n.starts_with(prefix)
                        && n.ends_with(suffix)
                })
                .map(|entry| entry.path())
                .filter(|path| path.rooted(ctx).is_file())
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths
}

/// Files of an `Include` path: a folder includes every regular file in it,
/// sorted by name, anything else goes through [`glob`].
pub fn expand_include(ctx: &Ctx, pattern: &str) -> Vec<PathBuf> {
    let path = Path::new(pattern);
    if !path.rooted(ctx).is_dir() {
        return glob(ctx, pattern);
    }
    let mut paths: Vec<PathBuf> = ctx
        .read_dir(path)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.rooted(ctx).is_file())
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_executable() {
        let dir = env::temp_dir().join(format!("raudit-which-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bin");
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable(&file));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable(&file));
        assert!(!is_executable(&dir));
        assert!(!is_executable(&dir.join("missing")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_check_algos_value() {
        let _ctx = &raudit_core::Ctx::new();
        let allowed = "a,b,c";
        assert_eq!(
            check_algos_value("a,b,c", allowed).0,
            raudit_core::check::CheckState::Pass
        );
        assert_eq!(
            check_algos_value("c,a", allowed).0,
            raudit_core::check::CheckState::Pass
        );
        assert_eq!(
            check_algos_value("b", allowed).0,
            raudit_core::check::CheckState::Pass
        );
        let (state, msg) = check_algos_value("a,d,c,e", allowed);
        assert_eq!(state, raudit_core::check::CheckState::Fail);
        assert_eq!(msg.as_deref(), Some("not allowed: `d,e`"));
    }
}
