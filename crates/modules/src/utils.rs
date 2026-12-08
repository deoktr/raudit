/*
 * rAudit, a Linux security auditing toolkit
 * Copyright (C) 2024 - 2025  deoktr
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! Helpers shared by the host data collection modules.

use raudit_core::rootfs;
use std::env;
use std::ffi::CStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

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
pub fn which(bin: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = rootfs::resolve(dir.join(bin));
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
