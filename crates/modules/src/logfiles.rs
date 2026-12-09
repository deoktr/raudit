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

//! Log files under `/var/log`.

use raudit_core::check;
use raudit_core::rootfs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::utils;

const LOG_DIR: &str = "/var/log";
const LOGROTATE_CONF: &str = "/etc/logrotate.conf";

/// Most offending files listed in a failure message.
const MAX_LISTED: usize = 10;

/// Login records read by `last`, `lastb` and `lastlog`: group `utmp`
/// writes them, `wtmp` and `lastlog` are world-readable by design.
fn login_record(name: &str) -> bool {
    ["wtmp", "btmp", "lastlog", "faillog"]
        .iter()
        .any(|r| name.starts_with(r))
}

/// Mode bits a log file must not have: other read/write/exec and group
/// write/exec, login records may be group writable and world-readable.
fn forbidden_bits(name: &str) -> u32 {
    if login_record(name) {
        if name.starts_with("btmp") {
            0o007
        } else {
            0o003
        }
    } else {
        0o137
    }
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = rootfs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let Ok(meta) = rootfs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            walk(&path, depth + 1, out);
        } else if meta.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let mode = meta.mode() & 0o7777;
            if mode & forbidden_bits(&name) != 0 {
                out.push(format!("`{}` {:o}", path.display(), mode));
            }
        }
    }
}

/// Check that the log files are not readable by other users nor writable
/// by the group.
pub fn check_log_files_permissions() -> check::CheckReturn {
    let mut weak = Vec::new();
    walk(Path::new(LOG_DIR), 0, &mut weak);
    weak.sort();
    utils::pass_or_fail(weak.is_empty(), || {
        let extra = weak.len().saturating_sub(MAX_LISTED);
        let mut msg = weak
            .iter()
            .take(MAX_LISTED)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if extra > 0 {
            msg.push_str(&format!(" and {} more", extra));
        }
        msg
    })
}

/// Check that logrotate is configured.
pub fn check_logrotate_configured() -> check::CheckReturn {
    utils::pass_or_fail(rootfs::metadata(LOGROTATE_CONF).is_ok(), || {
        format!("`{}` is missing, logs are not rotated", LOGROTATE_CONF)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_forbidden_bits() {
        assert_eq!(0o640 & forbidden_bits("syslog"), 0);
        assert_ne!(0o644 & forbidden_bits("syslog"), 0);
        assert_eq!(0o664 & forbidden_bits("wtmp"), 0);
        assert_ne!(0o664 & forbidden_bits("btmp.1"), 0);
        assert_eq!(0o660 & forbidden_bits("btmp"), 0);
    }
}
