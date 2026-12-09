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

//! SELinux configuration.
//!
//! Reads `/etc/selinux/config` and the kernel command line of the boot
//! entries: `GRUB_CMDLINE_LINUX*` in `/etc/default/grub` and the
//! `options` of the Boot Loader Specification entries in
//! `/boot/loader/entries`.

use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;
use std::collections::HashMap;

use crate::utils;

const CONFIG: &str = "/etc/selinux/config";
const DEFAULT_GRUB: &str = "/etc/default/grub";
const BLS_DIR: &str = "/boot/loader/entries";

static SELINUX_CONFIG: State<HashMap<String, String>> = State::new("SELinux configuration");

/// Skip when SELinux is not installed.
pub fn skip_no_selinux() -> bool {
    rootfs::metadata(CONFIG).is_err()
}

/// `KEY=value` lines, quotes removed.
pub fn parse_shell_vars(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            (
                k.trim().to_string(),
                v.trim().trim_matches(['"', '\'']).to_string(),
            )
        })
        .collect()
}

/// Init the SELinux configuration.
pub fn init_selinux_config() {
    SELINUX_CONFIG.init(|| {
        rootfs::read_to_string(CONFIG)
            .map(|c| parse_shell_vars(&c))
            .map_err(|err| format!("failed to read `{}`: {}", CONFIG, err))
    });
}

/// Check that SELinux is enforcing at boot.
pub fn check_enforcing() -> check::CheckReturn {
    SELINUX_CONFIG.with(|config| match config.get("SELINUX") {
        Some(v) => utils::pass_or_fail(v == "enforcing", || format!("`SELINUX={}`", v)),
        None => utils::pass_or_fail(false, || format!("`SELINUX` is not set in `{}`", CONFIG)),
    })
}

/// Check that a confining policy (`targeted` or `mls`) is used.
pub fn check_policy_type() -> check::CheckReturn {
    SELINUX_CONFIG.with(|config| match config.get("SELINUXTYPE") {
        Some(v) => utils::pass_or_fail(v == "targeted" || v == "mls", || {
            format!("`SELINUXTYPE={}`", v)
        }),
        None => utils::pass_or_fail(false, || {
            format!("`SELINUXTYPE` is not set in `{}`", CONFIG)
        }),
    })
}

/// Kernel parameters disabling SELinux or its enforcement.
pub fn disabling_params(cmdline: &str) -> Vec<&str> {
    cmdline
        .split_whitespace()
        .filter(|p| matches!(*p, "selinux=0" | "enforcing=0"))
        .collect()
}

/// Kernel command lines of the boot configuration, with their source.
fn boot_cmdlines() -> Vec<(String, String)> {
    let mut lines = Vec::new();
    if let Ok(content) = rootfs::read_to_string(DEFAULT_GRUB) {
        for (k, v) in parse_shell_vars(&content) {
            if k.starts_with("GRUB_CMDLINE_LINUX") {
                lines.push((format!("{} `{}`", DEFAULT_GRUB, k), v));
            }
        }
    }
    if let Ok(entries) = rootfs::read_dir(BLS_DIR) {
        for path in entries.filter_map(Result::ok).map(|e| e.path()) {
            if let Ok(content) = rootfs::read_to_string(&path) {
                for line in content.lines() {
                    if let Some(opts) = line.trim().strip_prefix("options") {
                        lines.push((path.display().to_string(), opts.to_string()));
                    }
                }
            }
        }
    }
    lines.sort();
    lines
}

/// Check that no boot entry disables SELinux on the kernel command line.
pub fn check_not_disabled_at_boot() -> check::CheckReturn {
    let found: Vec<String> = boot_cmdlines()
        .iter()
        .flat_map(|(src, line)| {
            disabling_params(line)
                .into_iter()
                .map(move |p| format!("`{}` in {}", p, src))
        })
        .collect();
    utils::pass_or_fail(found.is_empty(), || found.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_shell_vars() {
        let v =
            parse_shell_vars("# c\nSELINUX=enforcing\nGRUB_CMDLINE_LINUX=\"quiet selinux=0\"\n");
        assert_eq!(v.get("SELINUX").map(String::as_str), Some("enforcing"));
        assert_eq!(
            v.get("GRUB_CMDLINE_LINUX").map(String::as_str),
            Some("quiet selinux=0")
        );
    }

    #[test]
    fn test_disabling_params() {
        assert_eq!(
            disabling_params("ro quiet selinux=0 enforcing=0"),
            vec!["selinux=0", "enforcing=0"]
        );
        assert!(disabling_params("ro selinux=1 enforcing=1").is_empty());
    }
}
