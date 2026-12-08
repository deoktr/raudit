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

use raudit_core::rootfs;
use std::collections::HashMap;
use std::path::Path;
use std::process;
use std::process::Stdio;

use raudit_core::check::{self, State};
use raudit_core::log_warn;

static SYSCTL_CONFIG: State<SysctlConfig> = State::new("sysctl configuration");

/// Kernel params configuration from `sysctl --all`.
type SysctlConfig = HashMap<String, String>;

/// Parse `sysctl --all` command stdout.
fn parse_sysctl_config(stdout: String) -> SysctlConfig {
    stdout
        .lines()
        .filter_map(|line| {
            line.to_string()
                .split_once(" = ")
                .map(|(key, value)| (key.to_string(), value.to_string()))
        })
        .collect()
}

/// Read the sysctl keys from the `proc/sys` tree under `dir`, the way
/// `sysctl --all` does: `kernel/kptr_restrict` becomes `kernel.kptr_restrict`.
///
/// Used with `--root`, where `sysctl` would report the running host.
fn read_proc_sys(dir: &Path) -> SysctlConfig {
    fn walk(base: &Path, dir: &Path, config: &mut SysctlConfig) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, config);
            } else if let Ok(value) = std::fs::read_to_string(&path)
                && let Ok(rel) = path.strip_prefix(base)
            {
                let key = rel.to_string_lossy().replace('/', ".");
                // multi-value keys are tab-separated in /proc, like sysctl
                config.insert(key, value.trim_end_matches('\n').to_string());
            }
        }
    }
    let mut config = SysctlConfig::new();
    walk(dir, dir, &mut config);
    config
}

/// Get sysctl configuration by running `sysctl --all`, or from the
/// `/proc/sys` tree of the alternate root.
fn get_sysctl_config() -> Result<SysctlConfig, String> {
    if !rootfs::is_live() {
        let dir = rootfs::resolve("/proc/sys");
        let config = read_proc_sys(&dir);
        if config.is_empty() {
            return Err(format!("no sysctl key under `{}`", dir.display()));
        }
        return Ok(config);
    }
    let mut cmd = process::Command::new("sysctl");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["--all"]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `sysctl --all`: {}", err))?;

    let config = parse_sysctl_config(String::from_utf8_lossy(&output.stdout).to_string());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = stderr.trim();

    // keep partial results, `sysctl --all` also fails on unreadable keys
    if !config.is_empty() {
        if !output.status.success() {
            log_warn!("`sysctl --all` {}: {}", output.status, stderr);
        }

        return Ok(config);
    }

    if stderr.is_empty() {
        Err(format!(
            "`sysctl --all` {} and returned no key",
            output.status
        ))
    } else {
        Err(format!("`sysctl --all` returned no key: {}", stderr))
    }
}

/// Init sysctl configuration by running `sysctl --all`.
pub fn init_sysctl_config() {
    SYSCTL_CONFIG.init(get_sysctl_config);
}

pub trait SysctlValue {
    fn check_sysctl(&self, key: &str) -> check::CheckReturn;
}

impl SysctlValue for &str {
    /// Get sysctl value from a collected configuration and compare it to &str.
    fn check_sysctl(&self, key: &str) -> check::CheckReturn {
        SYSCTL_CONFIG.with(|config| match config.get(key) {
            Some(value) if value == self => (check::CheckState::Pass, None),
            Some(value) => (
                check::CheckState::Fail,
                Some(format!("`{}` != `{}`", value, self)),
            ),
            None => (
                check::CheckState::Warning,
                Some(format!("missing key `{}`", key)),
            ),
        })
    }
}

impl SysctlValue for i32 {
    /// Get sysctl value from a collected configuration and compare it to i32.
    fn check_sysctl(&self, key: &str) -> check::CheckReturn {
        SYSCTL_CONFIG.with(|config| match config.get(key) {
            Some(value) => match value.parse::<i32>() {
                Ok(val) if val == *self => (check::CheckState::Pass, None),
                Ok(val) => (
                    check::CheckState::Fail,
                    Some(format!("{} != {}", val, self)),
                ),
                Err(err) => (
                    check::CheckState::Warning,
                    Some(format!("failed to convert `{}` to i32: {}", value, err)),
                ),
            },
            None => (
                check::CheckState::Warning,
                Some(format!("missing key `{}`", key)),
            ),
        })
    }
}

pub fn check_sysctl<T: SysctlValue>(key: &str, value: T) -> check::CheckReturn {
    value.check_sysctl(key)
}

/// Like [`check_sysctl`], but a missing key passes with `reason`: for keys whose
/// absence removes the risk (the feature is not built into the kernel) instead
/// of the protection.
pub fn check_sysctl_or_absent<T: SysctlValue>(
    key: &str,
    value: T,
    reason: &str,
) -> check::CheckReturn {
    SYSCTL_CONFIG.with(|config| match config.contains_key(key) {
        true => value.check_sysctl(key),
        false => (check::CheckState::Pass, Some(reason.to_string())),
    })
}

/// Run `check` for a key the kernel only provides since `since`. A missing key
/// on an older kernel fails with `reason` (the protection does not exist on the
/// running kernel), instead of the generic `missing key` warning.
pub fn check_sysctl_since(
    key: &str,
    since: (u32, u32, u32),
    reason: &str,
    check: impl FnOnce() -> check::CheckReturn,
) -> check::CheckReturn {
    let missing = SYSCTL_CONFIG
        .try_get()
        .is_ok_and(|config| !config.contains_key(key));
    if missing
        && let Ok(running) = crate::kernel::kernel_version()
        && running < since
    {
        return (
            check::CheckState::Fail,
            Some(format!(
                "missing key `{}`, requires kernel >= {}.{} (running {}.{}.{}): {}",
                key, since.0, since.1, running.0, running.1, running.2, reason
            )),
        );
    }
    check()
}

pub fn get_sysctl_i32_value(key: &str) -> Result<i32, String> {
    let config = SYSCTL_CONFIG.try_get()?;

    match config.get(key) {
        Some(value) => match value.parse::<i32>() {
            Ok(val) => Ok(val),
            Err(err) => Err(err.to_string()),
        },
        None => Err(format!("missing key `{}`", key)),
    }
}

pub fn get_sysctl_str_value(key: &str) -> Result<String, String> {
    let config = SYSCTL_CONFIG.try_get()?;

    match config.get(key) {
        Some(value) => Ok(value.clone()),
        None => Err(format!("missing key `{}`", key)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_proc_sys() {
        let dir = std::env::temp_dir().join(format!("raudit-proc-sys-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("kernel")).unwrap();
        std::fs::create_dir_all(dir.join("net/ipv4/conf/all")).unwrap();
        std::fs::write(dir.join("kernel/kptr_restrict"), "2\n").unwrap();
        std::fs::write(dir.join("net/ipv4/conf/all/rp_filter"), "1\n").unwrap();
        let config = read_proc_sys(&dir);
        assert_eq!(config["kernel.kptr_restrict"], "2");
        assert_eq!(config["net.ipv4.conf.all.rp_filter"], "1");
        assert_eq!(config.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_parse_sysctl_config() {
        let lines = parse_sysctl_config(
            "vm.swappiness = 60
vm.unprivileged_userfaultfd = 0
vm.user_reserve_kbytes = 131072
vm.vfs_cache_pressure = 100
vm.watermark_boost_factor = 15000"
                .to_string(),
        );
        assert_eq!(lines.len(), 5);
        assert!(lines.contains_key("vm.swappiness"));
        assert_eq!(lines.get("vm.swappiness").unwrap(), &"60".to_string());
        assert!(lines.contains_key("vm.watermark_boost_factor"));
        assert_eq!(
            lines.get("vm.watermark_boost_factor").unwrap(),
            &"15000".to_string()
        );
    }
}
