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

//! USBGuard daemon configuration and rules.
//!
//! Reads `/etc/usbguard/usbguard-daemon.conf`, then the rule file and rule
//! folder it names.

use raudit_core::rootfs;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

const DAEMON_CONF: &str = "/etc/usbguard/usbguard-daemon.conf";

static USBGUARD_CONFIG: State<Config> = State::new("USBGuard daemon configuration");

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Settings, the last occurrence of a key wins.
    pub settings: HashMap<String, String>,
    /// Rule files read: `RuleFile` and the files of `RuleFolder`.
    pub rule_files: Vec<PathBuf>,
    /// Rules, one per line, comments and blank lines removed.
    pub rules: Vec<String>,
}

impl Config {
    fn get(&self, key: &str) -> Option<&str> {
        self.settings
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }
}

/// Skip if the USBGuard daemon configuration is missing.
pub fn skip_no_usbguard() -> bool {
    rootfs::metadata(DAEMON_CONF).is_err()
}

/// Parse `Key=Value` lines, `#` starts a comment line.
pub fn parse_settings(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

/// Rule lines of a rule file.
pub fn parse_rules(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn read_config() -> Result<Config, String> {
    let content = rootfs::read_to_string(DAEMON_CONF)
        .map_err(|err| format!("failed to read `{}`: {}", DAEMON_CONF, err))?;
    let mut config = Config {
        settings: parse_settings(&content),
        ..Config::default()
    };
    let mut files = Vec::new();
    if let Some(file) = config.get("RuleFile") {
        files.push(PathBuf::from(file));
    }
    if let Some(dir) = config.get("RuleFolder")
        && let Ok(entries) = rootfs::read_dir(dir)
    {
        let mut entries: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        entries.sort();
        files.extend(entries);
    }
    for file in files {
        // a missing rule file is valid, the daemon starts with no rules
        if let Ok(content) = rootfs::read_to_string(&file) {
            config.rules.extend(parse_rules(&content));
            config.rule_files.push(file);
        }
    }
    Ok(config)
}

/// Init the daemon configuration and its rules.
pub fn init_usbguard_config() {
    USBGUARD_CONFIG.init(read_config);
}

fn result(ok: bool, fail_message: impl FnOnce() -> String) -> check::CheckReturn {
    if ok {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(fail_message()))
    }
}

/// Check that USBGuard is installed.
pub fn check_installed() -> check::CheckReturn {
    let installed = !skip_no_usbguard() || utils::which("usbguard-daemon").is_some();
    result(installed, || "USBGuard is not installed".to_string())
}

/// Check that the USBGuard daemon starts at boot.
pub fn check_service_enabled() -> check::CheckReturn {
    result(utils::service_enabled("usbguard"), || {
        "`usbguard` service is not enabled".to_string()
    })
}

/// Check that a setting, or its default, is not one of `bad` values.
fn check_policy(key: &str, default: &str, bad: &[&str]) -> check::CheckReturn {
    USBGUARD_CONFIG.with(|config| {
        let value = config.get(key).unwrap_or(default);
        result(!bad.contains(&value), || format!("`{}={}`", key, value))
    })
}

/// Check that devices matching no rule are blocked.
pub fn check_implicit_policy() -> check::CheckReturn {
    check_policy("ImplicitPolicyTarget", "block", &["allow"])
}

/// Check that devices already connected when the daemon starts are not all
/// authorized.
pub fn check_present_device_policy() -> check::CheckReturn {
    check_policy("PresentDevicePolicy", "apply-policy", &["allow", "keep"])
}

/// Check that controllers connected when the daemon starts are not all
/// authorized.
pub fn check_present_controller_policy() -> check::CheckReturn {
    check_policy("PresentControllerPolicy", "keep", &["allow"])
}

/// Whether a rule allows any device: `allow` with no attribute, or only a
/// wildcard `id *:*`.
fn allows_any(rule: &str) -> bool {
    let words: Vec<&str> = rule.split_whitespace().collect();
    matches!(words.as_slice(), ["allow"] | ["allow", "id", "*:*"])
}

/// Check that no rule allows every device.
pub fn check_no_allow_all_rule() -> check::CheckReturn {
    USBGUARD_CONFIG.with(|config| {
        let rules: Vec<String> = config
            .rules
            .iter()
            .filter(|r| allows_any(r))
            .map(|r| format!("`{}`", r))
            .collect();
        result(rules.is_empty(), || {
            format!("rules allowing every device: {}", rules.join(", "))
        })
    })
}

/// Check that the IPC interface, which can allow devices, is restricted.
pub fn check_ipc_restricted() -> check::CheckReturn {
    USBGUARD_CONFIG.with(|config| {
        let folder_used = config.get("IPCAccessControlFolder").is_some_and(|dir| {
            rootfs::read_dir(dir).is_ok_and(|mut e| e.any(|e| e.is_ok()))
        });
        let restricted = config.get("IPCAllowedUsers").is_some()
            || config.get("IPCAllowedGroups").is_some()
            || folder_used;
        result(restricted, || {
            "no `IPCAllowedUsers`, `IPCAllowedGroups` or `IPCAccessControlFolder` entry, any user can use the IPC interface".to_string()
        })
    })
}

/// Check that the daemon configuration and rule files are owned by root and
/// readable only by it.
pub fn check_permissions() -> check::CheckReturn {
    USBGUARD_CONFIG.with(|config| {
        let failures: Vec<String> = std::iter::once(PathBuf::from(DAEMON_CONF))
            .chain(config.rule_files.iter().cloned())
            .filter_map(|path| match rootfs::metadata(&path) {
                Ok(m) if m.uid() != 0 => {
                    Some(format!("`{}` is owned by uid {}", path.display(), m.uid()))
                }
                Ok(m) if m.mode() & 0o077 != 0 => Some(format!(
                    "`{}` has permissions {:o}",
                    path.display(),
                    m.mode() & 0o7777
                )),
                Ok(_) => None,
                Err(err) => Some(format!("`{}`: {}", path.display(), err)),
            })
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_settings() {
        let settings = parse_settings(
            "# comment\nRuleFile=/etc/usbguard/rules.conf\n\nImplicitPolicyTarget = block\nIPCAllowedUsers=\n",
        );
        assert_eq!(
            settings.get("RuleFile").map(String::as_str),
            Some("/etc/usbguard/rules.conf")
        );
        assert_eq!(
            settings.get("ImplicitPolicyTarget").map(String::as_str),
            Some("block")
        );
        let config = Config {
            settings,
            ..Config::default()
        };
        assert_eq!(config.get("IPCAllowedUsers"), None);
    }

    #[test]
    fn test_parse_rules() {
        let rules = parse_rules("# generated\nallow id 1d6b:0002\n\n  block\n");
        assert_eq!(rules, vec!["allow id 1d6b:0002", "block"]);
    }

    #[test]
    fn test_allows_any() {
        assert!(allows_any("allow"));
        assert!(allows_any("allow  id *:*"));
        assert!(!allows_any("allow id 1d6b:*"));
        assert!(!allows_any("allow with-interface equals { 03:*:* }"));
        assert!(!allows_any("block"));
    }
}
