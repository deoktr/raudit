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

//! DNF and YUM package manager configuration.
//!
//! Reads the `[main]` section of `/etc/dnf/dnf.conf` (or `/etc/yum.conf`)
//! and the repositories of `/etc/yum.repos.d/*.repo`.

use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;
use std::collections::BTreeMap;

use crate::utils;

const MAIN_CONFS: &[&str] = &["/etc/dnf/dnf.conf", "/etc/yum.conf"];
const REPOS_DIR: &str = "/etc/yum.repos.d";

static DNF_CONFIG: State<Config> = State::new("dnf configuration");

/// INI section: name to options, last assignment wins.
type Section = BTreeMap<String, String>;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// File of the `[main]` section.
    pub main_file: String,
    pub main: Section,
    /// Repositories: (file, id, options).
    pub repos: Vec<(String, String, Section)>,
}

/// Skip when neither DNF nor YUM is configured.
pub fn skip_no_dnf() -> bool {
    !MAIN_CONFS.iter().any(|p| rootfs::metadata(p).is_ok())
}

/// Sections of an INI file, in order.
pub fn parse_ini(content: &str) -> Vec<(String, Section)> {
    let mut sections: Vec<(String, Section)> = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.trim().to_string(), Section::new()));
        } else if let Some((k, v)) = line.split_once('=')
            && let Some((_, section)) = sections.last_mut()
        {
            section.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    sections
}

fn read_config() -> Result<Config, String> {
    let mut config = Config::default();
    if let Some(path) = MAIN_CONFS.iter().find(|p| rootfs::metadata(p).is_ok()) {
        let content = rootfs::read_to_string(path)
            .map_err(|err| format!("failed to read `{}`: {}", path, err))?;
        config.main_file = path.to_string();
        config.main = parse_ini(&content)
            .into_iter()
            .filter(|(name, _)| name == "main")
            .flat_map(|(_, s)| s)
            .collect();
    }
    if let Ok(entries) = rootfs::read_dir(REPOS_DIR) {
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "repo"))
            .collect();
        files.sort();
        for file in files {
            let content = rootfs::read_to_string(&file)
                .map_err(|err| format!("failed to read `{}`: {}", file.display(), err))?;
            for (id, section) in parse_ini(&content) {
                config.repos.push((file.display().to_string(), id, section));
            }
        }
    }
    Ok(config)
}

/// Init the DNF configuration.
pub fn init_dnf_config() {
    DNF_CONFIG.init(read_config);
}

/// DNF boolean: `1`, `yes`, `true` or `on`.
fn is_true(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on"
    )
}

fn is_false(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "0" | "no" | "false" | "off"
    )
}

/// Check that a `[main]` boolean option is enabled. An unset option fails:
/// the compiled-in default differs between DNF and YUM versions.
pub fn check_main_true(key: &str) -> check::CheckReturn {
    DNF_CONFIG.with(|config| match config.main.get(key) {
        Some(v) => utils::pass_or_fail(is_true(v), || {
            format!("`{}={}` in `{}`", key, v, config.main_file)
        }),
        None => utils::pass_or_fail(false, || {
            format!("`{}` is not set in `{}`", key, config.main_file)
        }),
    })
}

/// Check that no enabled repository disables an option, the repository
/// value overrides `[main]`.
pub fn check_repos_not_false(key: &str) -> check::CheckReturn {
    DNF_CONFIG.with(|config| {
        let weak: Vec<String> = config
            .repos
            .iter()
            .filter(|(_, _, s)| !s.get("enabled").is_some_and(|v| is_false(v)))
            .filter(|(_, _, s)| s.get(key).is_some_and(|v| is_false(v)))
            .map(|(file, id, _)| format!("`{}` (`{}`)", id, file))
            .collect();
        utils::pass_or_fail(weak.is_empty(), || {
            format!("`{}` disabled in: {}", key, weak.join(", "))
        })
    })
}

/// Check that an option is not disabled, in `[main]` or an enabled
/// repository. An unset option uses the safe default.
pub fn check_not_false(key: &str) -> check::CheckReturn {
    let main = DNF_CONFIG.with(|config| match config.main.get(key) {
        Some(v) if is_false(v) => utils::pass_or_fail(false, || {
            format!("`{}={}` in `{}`", key, v, config.main_file)
        }),
        _ => utils::pass_or_fail(true, String::new),
    });
    match main.0 {
        check::CheckState::Pass => check_repos_not_false(key),
        _ => main,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ini() {
        let s = parse_ini("# c\n[main]\ngpgcheck = 1\n[epel]\nenabled=0\ngpgcheck=0\n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].1.get("gpgcheck").map(String::as_str), Some("1"));
        assert_eq!(s[1].0, "epel");
    }

    #[test]
    fn test_bools() {
        assert!(is_true("True") && is_true("1") && !is_true("0"));
        assert!(is_false("False") && !is_false("1"));
    }
}
