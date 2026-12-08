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
use raudit_core::rootfs::Rooted;
use std::collections::HashMap;
use std::path::Path;
use std::process;
use std::process::Stdio;

use raudit_core::check::{self, State};

use crate::utils;

static APT_CONFIG: State<AptConfig> = State::new("apt config");

/// Kenel params configuration from apt.
type AptConfig = HashMap<String, String>;

/// Skip when apt is not installed (no `apt-config` binary or no `/etc/apt`).
pub fn skip_no_apt() -> bool {
    utils::which("apt-config").is_none() || !Path::new("/etc/apt").rooted().is_dir()
}

/// Parse `apt-config dump` command stdout.
fn parse_apt_config(stdout: String) -> AptConfig {
    stdout
        .lines()
        .filter_map(|line| {
            line.to_string().split_once(" ").map(|(key, value)| {
                (
                    key.to_string(),
                    value.trim_end_matches(';').trim_matches('"').to_string(),
                )
            })
        })
        .collect()
}

/// Get apt configuration by running `apt-config dump`.
fn get_apt_config() -> Result<AptConfig, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("apt-config");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["dump"]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `apt-config dump`: {}", err))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`apt-config dump` {}", output.status)
        } else {
            format!("`apt-config dump` {}: {}", output.status, stderr)
        });
    }

    Ok(parse_apt_config(
        String::from_utf8_lossy(&output.stdout).to_string(),
    ))
}

/// Init apt configuration by running `apt-config dump`.
pub fn init_apt_config() {
    APT_CONFIG.init(get_apt_config);
}

/// Ensure APT is configured correctly.
pub fn check_apt(key: &str, value: &str) -> check::CheckReturn {
    APT_CONFIG.with(|config| match config.get(key) {
        Some(conf_value) => {
            if conf_value == value {
                (check::CheckState::Pass, None)
            } else {
                (
                    check::CheckState::Fail,
                    Some(format!("found: {}", conf_value)),
                )
            }
        }
        None => (
            check::CheckState::Fail,
            Some(format!("key `{}` not present", key)),
        ),
    })
}

/// Parse an apt boolean the way apt does (`StringToBool` in
/// `apt-pkg/contrib/strutl.cc`): the integers `0` and `1`, or one of the
/// words below, case-insensitively. Any other value is `None`: apt then falls
/// back to the default of the code reading the key, which raudit cannot know.
fn parse_apt_bool(conf_value: &str) -> Option<bool> {
    if let Ok(num) = conf_value.parse::<i64>() {
        return match num {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
    }
    const FALSE: [&str; 5] = ["no", "false", "without", "off", "disable"];
    const TRUE: [&str; 5] = ["yes", "true", "with", "on", "enable"];
    if FALSE.iter().any(|v| conf_value.eq_ignore_ascii_case(v)) {
        Some(false)
    } else if TRUE.iter().any(|v| conf_value.eq_ignore_ascii_case(v)) {
        Some(true)
    } else {
        None
    }
}

/// Ensure APT is configured correctly, when the key is a boolean.
pub fn check_apt_bool(key: &str, value: bool) -> check::CheckReturn {
    APT_CONFIG.with(|config| match config.get(key) {
        Some(conf_value) => match parse_apt_bool(conf_value) {
            Some(found) if found == value => (check::CheckState::Pass, None),
            Some(_) => (
                check::CheckState::Fail,
                Some(format!("found: {}", conf_value)),
            ),
            None => (
                check::CheckState::Fail,
                Some(format!(
                    "found: {} (not an apt boolean, apt uses its built-in default)",
                    conf_value
                )),
            ),
        },
        None => (
            check::CheckState::Fail,
            Some(format!("key `{}` not present", key)),
        ),
    })
}

/// Ensure an APT boolean key has the wanted value, for keys whose built-in
/// apt default is secure: a key that is not set uses `default`.
pub fn check_apt_bool_or_default(key: &str, value: bool, default: bool) -> check::CheckReturn {
    APT_CONFIG.with(|config| match config.get(key) {
        Some(_) => check_apt_bool(key, value),
        None if default == value => (
            check::CheckState::Pass,
            Some(format!(
                "key `{}` not present, apt default: {}",
                key, default
            )),
        ),
        None => (
            check::CheckState::Fail,
            Some(format!(
                "key `{}` not present, apt default: {}",
                key, default
            )),
        ),
    })
}

/// Source options that weaken or disable repository authentication when set
/// to `yes`, in one-line (`[trusted=yes]`) and deb822 (`Trusted: yes`) form.
const INSECURE_SOURCE_OPTIONS: [&str; 4] = [
    "trusted",
    "allow-insecure",
    "allow-weak",
    "allow-downgrade-to-insecure",
];

/// Source options that disable metadata freshness checks when set to `no`.
const FRESHNESS_SOURCE_OPTIONS: [&str; 2] = ["check-valid-until", "check-date"];

/// Whether a source option `name` with value `value` is insecure.
fn insecure_source_option(name: &str, value: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    // one-line options may be `opt=a,b` or `opt+=a`/`opt-=a`, only booleans
    // matter here
    let Some(value) = parse_apt_bool(value.trim()) else {
        return false;
    };
    (value && INSECURE_SOURCE_OPTIONS.contains(&name.as_str()))
        || (!value && FRESHNESS_SOURCE_OPTIONS.contains(&name.as_str()))
}

/// Find insecure options in a one-line style sources list
/// (`deb [trusted=yes] http://... suite component`).
fn parse_sources_list_insecure(content: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (num, line) in content.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !(line.starts_with("deb") || line.starts_with("deb-src")) {
            continue;
        }
        let Some(start) = line.find('[') else {
            continue;
        };
        let Some(end) = line[start..].find(']') else {
            continue;
        };
        for option in line[start + 1..start + end].split_whitespace() {
            if let Some((name, value)) = option.split_once('=')
                && insecure_source_option(name, value)
            {
                found.push((num + 1, option.to_string()));
            }
        }
    }
    found
}

/// Find insecure fields in a deb822 style sources file (`Trusted: yes`).
fn parse_deb822_sources_insecure(content: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (num, line) in content.lines().enumerate() {
        if line.starts_with('#') || line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((name, value)) = line.split_once(':')
            && insecure_source_option(name, value)
        {
            found.push((num + 1, line.trim().to_string()));
        }
    }
    found
}

/// Ensure no APT source disables or weakens repository authentication or
/// metadata freshness checks (`trusted=yes`, `allow-insecure=yes`,
/// `check-valid-until=no`...), in `/etc/apt/sources.list` and
/// `/etc/apt/sources.list.d/*.{list,sources}`.
pub fn check_sources_insecure_options() -> check::CheckReturn {
    let mut files = vec![std::path::PathBuf::from("/etc/apt/sources.list")];
    if let Ok(entries) = rootfs::read_dir("/etc/apt/sources.list.d") {
        let mut entries: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        entries.sort();
        files.extend(entries);
    }

    let mut found = Vec::new();
    for file in files {
        let parse: fn(&str) -> Vec<(usize, String)> =
            match file.extension().and_then(|e| e.to_str()) {
                Some("sources") => parse_deb822_sources_insecure,
                Some("list") => parse_sources_list_insecure,
                _ => continue,
            };
        let Ok(content) = rootfs::read_to_string(&file) else {
            continue;
        };
        for (line, option) in parse(&content) {
            found.push(format!("{}:{}: `{}`", file.display(), line, option));
        }
    }

    if found.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(found.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_apt_config() {
        let lines = parse_apt_config(
            "Acquire::http::AllowRedirect \"false\";
Acquire::AllowDowngradeToInsecureRepositories \"false\";
APT::Sandbox::Seccomp \"1\";
"
            .to_string(),
        );
        assert_eq!(lines.len(), 3);
        assert!(lines.contains_key("Acquire::http::AllowRedirect"));
        assert_eq!(
            lines.get("Acquire::http::AllowRedirect").unwrap(),
            &"false".to_string()
        );
        assert!(lines.contains_key("Acquire::AllowDowngradeToInsecureRepositories"));
        assert_eq!(
            lines
                .get("Acquire::AllowDowngradeToInsecureRepositories")
                .unwrap(),
            &"false".to_string()
        );
        assert!(lines.contains_key("APT::Sandbox::Seccomp"));
        assert_eq!(
            lines.get("APT::Sandbox::Seccomp").unwrap(),
            &"1".to_string()
        );
    }

    #[test]
    fn test_parse_apt_bool() {
        for value in [
            "1", "01", "true", "TRUE", "yes", "Yes", "with", "on", "ON", "enable",
        ] {
            assert_eq!(parse_apt_bool(value), Some(true), "{}", value);
        }
        for value in [
            "0", "00", "false", "False", "no", "NO", "without", "off", "disable",
        ] {
            assert_eq!(parse_apt_bool(value), Some(false), "{}", value);
        }
        for value in ["2", "-1", "maybe", "", "yess", "true "] {
            assert_eq!(parse_apt_bool(value), None, "{:?}", value);
        }
    }

    #[test]
    fn test_parse_sources_list_insecure() {
        let found = parse_sources_list_insecure(
            "deb http://deb.debian.org/debian trixie main
deb [arch=amd64 signed-by=/etc/apt/keyrings/a.asc] http://a trixie main
deb [trusted=yes] http://b trixie main
deb-src [allow-insecure=yes check-valid-until=no] http://c trixie main
deb [check-valid-until=yes trusted=no] http://d trixie main
# deb [trusted=yes] http://e trixie main
",
        );
        assert_eq!(
            found,
            vec![
                (3, "trusted=yes".to_string()),
                (4, "allow-insecure=yes".to_string()),
                (4, "check-valid-until=no".to_string()),
            ]
        );
    }

    #[test]
    fn test_parse_deb822_sources_insecure() {
        let found = parse_deb822_sources_insecure(
            "Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
Trusted: no
Check-Valid-Until: yes

Types: deb
URIs: http://b
Trusted: yes
allow-weak: Yes
Check-Date: no
# Allow-Insecure: yes
",
        );
        assert_eq!(
            found,
            vec![
                (11, "Trusted: yes".to_string()),
                (12, "allow-weak: Yes".to_string()),
                (13, "Check-Date: no".to_string()),
            ]
        );
    }
}
