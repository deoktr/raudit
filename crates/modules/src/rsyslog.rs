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

//! rsyslog configuration.
//!
//! Reads `/etc/rsyslog.conf` and the `/etc/rsyslog.d/*.conf` files it
//! includes on every distribution, legacy (`$Directive`) and RainerScript
//! (`module(...)`, `input(...)`, `action(...)`) syntax.

use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;
use std::path::PathBuf;

use crate::utils;

const MAIN_CONF: &str = "/etc/rsyslog.conf";
const DROPIN_DIR: &str = "/etc/rsyslog.d";

static RSYSLOG_CONFIG: State<Config> = State::new("rsyslog configuration");

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Lines without comments, joined across files in include order.
    pub lines: Vec<String>,
}

/// Skip when rsyslog is not installed.
pub fn skip_no_rsyslog() -> bool {
    rootfs::metadata(MAIN_CONF).is_err()
}

/// Lines of a configuration without comments and empty lines.
pub fn parse_config(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn read_config() -> Result<Config, String> {
    let mut files = vec![PathBuf::from(MAIN_CONF)];
    if let Ok(entries) = rootfs::read_dir(DROPIN_DIR) {
        let mut dropins: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "conf"))
            .collect();
        dropins.sort();
        files.extend(dropins);
    }
    let mut config = Config::default();
    for file in files {
        let content = rootfs::read_to_string(&file)
            .map_err(|err| format!("failed to read `{}`: {}", file.display(), err))?;
        config.lines.extend(parse_config(&content));
    }
    Ok(config)
}

/// Init the rsyslog configuration.
pub fn init_rsyslog_config() {
    RSYSLOG_CONFIG.init(read_config);
}

/// Check that the rsyslog service is enabled at boot.
pub fn check_enabled() -> check::CheckReturn {
    utils::pass_or_fail(utils::service_enabled("rsyslog"), || {
        "`rsyslog` service is not enabled".to_string()
    })
}

/// Value of a RainerScript parameter `name="value"` in a line, name case
/// insensitive.
fn param<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let lower = line.to_ascii_lowercase();
    let start = lower.find(&format!("{}=\"", name.to_ascii_lowercase()))? + name.len() + 2;
    let len = line[start..].find('"')?;
    Some(&line[start..start + len])
}

/// Remove a trailing `#` comment outside of quotes.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return line[..i].trim_end(),
            _ => {}
        }
    }
    line
}

/// Statements: lines joined while a RainerScript `(...)` is open, trailing
/// comments removed.
pub fn statements(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut depth: i32 = 0;
    for line in lines {
        let line = strip_comment(line);
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(line);
        let mut quoted = false;
        for c in line.chars() {
            match c {
                '"' => quoted = !quoted,
                '(' if !quoted => depth += 1,
                ')' if !quoted => depth -= 1,
                _ => {}
            }
        }
        if depth <= 0 {
            depth = 0;
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Log file creation modes: legacy `$FileCreateMode`, and the
/// `fileCreateMode` parameter of the `builtin:omfile` module and of `omfile`
/// actions (other modules, like `imjournal`, use it for their own files).
pub fn file_create_modes(lines: &[String]) -> Vec<String> {
    statements(lines)
        .iter()
        .filter_map(|stmt| {
            if let Some(rest) = stmt.strip_prefix("$FileCreateMode") {
                return rest.split_whitespace().next().map(str::to_string);
            }
            let lower = stmt.to_ascii_lowercase();
            let omfile = (lower.starts_with("module(")
                && param(stmt, "load").is_some_and(|m| m.eq_ignore_ascii_case("builtin:omfile")))
                || (lower.contains("action(")
                    && param(stmt, "type").is_some_and(|t| t.eq_ignore_ascii_case("omfile")));
            omfile
                .then(|| param(stmt, "fileCreateMode").map(str::to_string))
                .flatten()
        })
        .collect()
}

/// Check that log files are created with mode 0640 or stricter, the
/// default is 0644.
pub fn check_file_create_mode() -> check::CheckReturn {
    RSYSLOG_CONFIG.with(|config| {
        let modes = file_create_modes(&config.lines);
        if modes.is_empty() {
            return utils::pass_or_fail(false, || {
                "`$FileCreateMode` is not set, log files are created world-readable (0644)"
                    .to_string()
            });
        }
        let weak: Vec<String> = modes
            .iter()
            .filter(|m| u32::from_str_radix(m, 8).map_or(true, |m| m & 0o137 != 0))
            .map(|m| format!("`{}`", m))
            .collect();
        utils::pass_or_fail(weak.is_empty(), || {
            format!("file creation mode looser than 0640: {}", weak.join(", "))
        })
    })
}

/// Whether a line sends logs to a remote server: a legacy selector with an
/// `@host` (UDP) or `@@host` (TCP) action, or an `omfwd`/`omrelp` action.
pub fn is_remote_forward(line: &str) -> bool {
    if matches!(param(line, "type"), Some("omfwd" | "omrelp")) && line.contains("action(") {
        return true;
    }
    if line.starts_with('$') || line.contains('(') {
        return false;
    }
    let mut parts = line.split_whitespace();
    parts.next().is_some_and(|sel| sel.contains('.'))
        && parts.next().is_some_and(|action| action.starts_with('@'))
}

/// Check that logs are sent to a remote log server.
pub fn check_remote_forwarding() -> check::CheckReturn {
    RSYSLOG_CONFIG.with(|config| {
        utils::pass_or_fail(config.lines.iter().any(|l| is_remote_forward(l)), || {
            "no remote forwarding rule (`*.* @@loghost` or `action(type=\"omfwd\" ...)`)"
                .to_string()
        })
    })
}

/// Network inputs: legacy `$InputTCPServerRun`, `$UDPServerRun`,
/// `$InputRELPServerRun`, or an `imtcp`/`imudp`/`imrelp` input.
pub fn network_inputs(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            ["$inputtcpserverrun", "$udpserverrun", "$inputrelpserverrun"]
                .iter()
                .any(|d| lower.starts_with(d))
                || (lower.contains("input(")
                    && matches!(param(line, "type"), Some("imtcp" | "imudp" | "imrelp")))
        })
        .cloned()
        .collect()
}

/// Check that rsyslog does not accept logs from the network.
pub fn check_no_network_input() -> check::CheckReturn {
    RSYSLOG_CONFIG.with(|config| {
        let inputs = network_inputs(&config.lines);
        utils::pass_or_fail(inputs.is_empty(), || {
            format!(
                "network input: {}",
                inputs
                    .iter()
                    .map(|l| format!("`{}`", l))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &str) -> Vec<String> {
        parse_config(s)
    }

    #[test]
    fn test_file_create_modes() {
        let l = lines(
            "# $FileCreateMode 0600\n$FileCreateMode 0640\nmodule(load=\"builtin:omfile\" fileCreateMode=\"0600\")\n",
        );
        assert_eq!(file_create_modes(&l), vec!["0640", "0600"]);
    }

    #[test]
    fn test_file_create_modes_other_modules() {
        let l = lines(
            "module(load=\"imjournal\"             # journal\n       UsePid=\"system\" # pid (x\n       FileCreateMode=\"0644\" # state file\n       StateFile=\"imjournal.state\")\n$FileCreateMode 0640\n*.* action(type=\"omfile\" file=\"/var/log/x\"\n  fileCreateMode=\"0600\")\n",
        );
        assert_eq!(file_create_modes(&l), vec!["0640", "0600"]);
    }

    #[test]
    fn test_is_remote_forward() {
        assert!(is_remote_forward("*.* @@loghost:514"));
        assert!(is_remote_forward("auth,authpriv.*  @10.0.0.1"));
        assert!(is_remote_forward(
            "action(type=\"omfwd\" target=\"loghost\" port=\"514\" protocol=\"tcp\")"
        ));
        assert!(is_remote_forward(
            "*.* action(type=\"omrelp\" target=\"loghost\")"
        ));
        assert!(!is_remote_forward("*.* /var/log/messages"));
        assert!(!is_remote_forward("$ActionQueueType LinkedList"));
        assert!(!is_remote_forward("module(load=\"omfwd\")"));
    }

    #[test]
    fn test_network_inputs() {
        let l = lines(
            "module(load=\"imtcp\")\ninput(type=\"imtcp\" port=\"514\")\n$ModLoad imudp\n$UDPServerRun 514\ninput(type=\"imuxsock\")\n",
        );
        assert_eq!(network_inputs(&l).len(), 2);
    }
}
