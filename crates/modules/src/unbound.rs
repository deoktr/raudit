//! Unbound configuration.
//!
//! Reads `/etc/unbound/unbound.conf` with its `include:` and
//! `include-toplevel:` files (`*` globs in the file name), keeping the
//! `server:` and `remote-control:` clauses.

use raudit_core::Ctx;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use raudit_core::check;
use raudit_core::check::State;

use crate::utils;
use crate::utils::pass_or_fail as result;

const CONFIG_PATH: &str = "/etc/unbound/unbound.conf";

/// Default `remote-control:` key files.
const CONTROL_KEY_FILES: [&str; 2] = [
    "/etc/unbound/unbound_control.key",
    "/etc/unbound/unbound_server.key",
];

/// A `key: value` of a clause, the value unquoted.
#[derive(Debug, Clone, PartialEq)]
pub struct Setting {
    pub clause: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub settings: Vec<Setting>,
    /// Every configuration file read.
    pub files: Vec<PathBuf>,
}

impl Config {
    fn all<'a>(&'a self, clause: &str, key: &str) -> impl Iterator<Item = &'a str> + use<'a> {
        let (clause, key) = (clause.to_string(), key.to_string());
        self.settings
            .iter()
            .filter(move |s| s.clause == clause && s.key == key)
            .map(|s| s.value.as_str())
    }

    /// Last value of a setting of a clause.
    fn get(&self, clause: &str, key: &str) -> Option<&str> {
        self.all(clause, key).last()
    }

    fn server(&self, key: &str) -> Option<&str> {
        self.get("server", key)
    }
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// Remove a `#` comment outside quotes.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

const MAX_DEPTH: u8 = 16;

fn read_file(
    ctx: &Ctx,
    path: &Path,
    clause: &mut String,
    config: &mut Config,
    depth: u8,
) -> Result<(), String> {
    if depth > MAX_DEPTH || config.files.iter().any(|f| f == path) {
        return Ok(());
    }
    let content = ctx
        .read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {}", path.display(), err))?;
    config.files.push(path.to_path_buf());
    for line in content.lines() {
        let line = strip_comment(line).trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let raw = value.trim();
        let value = unquote(raw).to_string();
        match key.as_str() {
            "include" | "include-toplevel" => {
                let mut inner = clause.clone();
                for file in utils::glob(ctx, &value) {
                    read_file(ctx, &file, &mut inner, config, depth + 1)?;
                }
                if key == "include-toplevel" {
                    *clause = String::new();
                }
            }
            _ if raw.is_empty() => *clause = key,
            _ => config.settings.push(Setting {
                clause: clause.clone(),
                key,
                value,
            }),
        }
    }
    Ok(())
}

/// Read a configuration file and its includes.
pub fn parse_config(ctx: &Ctx, path: &Path) -> Result<Config, String> {
    let mut config = Config::default();
    read_file(ctx, path, &mut String::new(), &mut config, 0)?;
    Ok(config)
}

static UNBOUND_CONFIG: State<Config> = State::new("Unbound configuration");

/// Skip if Unbound is not installed.
pub fn skip_no_unbound(ctx: &Ctx) -> bool {
    utils::which(ctx, "unbound").is_none()
}

/// Init the Unbound configuration.
pub fn init_unbound_config(ctx: &Ctx) {
    UNBOUND_CONFIG.init(ctx, || parse_config(ctx, Path::new(CONFIG_PATH)));
}

fn is_yes(value: &str) -> bool {
    value.eq_ignore_ascii_case("yes")
}

/// Check that no `access-control` lets every address query the resolver.
pub fn check_access_control(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        let open: Vec<String> = config
            .all("server", "access-control")
            .filter(|value| {
                let mut words = value.split_whitespace();
                let (Some(net), Some(action)) = (words.next(), words.next()) else {
                    return false;
                };
                net.ends_with("/0") && action.starts_with("allow")
            })
            .map(|v| format!("`access-control: {}`", v))
            .collect();
        result(open.is_empty(), || open.join(", "))
    })
}

/// Check that a `server:` boolean is `yes`, unset is `no`.
fn check_server_yes(ctx: &Ctx, key: &str) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        result(config.server(key).is_some_and(is_yes), || {
            match config.server(key) {
                Some(value) => format!("`{}: {}`", key, value),
                None => format!("`{}` is not set, the default is `no`", key),
            }
        })
    })
}

pub fn check_hide_version(ctx: &Ctx) -> check::CheckReturn {
    check_server_yes(ctx, "hide-version")
}

pub fn check_hide_identity(ctx: &Ctx) -> check::CheckReturn {
    check_server_yes(ctx, "hide-identity")
}

/// Check that DNSSEC validation is on: the `validator` module is loaded, a
/// trust anchor is set and validation failures are not ignored.
pub fn check_dnssec(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        let mut failures = Vec::new();
        if let Some(modules) = config.server("module-config")
            && !modules.split_whitespace().any(|m| m == "validator")
        {
            failures.push(format!(
                "`module-config: \"{}\"` has no `validator`",
                modules
            ));
        }
        let anchored = [
            "auto-trust-anchor-file",
            "trust-anchor-file",
            "trust-anchor",
            "trusted-keys-file",
        ]
        .iter()
        .any(|key| config.server(key).is_some());
        if !anchored {
            failures.push("no trust anchor".to_string());
        }
        if config.server("val-permissive-mode").is_some_and(is_yes) {
            failures.push("`val-permissive-mode: yes`".to_string());
        }
        result(failures.is_empty(), || failures.join(", "))
    })
}

/// Hardening options enabled by default.
const HARDENING: [&str; 4] = [
    "harden-glue",
    "harden-dnssec-stripped",
    "harden-below-nxdomain",
    "qname-minimisation",
];

/// Check that the hardening options enabled by default are not disabled.
pub fn check_hardening(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        let disabled: Vec<String> = HARDENING
            .iter()
            .filter_map(|key| {
                config
                    .server(key)
                    .filter(|v| !is_yes(v))
                    .map(|v| format!("`{}: {}`", key, v))
            })
            .collect();
        result(disabled.is_empty(), || disabled.join(", "))
    })
}

/// Check that `private-address` is set, so that public names cannot
/// resolve to internal addresses (DNS rebinding).
pub fn check_private_address(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        result(config.server("private-address").is_some(), || {
            "`private-address` is not set".to_string()
        })
    })
}

/// Whether a control interface is local: a loopback address or a Unix
/// socket path.
fn local_interface(value: &str) -> bool {
    value.starts_with('/')
        || value
            .split('@')
            .next()
            .and_then(|a| a.parse::<IpAddr>().ok())
            .is_some_and(|a| a.is_loopback())
}

/// Check that the remote control interface, when enabled, only listens on
/// loopback or a Unix socket, or authenticates with certificates.
pub fn check_remote_control(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        if !config
            .get("remote-control", "control-enable")
            .is_some_and(is_yes)
        {
            return (check::CheckState::Pass, None);
        }
        let no_cert = config
            .get("remote-control", "control-use-cert")
            .is_some_and(|v| !is_yes(v));
        let exposed: Vec<String> = config
            .all("remote-control", "control-interface")
            .filter(|v| !local_interface(v))
            .map(|v| format!("`control-interface: {}`", v))
            .collect();
        result(exposed.is_empty() || !no_cert, || {
            format!("{} with `control-use-cert: no`", exposed.join(", "))
        })
    })
}

/// Check that Unbound drops root privileges: `username` is not empty.
pub fn check_username(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| match config.server("username") {
        Some(user) => result(!user.is_empty() && user != "root", || {
            format!("`username: \"{}\"`", user)
        }),
        None => (check::CheckState::Pass, None),
    })
}

/// Check that the configuration files are owned by root and not writable
/// by group or others.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        let failures: Vec<String> = config
            .files
            .iter()
            .filter_map(|path| utils::file_failure(ctx, path, true, 0o022))
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

/// Check that the remote control private keys are not accessible to
/// others.
pub fn check_key_permissions(ctx: &Ctx) -> check::CheckReturn {
    UNBOUND_CONFIG.with(ctx, |config| {
        let mut paths: Vec<PathBuf> = ["control-key-file", "server-key-file"]
            .iter()
            .filter_map(|key| config.get("remote-control", key))
            .map(PathBuf::from)
            .collect();
        paths.extend(CONTROL_KEY_FILES.iter().map(PathBuf::from));
        paths.sort();
        paths.dedup();
        let failures: Vec<String> = paths
            .iter()
            .filter(|path| ctx.metadata(path).is_ok())
            .filter_map(|path| utils::file_failure(ctx, path, false, 0o007))
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_comment() {
        assert_eq!(strip_comment("a: b # c"), "a: b ");
        assert_eq!(strip_comment("a: \"b#c\""), "a: \"b#c\"");
    }

    #[test]
    fn test_local_interface() {
        assert!(local_interface("127.0.0.1"));
        assert!(local_interface("::1"));
        assert!(local_interface("/run/unbound.ctl"));
        assert!(!local_interface("0.0.0.0"));
        assert!(!local_interface("192.168.1.1@8953"));
    }
}
