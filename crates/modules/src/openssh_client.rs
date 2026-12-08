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
use std::ffi::{CStr, CString};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process;
use std::process::Stdio;

use crate::utils;
use raudit_core::check;
use raudit_core::check::State;
use raudit_core::config;
use raudit_core::log_debug;

use crate::openssh_server::{format_version, parse_sshd_version};

/// System-wide OpenSSH client configuration file.
const SSH_CONFIG_PATH: &str = "/etc/ssh/ssh_config";

/// Host name used to resolve the effective client configuration. `.invalid`
/// is reserved (RFC 2606) so it never matches a real `Host` block, giving the
/// configuration applied to any host by default.
const SSH_PROBE_HOST: &str = "raudit.invalid";

/// `PATH` given to `ssh` when run as another user, the environment is cleared.
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

static SSH_CONFIG: State<SshConfigs> = State::new("ssh client config");
static SSH_VERSION: State<SshVersion> = State::new("ssh client version");

/// OpenSSH client (ssh) version, as `(major, minor, patch)`.
type SshVersion = (u32, u32, u32);

/// OpenSSH client (ssh) configuration.
type SshConfig = HashMap<String, String>;

/// Effective OpenSSH client configurations: system-wide, and per audited user.
struct SshConfigs {
    /// System-wide configuration, from `/etc/ssh/ssh_config` only.
    system: SshConfig,
    /// Effective configuration of each audited user, `None` when the user
    /// has no `~/.ssh/config` and so uses the system one, or the reason it
    /// could not be collected.
    users: Vec<(String, Result<Option<SshConfig>, String>)>,
}

/// Account of an audited user.
struct Account {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
}

/// Skip if the OpenSSH client is not installed.
pub fn skip_no_ssh() -> bool {
    utils::which("ssh").is_none()
}

/// Parse OpenSSH client configuration from `ssh -G` command stdout.
fn parse_ssh_config(ssh_g: &str) -> SshConfig {
    ssh_g
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(key, value)| (key.to_lowercase(), value.to_string()))
        })
        .collect()
}

/// Run `cmd` (an `ssh -G` invocation) and parse its output.
fn run_ssh_g(mut cmd: process::Command) -> Result<SshConfig, String> {
    cmd.stdin(Stdio::null());
    cmd.args(["-G", SSH_PROBE_HOST]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `ssh -G`: {}", err))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`ssh -G` {}", output.status)
        } else {
            format!("`ssh -G` {}: {}", output.status, stderr)
        });
    }

    Ok(parse_ssh_config(&String::from_utf8_lossy(&output.stdout)))
}

/// Get the system-wide OpenSSH client configuration by running `ssh -G`.
///
/// The system configuration file is passed explicitly with `-F` so the
/// auditing user's own `~/.ssh/config` does not change the result.
fn get_system_ssh_config() -> Result<SshConfig, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("ssh");
    if Path::new(SSH_CONFIG_PATH).rooted().exists() {
        cmd.args(["-F", SSH_CONFIG_PATH]);
    } else {
        cmd.args(["-F", "/dev/null"]);
    }
    run_ssh_g(cmd)
}

/// Get the effective OpenSSH client configuration of `account`, as `ssh`
/// resolves it when run by that user: `~/.ssh/config` first (with its
/// `Include`), then `/etc/ssh/ssh_config`.
///
/// `ssh` finds the user configuration from its real uid, not from `$HOME`, so
/// it is run as that user when it is not the current one, which needs root.
fn get_user_ssh_config(account: &Account) -> Result<SshConfig, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("ssh");
    // SAFETY: geteuid has no preconditions and cannot fail.
    if account.uid != unsafe { libc::geteuid() } {
        cmd.uid(account.uid)
            .gid(account.gid)
            .env_clear()
            .env("HOME", &account.home)
            .env("USER", &account.name)
            .env("LOGNAME", &account.name)
            .env("PATH", SAFE_PATH)
            .current_dir("/");
    }
    run_ssh_g(cmd)
}

/// Look a user up in the system user database (`/etc/passwd`, LDAP...).
fn lookup_user(name: &str) -> Result<Account, String> {
    let cname = CString::new(name).map_err(|_| format!("invalid user name `{}`", name))?;
    // SAFETY: getpwnam returns NULL or a pointer to static storage, read
    // immediately. Users are resolved once, before checks run in parallel.
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if pw.is_null() {
        return Err(format!("unknown user `{}`", name));
    }
    // SAFETY: pw is non-NULL and its strings are NUL terminated.
    let (uid, gid, home) = unsafe {
        (
            (*pw).pw_uid,
            (*pw).pw_gid,
            CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned(),
        )
    };
    Ok(Account {
        name: name.to_string(),
        uid,
        gid,
        home,
    })
}

/// Name of the user running the process.
fn current_user_name() -> Option<String> {
    // SAFETY: see lookup_user.
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if pw.is_null() {
            return None;
        }
        Some(CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned())
    }
}

/// Users whose own configuration is audited: `--user`, else the user who
/// ran `sudo`, else the current user when not root.
fn audited_user_names() -> Vec<String> {
    if let Some(users) = config::audit_users() {
        return users.to_vec();
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } == 0 {
        return std::env::var("SUDO_USER")
            .ok()
            .filter(|user| !user.is_empty() && user != "root")
            .into_iter()
            .collect();
    }
    current_user_name().into_iter().collect()
}

/// Collect the system-wide and per-user OpenSSH client configurations.
fn get_ssh_configs() -> Result<SshConfigs, String> {
    let system = get_system_ssh_config()?;

    let mut users = Vec::new();
    for name in audited_user_names() {
        let config = lookup_user(&name).and_then(|account| {
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid = unsafe { libc::geteuid() };
            if account.uid != euid && euid != 0 {
                return Err(format!(
                    "root is required to audit the configuration of user `{}`",
                    account.name
                ));
            }
            let user_config = Path::new(&account.home).join(".ssh/config");
            if !user_config.rooted().exists() {
                log_debug!(
                    "no `{}`, user `{}` uses the system config",
                    user_config.display(),
                    name
                );
                return Ok(None);
            }
            get_user_ssh_config(&account).map(Some)
        });
        users.push((name, config));
    }

    Ok(SshConfigs { system, users })
}

/// Init the OpenSSH client configurations by running `ssh -G`.
pub fn init_ssh_config() {
    SSH_CONFIG.init(get_ssh_configs);
}

/// Run `check` on the effective configuration of each audited user, and
/// merge the results: the worst state wins, and each message is prefixed with
/// its scope.
///
/// `ssh` reads `~/.ssh/config` before `/etc/ssh/ssh_config` and the first
/// value obtained wins, so a user configuration overrides the system one: a
/// weak system default fixed in the user configuration does not fail. Users
/// without a `~/.ssh/config` use the system configuration. Without any audited
/// user (root without sudo nor `--user`), the system configuration is checked.
fn check_all_scopes<F>(configs: &SshConfigs, key: &str, check: F) -> check::CheckReturn
where
    F: Fn(Option<&String>) -> check::CheckReturn,
{
    // Users with their own configuration, the others share the system one.
    let own: Vec<_> = configs
        .users
        .iter()
        .filter(|(_, config)| !matches!(config, Ok(None)))
        .collect();
    let uses_system = configs.users.is_empty() || own.len() < configs.users.len();

    let mut results = Vec::new();
    if uses_system {
        results.push(("system".to_string(), check(configs.system.get(key))));
    }
    for (name, config) in own {
        let scope = format!("user {}", name);
        match config {
            Ok(Some(config)) => results.push((scope, check(config.get(key)))),
            Ok(None) => (),
            Err(err) => results.push((scope, (check::CheckState::Warning, Some(err.clone())))),
        }
    }

    // The system configuration alone keeps its message unchanged.
    if results.len() == 1
        && results[0].0 == "system"
        && let Some((_, ret)) = results.pop()
    {
        return ret;
    }

    let rank = |state: &check::CheckState| match state {
        check::CheckState::Pass => 0,
        check::CheckState::Unknown => 1,
        check::CheckState::Warning => 2,
        check::CheckState::Fail => 3,
    };
    let state = match results.iter().map(|(_, (state, _))| rank(state)).max() {
        Some(3) => check::CheckState::Fail,
        Some(2) => check::CheckState::Warning,
        Some(1) => check::CheckState::Unknown,
        _ => check::CheckState::Pass,
    };

    let messages: Vec<String> = results
        .into_iter()
        .filter(|(_, (state, _))| *state != check::CheckState::Pass)
        .filter_map(|(scope, (_, message))| message.map(|msg| format!("{}: {}", scope, msg)))
        .collect();
    let message = if messages.is_empty() {
        None
    } else {
        Some(messages.join("; "))
    };
    (state, message)
}

/// Get the OpenSSH client version by running `ssh -V`.
fn get_ssh_version() -> Result<SshVersion, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("ssh");
    cmd.stdin(Stdio::null());
    cmd.arg("-V");

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `ssh -V`: {}", err))?;

    if !output.status.success() {
        return Err(format!("`ssh -V` {}", output.status));
    }

    // `ssh -V` writes the version to stderr, accept stdout too.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    parse_sshd_version(&stderr)
        .or_else(|| parse_sshd_version(&stdout))
        .ok_or_else(|| format!("failed to parse `ssh -V` output: `{}`", stderr.trim()))
}

/// Version of the installed OpenSSH client, as `(major, minor, patch)`.
pub fn ssh_version() -> Result<SshVersion, String> {
    SSH_VERSION.init(get_ssh_version);
    SSH_VERSION.try_get().copied()
}

/// Skip a check when the installed OpenSSH client is older than `version`.
pub fn skip_ssh_before(version: SshVersion) -> bool {
    match ssh_version() {
        Ok(installed) => installed < version,
        Err(err) => {
            log_debug!("ssh version not available, keeping the check: {err}");
            false
        }
    }
}

/// Check that the installed OpenSSH client is `version` or newer.
pub fn check_ssh_version_since(version: SshVersion) -> check::CheckReturn {
    match ssh_version() {
        Ok(installed) => {
            if installed >= version {
                (check::CheckState::Pass, Some(format_version(installed)))
            } else {
                (
                    check::CheckState::Fail,
                    Some(format!(
                        "{} < {}.{}",
                        format_version(installed),
                        version.0,
                        version.1
                    )),
                )
            }
        }
        Err(err) => (check::CheckState::Warning, Some(err)),
    }
}

/// Check an OpenSSH client configuration value, system-wide and for each
/// audited user.
pub fn check_ssh_config(key: &str, value: &str) -> check::CheckReturn {
    let key = key.to_lowercase();
    SSH_CONFIG.with(|configs| {
        check_all_scopes(configs, &key, |val| match val {
            Some(val) if val == value => (check::CheckState::Pass, None),
            Some(val) => (
                check::CheckState::Fail,
                Some(format!("`{}` != `{}`", val, value)),
            ),
            None => (
                check::CheckState::Fail,
                Some(format!("`{}` not reported by `ssh -G`", key)),
            ),
        })
    })
}

/// Check that a comma-separated algorithm list of the OpenSSH client
/// configuration only contains algorithms from `allowed`, system-wide and for
/// each audited user.
///
/// `allowed` is an "at most" list: algorithms from it may be missing, but any
/// algorithm not in it makes the check fail.
pub fn check_ssh_config_algos(key: &str, allowed: &str) -> check::CheckReturn {
    let key = key.to_lowercase();
    SSH_CONFIG.with(|configs| {
        check_all_scopes(configs, &key, |val| match val {
            Some(val) => utils::check_algos_value(val, allowed),
            None => (
                check::CheckState::Fail,
                Some(format!("`{}` not reported by `ssh -G`", key)),
            ),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ssh_config() {
        let config = parse_ssh_config(
            "user root\nHashKnownHosts yes\nciphers aes128-ctr,aes256-ctr\nsendenv LANG LC_*\n",
        );
        assert_eq!(
            config.get("hashknownhosts").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            config.get("ciphers").map(String::as_str),
            Some("aes128-ctr,aes256-ctr")
        );
        assert_eq!(config.get("sendenv").map(String::as_str), Some("LANG LC_*"));
    }

    /// User case: name and `Ok(None)` (no `~/.ssh/config`), `Ok(Some(kvs))`
    /// or an error.
    type UserCase<'a> = (&'a str, Result<Option<Vec<(&'a str, &'a str)>>, &'a str>);

    fn configs(system: &[(&str, &str)], users: Vec<UserCase>) -> SshConfigs {
        let to_map = |kvs: &[(&str, &str)]| {
            kvs.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<SshConfig>()
        };
        SshConfigs {
            system: to_map(system),
            users: users
                .into_iter()
                .map(|(name, cfg)| {
                    (
                        name.to_string(),
                        cfg.map(|kvs| kvs.map(|kvs| to_map(&kvs)))
                            .map_err(str::to_string),
                    )
                })
                .collect(),
        }
    }

    fn eq_yes(val: Option<&String>) -> check::CheckReturn {
        match val {
            Some(v) if v == "yes" => (check::CheckState::Pass, None),
            Some(v) => (check::CheckState::Fail, Some(format!("`{}`", v))),
            None => (check::CheckState::Fail, Some("missing".to_string())),
        }
    }

    #[test]
    fn test_check_all_scopes_system_only() {
        let c = configs(&[("k", "no")], vec![]);
        assert_eq!(
            check_all_scopes(&c, "k", eq_yes),
            (check::CheckState::Fail, Some("`no`".to_string()))
        );
    }

    #[test]
    fn test_check_all_scopes_user_without_config_uses_system() {
        let c = configs(&[("k", "no")], vec![("alice", Ok(None))]);
        assert_eq!(
            check_all_scopes(&c, "k", eq_yes),
            (check::CheckState::Fail, Some("`no`".to_string()))
        );
    }

    #[test]
    fn test_check_all_scopes_user_fixes_weak_system() {
        let c = configs(
            &[("k", "no")],
            vec![("alice", Ok(Some(vec![("k", "yes")])))],
        );
        assert_eq!(
            check_all_scopes(&c, "k", eq_yes),
            (check::CheckState::Pass, None)
        );
    }

    #[test]
    fn test_check_all_scopes_user_override_fails() {
        let c = configs(
            &[("k", "yes")],
            vec![("alice", Ok(Some(vec![("k", "no")])))],
        );
        assert_eq!(
            check_all_scopes(&c, "k", eq_yes),
            (
                check::CheckState::Fail,
                Some("user alice: `no`".to_string())
            )
        );
    }

    #[test]
    fn test_check_all_scopes_user_error_is_warning() {
        let c = configs(&[("k", "yes")], vec![("bob", Err("denied"))]);
        assert_eq!(
            check_all_scopes(&c, "k", eq_yes),
            (
                check::CheckState::Warning,
                Some("user bob: denied".to_string())
            )
        );
    }

    #[test]
    fn test_check_all_scopes_mixed_users() {
        let c = configs(
            &[("k", "no")],
            vec![
                ("alice", Ok(Some(vec![("k", "yes")]))),
                ("bob", Ok(None)),
                ("carol", Err("denied")),
            ],
        );
        assert_eq!(
            check_all_scopes(&c, "k", eq_yes),
            (
                check::CheckState::Fail,
                Some("system: `no`; user carol: denied".to_string())
            )
        );
    }
}
