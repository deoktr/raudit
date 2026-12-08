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

//! Redis server configuration and TLS library collection.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::cell::RefCell;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::tls::{self, TlsLibrary, curve_list_has_mlkem, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Configuration files used by the distribution packages, first found wins.
const REDIS_CONF_PATHS: [&str; 2] = ["/etc/redis/redis.conf", "/etc/redis.conf"];

/// Maximum `include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 8;

/// Effective Redis configuration, lowercase directive name to its last value.
type RedisConfig = HashMap<String, String>;

static REDIS_CONFIG: State<RedisConfig> = State::new("redis configuration");
/// Configuration files read: the main one and its includes.
static REDIS_CONFIG_FILES: State<Vec<PathBuf>> = State::new("redis configuration files");
static REDIS_TLS_LIBRARY: State<TlsLibrary> = State::new("redis TLS library");

/// Skip if Redis is not installed.
pub fn skip_no_redis() -> bool {
    utils::which("redis-server").is_none()
}

/// Split a configuration line in arguments, honoring single and double
/// quotes like the Redis `sdssplitargs`.
fn split_args(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_arg = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => current.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_arg = true;
            }
            None if c.is_whitespace() => {
                if in_arg {
                    args.push(std::mem::take(&mut current));
                    in_arg = false;
                }
            }
            None => {
                current.push(c);
                in_arg = true;
            }
        }
    }
    if in_arg {
        args.push(current);
    }
    args
}

/// Parse a configuration file content into `config`, a later directive
/// overrides an earlier one, as in Redis. `include` directives are followed
/// through `read`.
fn parse_redis_config(
    content: &str,
    config: &mut RedisConfig,
    read: &dyn Fn(&str) -> Option<String>,
    depth: usize,
) {
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut args = split_args(line).into_iter();
        let Some(name) = args.next() else { continue };
        let name = name.to_ascii_lowercase();
        let value = args.collect::<Vec<_>>().join(" ");

        if name == "include" {
            if depth < MAX_INCLUDE_DEPTH
                && let Some(included) = read(&value)
            {
                parse_redis_config(&included, config, read, depth + 1);
            }
            continue;
        }
        // `user` is repeated, one per ACL user, keep every line
        if name == "user"
            && let Some(users) = config.get_mut("user")
        {
            users.push('\n');
            users.push_str(&value);
            continue;
        }
        config.insert(name, value);
    }
}

/// Read the first existing Redis configuration file, return it with the
/// list of files read.
fn read_redis_config() -> Result<(RedisConfig, Vec<PathBuf>), String> {
    let path = REDIS_CONF_PATHS
        .iter()
        .find(|path| Path::new(path).rooted().is_file())
        .ok_or_else(|| format!("no configuration file in: {}", REDIS_CONF_PATHS.join(", ")))?;
    let content = rootfs::read_to_string(path)
        .map_err(|err| format!("failed to read {:?}: {}", path, err))?;

    let files = RefCell::new(vec![PathBuf::from(path)]);
    let mut config = RedisConfig::new();
    parse_redis_config(
        &content,
        &mut config,
        &|include| {
            let content = rootfs::read_to_string(include).ok()?;
            files.borrow_mut().push(PathBuf::from(include));
            Some(content)
        },
        0,
    );
    let mut files = files.into_inner();
    files.sort();
    files.dedup();
    Ok((config, files))
}

fn get_redis_config() -> Result<RedisConfig, String> {
    read_redis_config().map(|(config, _)| config)
}

fn get_redis_config_files() -> Result<Vec<PathBuf>, String> {
    read_redis_config().map(|(_, files)| files)
}

/// Init the Redis configuration.
pub fn init_redis_config() {
    REDIS_CONFIG.init(get_redis_config);
}

/// Init the list of Redis configuration files.
pub fn init_redis_config_files() {
    REDIS_CONFIG_FILES.init(get_redis_config_files);
}

/// Uid of the `redis` user from `/etc/passwd`.
fn redis_uid() -> Option<u32> {
    rootfs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            (fields.next() == Some("redis"))
                .then(|| fields.nth(1).and_then(|uid| uid.parse().ok()))
                .flatten()
        })
}

/// Failure message of a configuration file not owned by root or the server
/// user, writable by its group or accessible by others: it holds the
/// `requirepass` and `masterauth` passwords.
fn config_file_failure(
    path: &Path,
    uid: u32,
    mode: u32,
    server_uid: Option<u32>,
) -> Option<String> {
    if uid != 0 && Some(uid) != server_uid {
        Some(format!("`{}` is owned by uid {}", path.display(), uid))
    } else if mode & 0o027 != 0 {
        Some(format!("`{}` has permissions {:o}", path.display(), mode))
    } else {
        None
    }
}

fn result_list(failures: Vec<String>) -> check::CheckReturn {
    result(failures.is_empty(), || failures.join(", "))
}

/// Check the owner and permissions of the configuration files.
pub fn check_config_permissions() -> check::CheckReturn {
    let server_uid = redis_uid();
    REDIS_CONFIG_FILES.with(|files| {
        result_list(
            files
                .iter()
                .filter_map(|path| match rootfs::metadata(path) {
                    Ok(metadata) => config_file_failure(
                        path,
                        metadata.uid(),
                        metadata.mode() & 0o7777,
                        server_uid,
                    ),
                    Err(err) => Some(format!("`{}`: {}", path.display(), err)),
                })
                .collect(),
        )
    })
}

/// Check that the TLS private key files are not accessible by other users,
/// nor writable by their group.
pub fn check_key_permissions() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| {
        let mut paths: Vec<&str> = ["tls-key-file", "tls-client-key-file"]
            .iter()
            .filter_map(|name| value(config, name))
            .filter(|path| !path.is_empty())
            .collect();
        paths.dedup();
        result_list(
            paths
                .iter()
                .filter_map(|path| match rootfs::metadata(path) {
                    Ok(metadata) => {
                        let mode = metadata.mode() & 0o777;
                        (mode & 0o037 != 0)
                            .then(|| format!("`{}` has permissions {:o}", path, mode))
                    }
                    Err(err) => Some(format!("`{}`: {}", path, err)),
                })
                .collect(),
        )
    })
}

/// Value of a directive, `None` when unset.
fn value<'a>(config: &'a RedisConfig, name: &str) -> Option<&'a str> {
    config.get(name).map(String::as_str)
}

/// Whether a port directive value opens a listener, `0` disables it.
fn port_enabled(value: Option<&str>, default: bool) -> bool {
    value.map_or(default, |port| port.trim() != "0")
}

/// Whether the server listens with TLS, `tls-port` is unset by default.
fn tls_enabled(config: &RedisConfig) -> bool {
    port_enabled(value(config, "tls-port"), false)
}

/// Run `checker` on the configuration of a server with TLS enabled, fail
/// when TLS is disabled since no setting can then apply.
fn with_tls<F>(checker: F) -> check::CheckReturn
where
    F: FnOnce(&RedisConfig) -> check::CheckReturn,
{
    REDIS_CONFIG.with(|config| {
        if tls_enabled(config) {
            checker(config)
        } else {
            (
                check::CheckState::Fail,
                Some("TLS is disabled, `tls-port` is not set".to_string()),
            )
        }
    })
}

fn result(ok: bool, fail_message: impl FnOnce() -> String) -> check::CheckReturn {
    if ok {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(fail_message()))
    }
}

/// Check that a TLS listener is configured.
pub fn check_tls_enabled() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| result(tls_enabled(config), || "`tls-port` is not set".to_string()))
}

/// Check that the plaintext listener is disabled, `port` defaults to 6379.
pub fn check_plaintext_disabled() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| {
        let port = value(config, "port");
        result(!port_enabled(port, true), || {
            format!("plaintext port `{}` is open", port.unwrap_or("6379"))
        })
    })
}

/// Protocols enabled by a `tls-protocols` value, Redis enables TLSv1.2 and
/// TLSv1.3 when unset.
fn protocols(config: &RedisConfig) -> Vec<String> {
    value(config, "tls-protocols").map_or_else(
        || vec!["TLSv1.2".to_string(), "TLSv1.3".to_string()],
        |value| value.split_whitespace().map(str::to_string).collect(),
    )
}

/// Check that no protocol older than TLS 1.2 is enabled.
pub fn check_no_weak_protocols() -> check::CheckReturn {
    with_tls(|config| {
        let weak: Vec<String> = protocols(config)
            .into_iter()
            .filter(|protocol| {
                tls::WEAK_PROTOCOLS
                    .iter()
                    .any(|weak| protocol.eq_ignore_ascii_case(weak))
            })
            .collect();
        result(weak.is_empty(), || {
            format!("weak protocols enabled: `{}`", weak.join("`, `"))
        })
    })
}

/// Check that TLS 1.3 is enabled, the hybrid ML-KEM groups only exist in it.
pub fn check_tls13_enabled() -> check::CheckReturn {
    with_tls(|config| {
        let protocols = protocols(config);
        result(
            protocols.iter().any(|p| p.eq_ignore_ascii_case("TLSv1.3")),
            || format!("TLSv1.3 not in `tls-protocols {}`", protocols.join(" ")),
        )
    })
}

/// Check that the TLS 1.2 cipher list enables no weak cipher, unset uses
/// the OpenSSL defaults which exclude them.
pub fn check_no_weak_ciphers() -> check::CheckReturn {
    with_tls(|config| {
        let weak = value(config, "tls-ciphers")
            .map(weak_ciphers)
            .unwrap_or_default();
        result(weak.is_empty(), || {
            format!("weak ciphers enabled: `{}`", weak.join("`, `"))
        })
    })
}

/// Check that the server cipher preference is used.
pub fn check_prefer_server_ciphers() -> check::CheckReturn {
    with_tls(|config| {
        let current = value(config, "tls-prefer-server-ciphers");
        result(
            current.is_some_and(|v| v.eq_ignore_ascii_case("yes")),
            || {
                format!(
                    "`tls-prefer-server-ciphers` is `{}`",
                    current.unwrap_or("no (default)")
                )
            },
        )
    })
}

/// Check that clients must present a certificate, the default.
pub fn check_auth_clients() -> check::CheckReturn {
    with_tls(|config| {
        let current = value(config, "tls-auth-clients").unwrap_or("yes");
        result(current.eq_ignore_ascii_case("yes"), || {
            format!("`tls-auth-clients` is `{}`", current)
        })
    })
}

/// Check that a replica connects to its master with TLS, passes when the
/// server is not a replica.
pub fn check_tls_replication() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| {
        let master = value(config, "replicaof").or(value(config, "slaveof"));
        let Some(master) = master else {
            return (check::CheckState::Pass, Some("not a replica".to_string()));
        };
        let current = value(config, "tls-replication");
        result(
            current.is_some_and(|v| v.eq_ignore_ascii_case("yes")),
            || format!("replica of `{}` without `tls-replication yes`", master),
        )
    })
}

/// Check that the cluster bus uses TLS, passes when cluster mode is off.
pub fn check_tls_cluster() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| {
        if !value(config, "cluster-enabled").is_some_and(|v| v.eq_ignore_ascii_case("yes")) {
            return (
                check::CheckState::Pass,
                Some("cluster mode disabled".to_string()),
            );
        }
        let current = value(config, "tls-cluster");
        result(
            current.is_some_and(|v| v.eq_ignore_ascii_case("yes")),
            || "cluster bus without `tls-cluster yes`".to_string(),
        )
    })
}

/// Check that protected mode is not disabled, it is on by default.
pub fn check_protected_mode() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| {
        let current = value(config, "protected-mode").unwrap_or("yes");
        result(current.eq_ignore_ascii_case("yes"), || {
            format!("`protected-mode` is `{}`", current)
        })
    })
}

/// Wildcard addresses of a `bind` value, an optional address (`-` prefix)
/// counts too.
fn wildcard_binds(bind: &str) -> Vec<&str> {
    bind.split_whitespace()
        .filter(|addr| matches!(addr.trim_start_matches('-'), "*" | "0.0.0.0" | "::" | "::*"))
        .collect()
}

/// Check that Redis binds to specific addresses, unset listens everywhere.
pub fn check_bind() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| match value(config, "bind") {
        None => (
            check::CheckState::Fail,
            Some("`bind` is not set, listening on every interface".to_string()),
        ),
        Some(bind) => {
            let wildcards = wildcard_binds(bind);
            result(wildcards.is_empty(), || {
                format!(
                    "`bind` has wildcard addresses: `{}`",
                    wildcards.join("`, `")
                )
            })
        }
    })
}

/// Whether the `default` user needs a password, from its ACL rules in
/// order. The user starts `on` and `nopass`, unless `requirepass` gave it a
/// password.
fn default_user_protected(requirepass: bool, rules: &[&str]) -> bool {
    let mut on = true;
    let mut nopass = !requirepass;
    for rule in rules {
        match rule.to_ascii_lowercase().as_str() {
            "on" => on = true,
            "off" => on = false,
            "nopass" => nopass = true,
            "resetpass" => nopass = false,
            "reset" => {
                on = false;
                nopass = false;
            }
            r if r.starts_with('>') || r.starts_with('#') => nopass = false,
            _ => {}
        }
    }
    !on || !nopass
}

/// ACL rules of the `default` user in `user` lines, configuration or ACL
/// file format.
fn default_user_rules(lines: &str) -> Vec<&str> {
    lines
        .lines()
        .map(|line| line.trim().strip_prefix("user ").unwrap_or(line.trim()))
        .filter_map(|line| line.strip_prefix("default "))
        .flat_map(str::split_whitespace)
        .collect()
}

/// Check that clients must authenticate: `requirepass` or an ACL disabling
/// the passwordless `default` user. An `aclfile` replaces the `user`
/// directives.
pub fn check_authentication() -> check::CheckReturn {
    REDIS_CONFIG.with(|config| {
        let requirepass = value(config, "requirepass").is_some_and(|p| !p.is_empty());
        let acl = match value(config, "aclfile") {
            Some(path) => match rootfs::read_to_string(path) {
                Ok(content) => content,
                Err(err) => {
                    return (
                        check::CheckState::Warning,
                        Some(format!("failed to read `{}`: {}", path, err)),
                    );
                }
            },
            None => value(config, "user").unwrap_or_default().to_string(),
        };
        result(
            default_user_protected(requirepass, &default_user_rules(&acl)),
            || "the `default` user has no password".to_string(),
        )
    })
}

/// Get the TLS library `redis-server` is linked against.
fn get_redis_tls_library() -> Result<TlsLibrary, String> {
    tls::linked_tls_library("redis-server")
}

/// Init the TLS library Redis runs with.
pub fn init_redis_tls_library() {
    REDIS_TLS_LIBRARY.init(get_redis_tls_library);
}

/// Check that Redis runs with a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    REDIS_TLS_LIBRARY.with(|library| {
        if library.supports_mlkem() {
            (check::CheckState::Pass, Some(library.name()))
        } else {
            (
                check::CheckState::Fail,
                Some(format!(
                    "`{}` has no ML-KEM hybrid key exchange support",
                    library.name()
                )),
            )
        }
    })
}

/// Check that the key exchange groups offer an ML-KEM hybrid group, an unset
/// `tls-groups` uses the TLS library defaults.
pub fn check_groups_pqc() -> check::CheckReturn {
    with_tls(|config| match value(config, "tls-groups") {
        Some(groups) => result(curve_list_has_mlkem(groups), || {
            format!("no ML-KEM hybrid group in `tls-groups {}`", groups)
        }),
        None => {
            let library = REDIS_TLS_LIBRARY.try_get().ok();
            result(library.is_some_and(TlsLibrary::mlkem_by_default), || {
                format!(
                    "`tls-groups` unset and `{}` offers no ML-KEM hybrid group by default",
                    library.map_or_else(|| "unknown TLS library".to_string(), TlsLibrary::name)
                )
            })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> RedisConfig {
        let mut config = RedisConfig::new();
        parse_redis_config(
            content,
            &mut config,
            &|path| (path == "/etc/redis/tls.conf").then(|| "tls-port 6380\nport 0\n".to_string()),
            0,
        );
        config
    }

    #[test]
    fn test_split_args() {
        assert_eq!(
            split_args(r#"tls-protocols "TLSv1.2 TLSv1.3""#),
            vec!["tls-protocols", "TLSv1.2 TLSv1.3"]
        );
        assert_eq!(split_args("port  6379 "), vec!["port", "6379"]);
        assert_eq!(split_args("requirepass ''"), vec!["requirepass", ""]);
    }

    #[test]
    fn test_config_file_failure() {
        let path = Path::new("/etc/redis/redis.conf");
        assert_eq!(config_file_failure(path, 0, 0o640, Some(999)), None);
        assert_eq!(config_file_failure(path, 999, 0o600, Some(999)), None);
        assert!(config_file_failure(path, 0, 0o644, Some(999)).is_some());
        assert!(config_file_failure(path, 0, 0o660, Some(999)).is_some());
        assert!(config_file_failure(path, 1000, 0o640, Some(999)).is_some());
        assert!(config_file_failure(path, 999, 0o640, None).is_some());
    }

    #[test]
    fn test_parse_redis_config() {
        let config = parse(
            "# comment\nport 6379\nTLS-Groups X25519MLKEM768:X25519\ninclude /etc/redis/tls.conf\n",
        );
        assert_eq!(value(&config, "port"), Some("0"));
        assert_eq!(value(&config, "tls-port"), Some("6380"));
        assert_eq!(value(&config, "tls-groups"), Some("X25519MLKEM768:X25519"));
        assert!(tls_enabled(&config));
        assert!(!tls_enabled(&parse("port 6379\n")));
        assert!(!tls_enabled(&parse("tls-port 0\n")));
    }

    #[test]
    fn test_wildcard_binds() {
        assert!(wildcard_binds("127.0.0.1 -::1").is_empty());
        assert_eq!(wildcard_binds("* -::*"), vec!["*", "-::*"]);
        assert_eq!(wildcard_binds("0.0.0.0"), vec!["0.0.0.0"]);
    }

    #[test]
    fn test_default_user() {
        let config = parse("user default on nopass ~* +@all\nuser app on >pw\n");
        let users = value(&config, "user").unwrap();
        assert_eq!(
            default_user_rules(users),
            vec!["on", "nopass", "~*", "+@all"]
        );
        assert!(!default_user_protected(false, &[]));
        assert!(default_user_protected(true, &[]));
        assert!(!default_user_protected(true, &["nopass"]));
        assert!(default_user_protected(false, &["off"]));
        assert!(default_user_protected(false, &[">secret"]));
        assert!(default_user_protected(
            false,
            &default_user_rules("user default reset on #abc\n")
        ));
    }

    #[test]
    fn test_protocols() {
        assert_eq!(protocols(&parse("")), vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(
            protocols(&parse("tls-protocols \"TLSv1 TLSv1.2\"\n")),
            vec!["TLSv1", "TLSv1.2"]
        );
    }
}
