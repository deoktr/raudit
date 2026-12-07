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

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process;
use std::process::Stdio;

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
        config.insert(name, value);
    }
}

/// Read the first existing Redis configuration file.
fn get_redis_config() -> Result<RedisConfig, String> {
    let path = REDIS_CONF_PATHS
        .iter()
        .find(|path| Path::new(path).is_file())
        .ok_or_else(|| format!("no configuration file in: {}", REDIS_CONF_PATHS.join(", ")))?;
    let content =
        fs::read_to_string(path).map_err(|err| format!("failed to read {:?}: {}", path, err))?;

    let mut config = RedisConfig::new();
    parse_redis_config(
        &content,
        &mut config,
        &|include| fs::read_to_string(include).ok(),
        0,
    );
    Ok(config)
}

/// Init the Redis configuration.
pub fn init_redis_config() {
    REDIS_CONFIG.init(get_redis_config);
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

/// Shared libraries `redis-server` is linked against, from `ldd`.
fn linked_libraries(binary: &Path) -> Result<Vec<String>, String> {
    let output = process::Command::new("ldd")
        .stdin(Stdio::null())
        .arg(binary)
        .output()
        .map_err(|err| format!("failed to run `ldd`: {}", err))?;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text
        .lines()
        .filter_map(|line| {
            // `libssl.so.3 => /usr/lib/libssl.so.3 (0x...)`
            line.split_once("=>")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .map(str::to_string)
        })
        .collect())
}

/// Find the TLS library version string compiled in a library file, such as
/// `OpenSSL 3.5.1 1 Jul 2025`.
fn library_version_in(content: &[u8]) -> Option<TlsLibrary> {
    let pattern = regex::bytes::Regex::new(r"(OpenSSL|LibreSSL) \d+\.\d+\.\d+").ok()?;
    pattern
        .find(content)
        .and_then(|found| tls::parse_library(&String::from_utf8_lossy(found.as_bytes())))
}

/// Get the TLS library `redis-server` is linked against, its version is read
/// from the version string embedded in libssl or libcrypto.
fn get_redis_tls_library() -> Result<TlsLibrary, String> {
    let binary = utils::which("redis-server").ok_or("redis-server not found")?;
    let libraries: Vec<String> = linked_libraries(&binary)?
        .into_iter()
        .filter(|path| {
            let name = Path::new(path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            name.starts_with("libssl") || name.starts_with("libcrypto")
        })
        .collect();
    if libraries.is_empty() {
        return Ok(TlsLibrary::Unknown(
            "redis-server is not linked against a TLS library".to_string(),
        ));
    }
    for path in &libraries {
        if let Ok(content) = fs::read(path)
            && let Some(library) = library_version_in(&content)
        {
            return Ok(library);
        }
    }
    Ok(TlsLibrary::Unknown(format!(
        "unknown TLS library in: {}",
        libraries.join(", ")
    )))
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
    fn test_protocols() {
        assert_eq!(protocols(&parse("")), vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(
            protocols(&parse("tls-protocols \"TLSv1 TLSv1.2\"\n")),
            vec!["TLSv1", "TLSv1.2"]
        );
    }

    #[test]
    fn test_library_version_in() {
        assert_eq!(
            library_version_in(b"\0\0junk\0OpenSSL 3.5.1 1 Jul 2025\0"),
            Some(TlsLibrary::OpenSsl(3, 5))
        );
        assert_eq!(library_version_in(b"nothing"), None);
    }
}
