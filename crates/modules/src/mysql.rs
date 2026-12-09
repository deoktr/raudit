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
//! MySQL and MariaDB server configuration collection.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::tls::{self, TlsLibrary, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Main option files, read in this order, a later value overrides an
/// earlier one.
const CONF_PATHS: [&str; 2] = ["/etc/my.cnf", "/etc/mysql/my.cnf"];

/// Server binaries, searched in `$PATH` and in the sbin and libexec
/// directories where the packages install them.
const SERVER_BINARIES: [&str; 2] = ["mysqld", "mariadbd"];
const SERVER_DIRS: [&str; 3] = ["/usr/sbin", "/usr/libexec", "/usr/bin"];

/// Option groups read by the server.
const SERVER_GROUPS: [&str; 4] = ["mysqld", "server", "mariadb", "mariadbd"];

/// Maximum `!include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 10;

/// Option file with its ownership and permissions.
#[derive(Debug, Clone, PartialEq)]
pub struct FileMeta {
    pub path: PathBuf,
    pub mode: u32,
    pub uid: u32,
}

/// Effective server configuration.
#[derive(Debug, Default)]
pub struct MysqlConfig {
    /// Normalized option name (lowercase, `_` separated) to its last value,
    /// `None` for an option without value.
    options: HashMap<String, Option<String>>,
    /// Every option file read.
    files: Vec<FileMeta>,
    /// Whether the server is MariaDB, whose defaults differ from MySQL.
    mariadb: bool,
    /// Uid of the `mysql` user.
    server_uid: Option<u32>,
}

static MYSQL_CONFIG: State<MysqlConfig> = State::new("mysql configuration");

static MYSQL_TLS_LIBRARY: State<TlsLibrary> = State::new("mysql TLS library");

fn server_binary(name: &str) -> Option<PathBuf> {
    utils::which(name).or_else(|| {
        SERVER_DIRS
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| path.rooted().is_file())
    })
}

/// Get the TLS library of the server binary.
fn get_mysql_tls_library() -> Result<TlsLibrary, String> {
    let binary = SERVER_BINARIES
        .iter()
        .find_map(|name| server_binary(name))
        .ok_or_else(|| "mysqld not found".to_string())?;
    tls::linked_tls_library_of(&binary.rooted())
}

/// Init the TLS library the server runs with.
pub fn init_mysql_tls_library() {
    MYSQL_TLS_LIBRARY.init(get_mysql_tls_library);
}

/// Check that the server runs with a TLS library offering ML-KEM by default,
/// MySQL and MariaDB have no option to select the key exchange groups.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    MYSQL_TLS_LIBRARY.with(|library| {
        utils::pass_or_fail(library.mlkem_by_default(), || {
            format!(
                "`{}` offers no ML-KEM hybrid key exchange group by default",
                library.name()
            )
        })
    })
}

/// Skip if neither MySQL nor MariaDB server is installed.
pub fn skip_no_mysql() -> bool {
    SERVER_BINARIES
        .iter()
        .all(|name| server_binary(name).is_none())
}

/// Whether an option group applies to the server, version suffixed groups
/// such as `[mysqld-8.0]` or `[mariadb-10.11]` included.
fn is_server_group(group: &str) -> bool {
    let group = group.trim().to_ascii_lowercase();
    SERVER_GROUPS.iter().any(|name| {
        group == *name
            || group
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// Normalize an option name: lowercase, `-` as `_`, `loose_` dropped.
fn normalize(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase().replace('-', "_");
    match name.strip_prefix("loose_") {
        Some(stripped) => stripped.to_string(),
        None => name,
    }
}

/// Remove a trailing `#` comment and the quotes around a value.
fn clean_value(value: &str) -> String {
    let value = value.trim();
    if let Some(quote) = value.chars().next().filter(|c| *c == '"' || *c == '\'')
        && let Some(end) = value[1..].find(quote)
    {
        return value[1..=end].to_string();
    }
    let value = match value.find(" #").or_else(|| value.find("\t#")) {
        Some(index) => &value[..index],
        None if value.starts_with('#') => "",
        None => value,
    };
    value.trim().to_string()
}

/// `.cnf` files of an `!includedir` directory, sorted by name.
fn include_dir_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = rootfs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.rooted().is_file() && path.extension().is_some_and(|ext| ext == "cnf")
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// Parse an option file and its includes. Server group options are stored
/// in `options`, the path of every file read in `read_files`.
fn parse_option_file(
    path: &Path,
    options: &mut HashMap<String, Option<String>>,
    read_files: &mut Vec<PathBuf>,
    read: &dyn Fn(&Path) -> Option<String>,
    list_dir: &dyn Fn(&Path) -> Vec<PathBuf>,
    depth: usize,
) {
    let Some(content) = read(path) else { return };
    read_files.push(path.to_path_buf());
    let mut in_server_group = false;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        // includes apply whatever the current group
        if let Some(target) = line.strip_prefix("!includedir") {
            if depth < MAX_INCLUDE_DEPTH {
                for file in list_dir(Path::new(target.trim())) {
                    parse_option_file(&file, options, read_files, read, list_dir, depth + 1);
                }
            }
            continue;
        }
        if let Some(target) = line.strip_prefix("!include") {
            if depth < MAX_INCLUDE_DEPTH {
                let target = Path::new(target.trim());
                parse_option_file(target, options, read_files, read, list_dir, depth + 1);
            }
            continue;
        }
        if let Some(group) = line.strip_prefix('[') {
            in_server_group = group.split(']').next().is_some_and(is_server_group);
            continue;
        }
        if !in_server_group {
            continue;
        }
        let (name, value) = match line.split_once('=') {
            Some((name, value)) => (normalize(name), Some(clean_value(value))),
            None => (normalize(clean_value(line).as_str()), None),
        };
        if name.is_empty() {
            continue;
        }
        // `skip-x` and `disable-x` turn off the boolean `x`, `enable-x` turns
        // it on; `skip-grant-tables` and alike stay options of their own
        let enabled = value
            .as_deref()
            .is_none_or(|v| parse_bool(v) != Some(false));
        for (prefix, state) in [("skip_", "OFF"), ("disable_", "OFF"), ("enable_", "ON")] {
            if let Some(base) = name.strip_prefix(prefix)
                && enabled
            {
                options.insert(base.to_string(), Some(state.to_string()));
            }
        }
        options.insert(name, value);
    }
}

fn file_meta(path: &Path) -> Option<FileMeta> {
    rootfs::metadata(path).ok().map(|metadata| FileMeta {
        path: path.to_path_buf(),
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
    })
}

/// Uid of the `mysql` user from `/etc/passwd`.
fn mysql_uid() -> Option<u32> {
    rootfs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split(':');
            (fields.next() == Some("mysql"))
                .then(|| fields.nth(1).and_then(|uid| uid.parse().ok()))
                .flatten()
        })
}

fn get_mysql_config() -> Result<MysqlConfig, String> {
    let mut options = HashMap::new();
    let mut read_files = Vec::new();
    for path in CONF_PATHS {
        parse_option_file(
            Path::new(path),
            &mut options,
            &mut read_files,
            &|path| rootfs::read_to_string(path).ok(),
            &include_dir_files,
            0,
        );
    }
    if read_files.is_empty() {
        return Err(format!("no option file in: {}", CONF_PATHS.join(", ")));
    }
    read_files.dedup();
    Ok(MysqlConfig {
        options,
        files: read_files
            .iter()
            .filter_map(|path| file_meta(path))
            .collect(),
        mariadb: server_binary("mariadbd").is_some(),
        server_uid: mysql_uid(),
    })
}

/// Init the MySQL or MariaDB server configuration.
pub fn init_mysql_config() {
    MYSQL_CONFIG.init(get_mysql_config);
}

/// Parse a boolean option value.
fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" | "yes" | "force_plus_permanent" => Some(true),
        "0" | "off" | "false" | "no" => Some(false),
        _ => None,
    }
}

impl MysqlConfig {
    /// Value of an option, `Some("")` for an option set without value.
    fn get(&self, name: &str) -> Option<&str> {
        self.options
            .get(name)
            .map(|value| value.as_deref().unwrap_or(""))
    }

    /// Boolean option, an option without value is on.
    fn bool_option(&self, name: &str, default: bool) -> bool {
        match self.options.get(name) {
            Some(None) => true,
            Some(Some(value)) => parse_bool(value).unwrap_or(default),
            None => default,
        }
    }

    /// Enabled TLS protocols, `None` when `tls_version` is unset.
    fn tls_versions(&self) -> Option<Vec<String>> {
        self.get("tls_version").map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .collect()
        })
    }
}

fn result(ok: bool, fail_message: impl FnOnce() -> String) -> check::CheckReturn {
    if ok {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(fail_message()))
    }
}

/// Check that `skip-grant-tables` is not set.
pub fn check_grant_tables() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        result(!config.bool_option("skip_grant_tables", false), || {
            "`skip-grant-tables` is set".to_string()
        })
    })
}

/// Check that `LOAD DATA LOCAL` is disabled, on by default in MariaDB.
pub fn check_local_infile() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        result(
            !config.bool_option("local_infile", config.mariadb),
            || match config.get("local_infile") {
                Some(value) => format!("`local_infile` is `{}`", value),
                None => "`local_infile` is on by default in MariaDB".to_string(),
            },
        )
    })
}

/// Check that symbolic links are disabled, on by default in MariaDB.
pub fn check_symbolic_links() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        result(
            !config.bool_option("symbolic_links", config.mariadb),
            || match config.get("symbolic_links") {
                Some(value) => format!("`symbolic-links` is `{}`", value),
                None => "`symbolic-links` is on by default in MariaDB".to_string(),
            },
        )
    })
}

/// Check that file import and export is restricted to a directory, or
/// disabled with `NULL`. The MySQL packages default to
/// `/var/lib/mysql-files`, MariaDB to no restriction.
pub fn check_secure_file_priv() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| match config.get("secure_file_priv") {
        Some(value) => result(!value.is_empty(), || {
            "`secure-file-priv` is empty, files can be read and written anywhere".to_string()
        }),
        None => result(!config.mariadb, || {
            "`secure-file-priv` is unset, MariaDB does not restrict file access".to_string()
        }),
    })
}

/// Check that clients must connect with TLS or a local socket.
pub fn check_require_secure_transport() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        result(
            config.bool_option("require_secure_transport", false),
            || "`require-secure-transport` is off".to_string(),
        )
    })
}

/// Check that no protocol older than TLS 1.2 is enabled. MySQL 8.0.28+
/// enables only TLSv1.2 and TLSv1.3 when `tls_version` is unset, MariaDB
/// enables TLSv1.1 too in older releases.
pub fn check_no_weak_protocols() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| match config.tls_versions() {
        Some(versions) => {
            let weak: Vec<String> = versions
                .into_iter()
                .filter(|version| {
                    tls::WEAK_PROTOCOLS
                        .iter()
                        .any(|weak| version.eq_ignore_ascii_case(weak))
                })
                .collect();
            result(weak.is_empty(), || {
                format!("weak protocols enabled: `{}`", weak.join("`, `"))
            })
        }
        None => result(!config.mariadb, || {
            "`tls-version` is unset, older MariaDB releases enable TLSv1.1".to_string()
        }),
    })
}

/// Check that TLS 1.3 is enabled, it is when `tls_version` is unset.
pub fn check_tls13_enabled() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| match config.tls_versions() {
        Some(versions) => result(
            versions.iter().any(|v| v.eq_ignore_ascii_case("TLSv1.3")),
            || format!("TLSv1.3 not in `tls-version={}`", versions.join(",")),
        ),
        None => (check::CheckState::Pass, None),
    })
}

/// Check that the TLS 1.2 cipher list enables no weak cipher, unset uses
/// the server defaults which exclude them.
pub fn check_no_weak_ciphers() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        let weak = config
            .get("ssl_cipher")
            .map(weak_ciphers)
            .unwrap_or_default();
        result(weak.is_empty(), || {
            format!("weak ciphers enabled: `{}`", weak.join("`, `"))
        })
    })
}

/// Check that new passwords are not hashed with the SHA-1 based
/// `mysql_native_password` or the pre-4.1 hash.
pub fn check_password_hashing() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        let mut failures = Vec::new();
        if let Some(plugin) = config.get("default_authentication_plugin")
            && plugin.trim().eq_ignore_ascii_case("mysql_native_password")
        {
            failures.push(format!("`default-authentication-plugin` is `{}`", plugin));
        }
        if let Some(policy) = config.get("authentication_policy")
            && policy
                .split(',')
                .next()
                .is_some_and(|first| first.trim().eq_ignore_ascii_case("mysql_native_password"))
        {
            failures.push(format!("`authentication-policy` is `{}`", policy));
        }
        if let Some(old) = config.get("old_passwords")
            && !matches!(old.trim(), "0" | "")
            && parse_bool(old) != Some(false)
        {
            failures.push(format!("`old-passwords` is `{}`", old));
        }
        result(failures.is_empty(), || failures.join(", "))
    })
}

/// Check that user defined functions without the expected symbols can not
/// be loaded.
pub fn check_no_suspicious_udfs() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        result(!config.bool_option("allow_suspicious_udfs", false), || {
            "`allow-suspicious-udfs` is on".to_string()
        })
    })
}

/// Check that option files are owned by root or the `mysql` user, and not
/// writable by group or others.
pub fn check_config_permissions() -> check::CheckReturn {
    MYSQL_CONFIG.with(|config| {
        let failures: Vec<String> = config
            .files
            .iter()
            .filter_map(|file| {
                if file.uid != 0 && Some(file.uid) != config.server_uid {
                    Some(format!(
                        "`{}` is owned by uid {}",
                        file.path.display(),
                        file.uid
                    ))
                } else if file.mode & 0o022 != 0 {
                    Some(format!(
                        "`{}` has permissions {:o}",
                        file.path.display(),
                        file.mode
                    ))
                } else {
                    None
                }
            })
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(files: &[(&str, &str)]) -> (MysqlConfig, Vec<PathBuf>) {
        let files: HashMap<PathBuf, String> = files
            .iter()
            .map(|(path, content)| (PathBuf::from(path), content.to_string()))
            .collect();
        let mut options = HashMap::new();
        let mut read_files = Vec::new();
        let mut dir_files: Vec<PathBuf> = files
            .keys()
            .filter(|path| path.starts_with("/etc/mysql/conf.d"))
            .cloned()
            .collect();
        dir_files.sort();
        parse_option_file(
            Path::new("/etc/mysql/my.cnf"),
            &mut options,
            &mut read_files,
            &|path| files.get(path).cloned(),
            &|dir| {
                if dir == Path::new("/etc/mysql/conf.d/") {
                    dir_files.clone()
                } else {
                    Vec::new()
                }
            },
            0,
        );
        (
            MysqlConfig {
                options,
                ..Default::default()
            },
            read_files,
        )
    }

    #[test]
    fn test_is_server_group() {
        assert!(is_server_group("mysqld"));
        assert!(is_server_group("MariaDB"));
        assert!(is_server_group("mysqld-8.0"));
        assert!(is_server_group("mariadb-10.11"));
        assert!(!is_server_group("mysqld_safe"));
        assert!(!is_server_group("client"));
        assert!(!is_server_group("mysqldump"));
    }

    #[test]
    fn test_clean_value() {
        assert_eq!(
            clean_value(" /var/lib/mysql-files # comment"),
            "/var/lib/mysql-files"
        );
        assert_eq!(clean_value("\"\""), "");
        assert_eq!(clean_value("'TLSv1.2,TLSv1.3'"), "TLSv1.2,TLSv1.3");
    }

    #[test]
    fn test_parse_option_file() {
        let (config, read_files) = parse(&[
            (
                "/etc/mysql/my.cnf",
                "[client]\nlocal-infile = 1\n[mysqld]\nlocal-infile=1\n!includedir /etc/mysql/conf.d/\n",
            ),
            (
                "/etc/mysql/conf.d/a.cnf",
                "[mysqld]\nskip-local-infile\nloose-skip-symbolic-links\ntls_version = TLSv1.2,TLSv1.3\n[mysqldump]\nquick\n",
            ),
            (
                "/etc/mysql/conf.d/b.cnf",
                "[server]\nskip-grant-tables\nsecure_file_priv=\"\"\n",
            ),
        ]);
        assert_eq!(read_files.len(), 3);
        assert!(!config.bool_option("local_infile", true));
        assert!(!config.bool_option("symbolic_links", true));
        assert!(config.bool_option("skip_grant_tables", false));
        assert_eq!(config.get("secure_file_priv"), Some(""));
        assert_eq!(config.get("quick"), None);
        assert_eq!(
            config.tls_versions(),
            Some(vec!["TLSv1.2".to_string(), "TLSv1.3".to_string()])
        );
    }

    #[test]
    fn test_parse_bool() {
        assert_eq!(parse_bool("ON"), Some(true));
        assert_eq!(parse_bool("0"), Some(false));
        assert_eq!(parse_bool("maybe"), None);
    }
}
