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

//! PostgreSQL clusters configuration collection.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::tls::{self, TlsLibrary, curve_list_has_mlkem, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Debian clusters: `/etc/postgresql/<version>/<cluster>/postgresql.conf`.
const DEBIAN_CONF_ROOT: &str = "/etc/postgresql";

/// Data directories holding `postgresql.conf` directly (Red Hat, Alpine,
/// upstream), and the roots holding one `<version>/data` per version.
const DATA_DIRS: [&str; 2] = ["/var/lib/pgsql/data", "/var/lib/postgresql/data"];
const VERSIONED_DATA_ROOTS: [&str; 2] = ["/var/lib/pgsql", "/var/lib/postgresql"];

/// Maximum `include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 10;

/// Default `ssl_ciphers` of every PostgreSQL version.
const DEFAULT_SSL_CIPHERS: &str = "HIGH:MEDIUM:+3DES:!aNULL";

/// One `pg_hba.conf` record.
#[derive(Debug, Clone, PartialEq)]
pub struct HbaEntry {
    /// `file:line` of the record.
    pub location: String,
    pub conn_type: String,
    pub address: Option<String>,
    pub method: String,
}

/// File with its ownership and permissions.
#[derive(Debug, Clone)]
pub struct FileMeta {
    pub path: PathBuf,
    pub mode: u32,
    pub uid: u32,
}

/// One PostgreSQL cluster.
#[derive(Debug, Clone)]
pub struct PgCluster {
    pub conf_path: PathBuf,
    /// Major version, from the Debian path or the `PG_VERSION` file.
    pub version: Option<u32>,
    /// Effective settings, lowercase name to last value.
    pub settings: HashMap<String, String>,
    pub hba: Result<Vec<HbaEntry>, String>,
    /// `postgresql.conf` and `pg_hba.conf` metadata.
    pub files: Vec<FileMeta>,
    /// Owner of the data directory, the PostgreSQL server user.
    pub data_owner: Option<u32>,
}

static PG_CLUSTERS: State<Vec<PgCluster>> = State::new("postgresql clusters");

static PG_TLS_LIBRARY: State<TlsLibrary> = State::new("postgresql TLS library");

/// Debian server binaries: `/usr/lib/postgresql/<version>/bin/postgres`.
const DEBIAN_BIN_ROOT: &str = "/usr/lib/postgresql";

/// Sorted subdirectories of `dir`.
fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = rootfs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.rooted().is_dir())
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    dirs
}

/// Every `postgresql.conf` of the host.
fn find_conf_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for version in subdirs(Path::new(DEBIAN_CONF_ROOT)) {
        for cluster in subdirs(&version) {
            paths.push(cluster.join("postgresql.conf"));
        }
    }
    let mut data_dirs: Vec<PathBuf> = DATA_DIRS.iter().map(PathBuf::from).collect();
    for root in VERSIONED_DATA_ROOTS {
        data_dirs.extend(
            subdirs(Path::new(root))
                .into_iter()
                .map(|dir| dir.join("data")),
        );
    }
    paths.extend(data_dirs.into_iter().map(|dir| dir.join("postgresql.conf")));
    paths.retain(|path| path.rooted().is_file());
    paths
}

/// Skip if no PostgreSQL cluster is configured.
pub fn skip_no_postgresql() -> bool {
    find_conf_paths().is_empty()
}

/// Remove a `#` comment outside of single quotes.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Parse a `name = value` (the `=` is optional) line, unquoting the value.
fn parse_setting(line: &str) -> Option<(String, String)> {
    let line = strip_comment(line).trim();
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let (name, rest) = line.split_at(end);
    if name.is_empty() {
        return None;
    }
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    let value = if let Some(quoted) = rest.strip_prefix('\'') {
        let mut value = String::new();
        let mut chars = quoted.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => value.extend(chars.next()),
                '\'' if chars.peek() == Some(&'\'') => {
                    chars.next();
                    value.push('\'');
                }
                '\'' => break,
                c => value.push(c),
            }
        }
        value
    } else {
        rest.split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string()
    };
    Some((name.to_ascii_lowercase(), value))
}

/// Resolve a path relative to the directory of the including file.
fn resolve(base: &Path, path: &str) -> PathBuf {
    let path = Path::new(path);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.parent().unwrap_or(Path::new("/")).join(path)
    }
}

/// Sorted `*.conf` files of an `include_dir`, hidden files ignored.
fn include_dir_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = rootfs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.rooted().is_file()
                        && path.extension().is_some_and(|ext| ext == "conf")
                        && !path
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with('.'))
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// Parse a `postgresql.conf` and its includes in `settings`, the last value
/// of a setting wins.
fn parse_pg_config(
    path: &Path,
    content: &str,
    settings: &mut HashMap<String, String>,
    read: &dyn Fn(&Path) -> Option<String>,
    list_dir: &dyn Fn(&Path) -> Vec<PathBuf>,
    depth: usize,
) {
    for line in content.lines() {
        let Some((name, value)) = parse_setting(line) else {
            continue;
        };
        let included = match name.as_str() {
            "include" | "include_if_exists" => vec![resolve(path, &value)],
            "include_dir" => list_dir(&resolve(path, &value)),
            _ => {
                settings.insert(name, value);
                continue;
            }
        };
        if depth >= MAX_INCLUDE_DEPTH {
            continue;
        }
        for file in included {
            if let Some(content) = read(&file) {
                parse_pg_config(&file, &content, settings, read, list_dir, depth + 1);
            }
        }
    }
}

/// Split a `pg_hba.conf` line in tokens, honoring double quotes.
fn hba_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut in_token = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                in_token = true;
            }
            '#' if !quoted => break,
            c if c.is_whitespace() && !quoted => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            c => {
                current.push(c);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

/// Parse a `pg_hba.conf` and its includes.
fn parse_hba(
    path: &Path,
    content: &str,
    read: &dyn Fn(&Path) -> Option<String>,
    list_dir: &dyn Fn(&Path) -> Vec<PathBuf>,
    depth: usize,
) -> Vec<HbaEntry> {
    let mut entries = Vec::new();
    // join the `\` continued lines, keeping the number of the first one
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, line) in content.lines().enumerate() {
        let (number, mut joined) = pending.take().unwrap_or((i + 1, String::new()));
        match line.strip_suffix('\\') {
            Some(start) => {
                joined.push_str(start);
                joined.push(' ');
                pending = Some((number, joined));
            }
            None => {
                joined.push_str(line);
                lines.push((number, joined));
            }
        }
    }
    lines.extend(pending);

    for (number, line) in lines {
        let tokens = hba_tokens(&line);
        let Some(conn_type) = tokens.first() else {
            continue;
        };
        let included = match conn_type.as_str() {
            "include" | "include_if_exists" => tokens.get(1).map(|file| vec![resolve(path, file)]),
            "include_dir" => tokens.get(1).map(|dir| list_dir(&resolve(path, dir))),
            _ => None,
        };
        if let Some(files) = included {
            if depth < MAX_INCLUDE_DEPTH {
                for file in files {
                    if let Some(content) = read(&file) {
                        entries.extend(parse_hba(&file, &content, read, list_dir, depth + 1));
                    }
                }
            }
            continue;
        }
        let (address, method_index) = if conn_type == "local" {
            (None, 3)
        } else {
            let address = tokens.get(3).cloned();
            // an IP address without CIDR suffix is followed by its netmask
            let has_mask = address
                .as_deref()
                .is_some_and(|addr| !addr.contains('/') && addr.parse::<IpAddr>().is_ok())
                && tokens
                    .get(4)
                    .is_some_and(|mask| mask.parse::<IpAddr>().is_ok());
            (address, if has_mask { 5 } else { 4 })
        };
        let Some(method) = tokens.get(method_index) else {
            continue;
        };
        entries.push(HbaEntry {
            location: format!("{}:{}", path.display(), number),
            conn_type: conn_type.clone(),
            address,
            method: method.to_ascii_lowercase(),
        });
    }
    entries
}

fn file_meta(path: &Path) -> Option<FileMeta> {
    rootfs::metadata(path).ok().map(|metadata| FileMeta {
        path: path.to_path_buf(),
        mode: metadata.mode() & 0o7777,
        uid: metadata.uid(),
    })
}

/// Major version of a `PG_VERSION` file or a Debian version directory.
fn parse_major(text: &str) -> Option<u32> {
    text.trim().split('.').next()?.parse().ok()
}

fn read_file(path: &Path) -> Option<String> {
    rootfs::read_to_string(path).ok()
}

fn load_cluster(conf_path: &Path) -> Result<PgCluster, String> {
    let content = rootfs::read_to_string(conf_path)
        .map_err(|err| format!("failed to read {:?}: {}", conf_path, err))?;
    let conf_dir = conf_path.parent().unwrap_or(Path::new("/"));

    let mut settings = HashMap::new();
    parse_pg_config(
        conf_path,
        &content,
        &mut settings,
        &read_file,
        &include_dir_files,
        0,
    );

    let data_dir = settings
        .get("data_directory")
        .map_or_else(|| conf_dir.to_path_buf(), PathBuf::from);
    // `ALTER SYSTEM` settings override the configuration files
    let auto_conf = data_dir.join("postgresql.auto.conf");
    if let Some(content) = read_file(&auto_conf) {
        parse_pg_config(
            &auto_conf,
            &content,
            &mut settings,
            &read_file,
            &include_dir_files,
            0,
        );
    }

    let version = read_file(&data_dir.join("PG_VERSION"))
        .and_then(|text| parse_major(&text))
        .or_else(|| {
            conf_path
                .strip_prefix(DEBIAN_CONF_ROOT)
                .ok()
                .and_then(|rest| rest.iter().next())
                .and_then(|version| parse_major(&version.to_string_lossy()))
        });

    let hba_path = settings
        .get("hba_file")
        .map_or_else(|| conf_dir.join("pg_hba.conf"), PathBuf::from);
    let hba = rootfs::read_to_string(&hba_path)
        .map(|content| parse_hba(&hba_path, &content, &read_file, &include_dir_files, 0))
        .map_err(|err| format!("failed to read {:?}: {}", hba_path, err));

    let files = [conf_path, hba_path.as_path()]
        .into_iter()
        .filter_map(file_meta)
        .collect();

    Ok(PgCluster {
        conf_path: conf_path.to_path_buf(),
        version,
        settings,
        hba,
        files,
        data_owner: rootfs::metadata(&data_dir).ok().map(|m| m.uid()),
    })
}

fn get_pg_clusters() -> Result<Vec<PgCluster>, String> {
    find_conf_paths()
        .iter()
        .map(|path| load_cluster(path))
        .collect()
}

/// Init the PostgreSQL clusters configuration.
pub fn init_postgresql_config() {
    PG_CLUSTERS.init(get_pg_clusters);
}

/// PostgreSQL boolean, any unambiguous prefix of on/off/true/false/yes/no.
fn parse_bool(value: &str) -> Option<bool> {
    let value = value.trim().to_ascii_lowercase();
    match value.as_str() {
        "1" | "on" => Some(true),
        "0" | "of" | "off" => Some(false),
        v if !v.is_empty() && ("true".starts_with(v) || "yes".starts_with(v)) => Some(true),
        v if !v.is_empty() && ("false".starts_with(v) || "no".starts_with(v)) => Some(false),
        _ => None,
    }
}

impl PgCluster {
    fn get(&self, name: &str) -> Option<&str> {
        self.settings.get(name).map(String::as_str)
    }

    fn bool_setting(&self, name: &str, default: bool) -> bool {
        self.get(name).and_then(parse_bool).unwrap_or(default)
    }

    fn version_before(&self, major: u32) -> bool {
        self.version.is_some_and(|version| version < major)
    }

    fn ssl(&self) -> bool {
        self.bool_setting("ssl", false)
    }

    fn label(&self) -> String {
        format!("`{}`", self.conf_path.display())
    }

    /// Minimum TLS version, `ssl_min_protocol_version` exists since
    /// PostgreSQL 12 and defaults to TLSv1.2, older versions accept TLSv1.
    fn ssl_min_protocol(&self) -> String {
        self.get("ssl_min_protocol_version")
            .filter(|value| !value.is_empty())
            .map_or_else(
                || {
                    if self.version_before(12) {
                        "TLSv1"
                    } else {
                        "TLSv1.2"
                    }
                    .to_string()
                },
                str::to_string,
            )
    }

    /// Key exchange groups, `ssl_groups` since PostgreSQL 18, which renamed
    /// `ssl_ecdh_curve` and added X25519 to the default.
    fn ssl_groups(&self) -> String {
        self.get("ssl_groups")
            .or_else(|| self.get("ssl_ecdh_curve"))
            .map_or_else(
                || {
                    if self.version_before(18) {
                        "prime256v1"
                    } else {
                        "X25519:prime256v1"
                    }
                    .to_string()
                },
                str::to_string,
            )
    }
}

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Run `checker` on every cluster and collect the failure messages.
fn for_each_cluster<F>(checker: F) -> check::CheckReturn
where
    F: Fn(&PgCluster) -> Option<String>,
{
    PG_CLUSTERS.with(|clusters| {
        result(
            clusters
                .iter()
                .filter_map(|cluster| {
                    checker(cluster).map(|msg| format!("{} {}", cluster.label(), msg))
                })
                .collect(),
        )
    })
}

/// Same as [`for_each_cluster`], failing the clusters with SSL disabled.
fn for_each_ssl_cluster<F>(checker: F) -> check::CheckReturn
where
    F: Fn(&PgCluster) -> Option<String>,
{
    for_each_cluster(|cluster| {
        if cluster.ssl() {
            checker(cluster)
        } else {
            Some("has SSL disabled".to_string())
        }
    })
}

/// Same as [`for_each_cluster`] on the `pg_hba.conf` records, `checker`
/// returns the failure of one record.
fn for_each_hba<F>(checker: F) -> check::CheckReturn
where
    F: Fn(&HbaEntry) -> Option<String>,
{
    for_each_cluster(|cluster| match &cluster.hba {
        Ok(entries) => {
            let failures: Vec<String> = entries
                .iter()
                .filter_map(|entry| {
                    checker(entry).map(|msg| format!("`{}` {}", entry.location, msg))
                })
                .collect();
            (!failures.is_empty()).then(|| format!("has {}", failures.join(", ")))
        }
        Err(err) => Some(err.clone()),
    })
}

/// Check that SSL is enabled.
pub fn check_ssl_enabled() -> check::CheckReturn {
    for_each_cluster(|cluster| (!cluster.ssl()).then(|| "has `ssl = off`".to_string()))
}

/// Check that TLS versions older than TLS 1.2 are refused.
pub fn check_ssl_min_protocol() -> check::CheckReturn {
    for_each_ssl_cluster(|cluster| {
        let min = cluster.ssl_min_protocol();
        tls::WEAK_PROTOCOLS
            .iter()
            .any(|weak| min.eq_ignore_ascii_case(weak))
            .then(|| format!("accepts `{}`", min))
    })
}

/// Check that TLS 1.3 is not disabled by `ssl_max_protocol_version`.
pub fn check_tls13_enabled() -> check::CheckReturn {
    for_each_ssl_cluster(|cluster| {
        cluster
            .get("ssl_max_protocol_version")
            .filter(|max| !max.is_empty() && !max.eq_ignore_ascii_case("TLSv1.3"))
            .map(|max| format!("sets `ssl_max_protocol_version = {}`", max))
    })
}

/// Check that the TLS 1.2 cipher list has no weak cipher.
pub fn check_ssl_ciphers() -> check::CheckReturn {
    for_each_ssl_cluster(|cluster| {
        let ciphers = cluster.get("ssl_ciphers").unwrap_or(DEFAULT_SSL_CIPHERS);
        let weak = weak_ciphers(ciphers);
        (!weak.is_empty()).then(|| format!("enables weak ciphers `{}`", weak.join("`, `")))
    })
}

/// Check that an ML-KEM hybrid group is offered.
pub fn check_ssl_groups_pqc() -> check::CheckReturn {
    for_each_ssl_cluster(|cluster| {
        let groups = cluster.ssl_groups();
        (!curve_list_has_mlkem(&groups))
            .then(|| format!("has no ML-KEM hybrid group in `{}`", groups))
    })
}

/// Get the TLS library of the `postgres` server binary, from `$PATH` or the
/// newest Debian versioned directory.
fn get_postgresql_tls_library() -> Result<TlsLibrary, String> {
    if let Some(binary) = utils::which("postgres") {
        return tls::linked_tls_library_of(&binary);
    }
    let binary = subdirs(Path::new(DEBIAN_BIN_ROOT))
        .into_iter()
        .rev()
        .map(|version| version.join("bin/postgres"))
        .find(|binary| binary.rooted().is_file())
        .ok_or_else(|| "postgres binary not found".to_string())?;
    tls::linked_tls_library_of(&binary.rooted())
}

/// Init the TLS library PostgreSQL runs with.
pub fn init_postgresql_tls_library() {
    PG_TLS_LIBRARY.init(get_postgresql_tls_library);
}

/// Check that PostgreSQL runs with a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    PG_TLS_LIBRARY.with(tls::check_library_pqc)
}

/// Check that passwords are hashed with SCRAM-SHA-256.
pub fn check_password_encryption() -> check::CheckReturn {
    for_each_cluster(|cluster| {
        let default = if cluster.version_before(14) {
            "md5"
        } else {
            "scram-sha-256"
        };
        let value = cluster.get("password_encryption").unwrap_or(default);
        (!value.eq_ignore_ascii_case("scram-sha-256"))
            .then(|| format!("hashes passwords with `{}`", value))
    })
}

/// Check that no `pg_hba.conf` record uses the `trust` method.
pub fn check_hba_no_trust() -> check::CheckReturn {
    for_each_hba(|entry| (entry.method == "trust").then(|| "uses `trust`".to_string()))
}

/// Check that no `pg_hba.conf` record uses the `password` or `md5` method.
pub fn check_hba_no_weak_password() -> check::CheckReturn {
    for_each_hba(|entry| {
        matches!(entry.method.as_str(), "password" | "md5")
            .then(|| format!("uses `{}`", entry.method))
    })
}

/// Whether a `pg_hba.conf` address only matches the local host.
fn is_loopback(address: &str) -> bool {
    if matches!(address, "localhost" | "samehost") {
        return true;
    }
    let ip = address.split('/').next().unwrap_or(address);
    ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Check that remote TCP connections are only accepted over TLS or GSSAPI
/// encryption.
pub fn check_hba_remote_encrypted() -> check::CheckReturn {
    for_each_hba(|entry| {
        let remote = entry
            .address
            .as_deref()
            .is_some_and(|addr| !is_loopback(addr));
        (matches!(entry.conn_type.as_str(), "host" | "hostnossl") && remote).then(|| {
            format!(
                "accepts unencrypted `{}` connections from `{}`",
                entry.conn_type,
                entry.address.as_deref().unwrap_or_default()
            )
        })
    })
}

/// Check that connections are logged, `log_connections` is a list of
/// aspects since PostgreSQL 18, an empty one disables it.
pub fn check_log_connections() -> check::CheckReturn {
    for_each_cluster(|cluster| {
        let value = cluster.get("log_connections").unwrap_or("off");
        let enabled = parse_bool(value).unwrap_or(!value.trim().is_empty());
        (!enabled).then(|| format!("has `log_connections = '{}'`", value))
    })
}

/// Check that disconnections are logged.
pub fn check_log_disconnections() -> check::CheckReturn {
    for_each_cluster(|cluster| {
        (!cluster.bool_setting("log_disconnections", false))
            .then(|| "has `log_disconnections = off`".to_string())
    })
}

/// Check that `postgresql.conf` and `pg_hba.conf` are owned by root or the
/// server user, and not writable by group or others.
pub fn check_config_permissions() -> check::CheckReturn {
    for_each_cluster(|cluster| {
        let failures: Vec<String> = cluster
            .files
            .iter()
            .filter_map(|file| {
                let owner_ok = file.uid == 0 || Some(file.uid) == cluster.data_owner;
                if !owner_ok {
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
        (!failures.is_empty()).then(|| format!("references {}", failures.join(", ")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_read(_: &Path) -> Option<String> {
        None
    }

    fn no_dir(_: &Path) -> Vec<PathBuf> {
        Vec::new()
    }

    fn settings(content: &str) -> HashMap<String, String> {
        let mut settings = HashMap::new();
        parse_pg_config(
            Path::new("/etc/postgresql/16/main/postgresql.conf"),
            content,
            &mut settings,
            &no_read,
            &no_dir,
            0,
        );
        settings
    }

    fn cluster(content: &str, version: Option<u32>) -> PgCluster {
        PgCluster {
            conf_path: PathBuf::from("/etc/postgresql/16/main/postgresql.conf"),
            version,
            settings: settings(content),
            hba: Ok(Vec::new()),
            files: Vec::new(),
            data_owner: None,
        }
    }

    #[test]
    fn test_parse_setting() {
        assert_eq!(
            parse_setting("ssl = on  # enable"),
            Some(("ssl".to_string(), "on".to_string()))
        );
        assert_eq!(
            parse_setting("SSL_Ciphers 'HIGH:!aNULL # x'"),
            Some(("ssl_ciphers".to_string(), "HIGH:!aNULL # x".to_string()))
        );
        assert_eq!(
            parse_setting("log_line_prefix='it''s'"),
            Some(("log_line_prefix".to_string(), "it's".to_string()))
        );
        assert_eq!(parse_setting("# ssl = on"), None);
        assert_eq!(parse_setting("   "), None);
    }

    #[test]
    fn test_parse_config_include() {
        let read = |path: &Path| {
            (path == Path::new("/etc/postgresql/16/main/extra.conf"))
                .then(|| "ssl = off\nport = 5433".to_string())
        };
        let list_dir = |path: &Path| {
            if path == Path::new("/etc/postgresql/16/main/conf.d") {
                vec![PathBuf::from("/etc/postgresql/16/main/conf.d/a.conf")]
            } else {
                Vec::new()
            }
        };
        let read_all = |path: &Path| {
            read(path).or_else(|| {
                (path == Path::new("/etc/postgresql/16/main/conf.d/a.conf"))
                    .then(|| "ssl = on".to_string())
            })
        };
        let mut settings = HashMap::new();
        parse_pg_config(
            Path::new("/etc/postgresql/16/main/postgresql.conf"),
            "ssl = on\ninclude 'extra.conf'\ninclude_dir = 'conf.d'\n",
            &mut settings,
            &read_all,
            &list_dir,
            0,
        );
        assert_eq!(settings.get("ssl").map(String::as_str), Some("on"));
        assert_eq!(settings.get("port").map(String::as_str), Some("5433"));
    }

    #[test]
    fn test_parse_bool() {
        assert_eq!(parse_bool("on"), Some(true));
        assert_eq!(parse_bool("t"), Some(true));
        assert_eq!(parse_bool("OFF"), Some(false));
        assert_eq!(parse_bool("o"), None);
        assert_eq!(parse_bool("receipt,authentication"), None);
    }

    #[test]
    fn test_parse_hba() {
        let content = "\
# TYPE  DATABASE USER ADDRESS METHOD
local   all      postgres        peer
host    all      all  127.0.0.1/32 scram-sha-256
host    all      all  10.0.0.0 255.0.0.0 md5
hostssl \"all\"  all  0.0.0.0/0 \\
        trust
";
        let entries = parse_hba(Path::new("/pg_hba.conf"), content, &no_read, &no_dir, 0);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].method, "peer");
        assert_eq!(entries[0].address, None);
        assert_eq!(entries[2].address.as_deref(), Some("10.0.0.0"));
        assert_eq!(entries[2].method, "md5");
        assert_eq!(entries[3].location, "/pg_hba.conf:5");
        assert_eq!(entries[3].method, "trust");
    }

    #[test]
    fn test_is_loopback() {
        assert!(is_loopback("127.0.0.1/32"));
        assert!(is_loopback("::1/128"));
        assert!(is_loopback("samehost"));
        assert!(!is_loopback("0.0.0.0/0"));
        assert!(!is_loopback("all"));
        assert!(!is_loopback("db.example.com"));
    }

    #[test]
    fn test_version_defaults() {
        let old = cluster("", Some(11));
        assert_eq!(old.ssl_min_protocol(), "TLSv1");
        assert_eq!(old.ssl_groups(), "prime256v1");
        let new = cluster("", Some(18));
        assert_eq!(new.ssl_min_protocol(), "TLSv1.2");
        assert_eq!(new.ssl_groups(), "X25519:prime256v1");
        let set = cluster("ssl_ecdh_curve = 'X25519MLKEM768:X25519'", Some(17));
        assert!(curve_list_has_mlkem(&set.ssl_groups()));
        assert!(!cluster("", None).ssl());
        assert!(cluster("ssl = true", None).ssl());
    }

    #[test]
    fn test_default_ciphers_weak() {
        assert_eq!(weak_ciphers(DEFAULT_SSL_CIPHERS), vec!["3DES"]);
    }
}
