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

//! chrony configuration.
//!
//! Reads `chrony.conf` (`/etc/chrony.conf` or `/etc/chrony/chrony.conf`) with
//! its `include` files, its `confdir` folders (`*.conf`) and its `sourcedir`
//! folders (`*.sources`), in the order chronyd reads them.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;

use crate::utils::pass_or_fail as result;

const CONFIG_PATHS: [&str; 2] = ["/etc/chrony.conf", "/etc/chrony/chrony.conf"];

/// A directive with its arguments, and the file it comes from.
#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub file: PathBuf,
}

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub directives: Vec<Directive>,
    /// Every configuration file read.
    pub files: Vec<PathBuf>,
}

impl Config {
    fn all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a Directive> {
        let name = name.to_string();
        self.directives.iter().filter(move |d| d.name == name)
    }

    /// First argument of the last occurrence of a directive.
    fn value(&self, name: &str) -> Option<&str> {
        self.all(name)
            .last()
            .and_then(|d| d.args.first())
            .map(String::as_str)
    }
}

static CHRONY_CONFIG: State<Config> = State::new("chrony configuration");

/// Skip when chronyd is not installed.
pub fn skip_no_chrony() -> bool {
    !["/usr/sbin/chronyd", "/usr/bin/chronyd", "/sbin/chronyd"]
        .iter()
        .any(|p| rootfs::metadata(p).is_ok())
}

/// Directive and arguments of a line, `None` for a blank or comment line.
fn parse_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(['#', '!', ';', '%']) {
        return None;
    }
    let mut words = line.split_whitespace();
    let name = words.next()?.to_ascii_lowercase();
    Some((name, words.map(String::from).collect()))
}

/// Regular files matching `pattern`, a `*` in the file name matches any
/// characters. Sorted by name.
fn glob(pattern: &str) -> Vec<PathBuf> {
    let path = Path::new(pattern);
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let Some((prefix, suffix)) = name.split_once('*') else {
        return if path.rooted().is_file() {
            vec![path.to_path_buf()]
        } else {
            Vec::new()
        };
    };
    let dir = path.parent().unwrap_or(Path::new("/"));
    let mut paths: Vec<PathBuf> = rootfs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.len() >= prefix.len() + suffix.len()
                        && n.starts_with(prefix)
                        && n.ends_with(suffix)
                })
                .map(|e| e.path())
                .filter(|p| p.rooted().is_file())
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths
}

/// Files with `extension` of `dirs`, sorted by name, a name in an earlier
/// folder masking the same name in a later one (chrony `confdir`).
fn dir_files(dirs: &[String], extension: &str) -> Vec<PathBuf> {
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in dirs {
        for path in glob(&format!("{}/*.{}", dir.trim_end_matches('/'), extension)) {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                files.entry(name.to_string()).or_insert(path);
            }
        }
    }
    files.into_values().collect()
}

/// Read a configuration file into `config`, following `include` and
/// `confdir`. `sourcedir` folders are collected in `sourcedirs`.
fn read_file(
    path: &Path,
    config: &mut Config,
    sourcedirs: &mut Vec<String>,
    depth: usize,
) -> Result<(), String> {
    if depth > 10 {
        return Err(format!("`{}`: too many nested includes", path.display()));
    }
    let content = rootfs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {}", path.display(), err))?;
    config.files.push(path.to_path_buf());
    for (name, args) in content.lines().filter_map(parse_line) {
        match name.as_str() {
            "include" => {
                for file in args.first().map(|p| glob(p)).unwrap_or_default() {
                    read_file(&file, config, sourcedirs, depth + 1)?;
                }
            }
            "confdir" => {
                for file in dir_files(&args, "conf") {
                    read_file(&file, config, sourcedirs, depth + 1)?;
                }
            }
            "sourcedir" => sourcedirs.extend(args.iter().cloned()),
            _ => config.directives.push(Directive {
                name,
                args,
                file: path.to_path_buf(),
            }),
        }
    }
    Ok(())
}

fn read_config() -> Result<Config, String> {
    let path = CONFIG_PATHS
        .iter()
        .find(|p| rootfs::metadata(p).is_ok())
        .ok_or_else(|| format!("no chrony configuration in {}", CONFIG_PATHS.join(", ")))?;
    let mut config = Config::default();
    let mut sourcedirs = Vec::new();
    read_file(Path::new(path), &mut config, &mut sourcedirs, 0)?;
    // `sourcedir` files only hold sources, and are not configuration files
    // owned by the administrator (`/run/chrony-dhcp`)
    for file in dir_files(&sourcedirs, "sources") {
        let Ok(content) = rootfs::read_to_string(&file) else {
            continue;
        };
        for (name, args) in content.lines().filter_map(parse_line) {
            if matches!(name.as_str(), "server" | "pool" | "peer") {
                config.directives.push(Directive {
                    name,
                    args,
                    file: file.clone(),
                });
            }
        }
    }
    Ok(config)
}

/// Init the chrony configuration.
pub fn init_chrony_config() {
    CHRONY_CONFIG.init(read_config);
}

const SOURCES: [&str; 4] = ["server", "pool", "peer", "refclock"];

/// Check that at least one time source is configured.
pub fn check_sources() -> check::CheckReturn {
    CHRONY_CONFIG.with(|config| {
        let ok = config
            .directives
            .iter()
            .any(|d| SOURCES.contains(&d.name.as_str()));
        result(ok, || {
            "no `server`, `pool`, `peer` or `refclock` directive".to_string()
        })
    })
}

/// Check that every network source is authenticated, with NTS or a
/// symmetric key.
pub fn check_sources_authenticated() -> check::CheckReturn {
    CHRONY_CONFIG.with(|config| {
        let unauthenticated: Vec<String> = config
            .directives
            .iter()
            .filter(|d| matches!(d.name.as_str(), "server" | "pool" | "peer"))
            .filter(|d| !d.args.iter().any(|a| a == "nts" || a == "key"))
            .map(|d| format!("`{} {}`", d.name, d.args.first().map_or("", String::as_str)))
            .collect();
        result(unauthenticated.is_empty(), || {
            format!("unauthenticated sources: {}", unauthenticated.join(", "))
        })
    })
}

/// A directive as written, in backquotes.
fn directive(d: &Directive) -> String {
    let mut words = vec![d.name.as_str()];
    words.extend(d.args.iter().map(String::as_str));
    format!("`{}`", words.join(" "))
}

/// Check that chronyd does not serve time to NTP clients: no `allow`
/// directive.
pub fn check_no_ntp_server() -> check::CheckReturn {
    CHRONY_CONFIG.with(|config| {
        let allows: Vec<String> = config.all("allow").map(directive).collect();
        result(allows.is_empty(), || allows.join(", "))
    })
}

/// Whether a `bindcmdaddress` value is local: a loopback address or a Unix
/// socket path.
fn local_cmd_address(value: &str) -> bool {
    value.starts_with('/') || value.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

/// Check that the command port is not reachable from the network: disabled
/// (`cmdport 0`), or only bound to loopback (default) with no `cmdallow`.
pub fn check_cmd_local() -> check::CheckReturn {
    CHRONY_CONFIG.with(|config| {
        if config.value("cmdport") == Some("0") {
            return (check::CheckState::Pass, None);
        }
        let mut exposed: Vec<String> = config
            .all("bindcmdaddress")
            .filter_map(|d| d.args.first())
            .filter(|a| !local_cmd_address(a))
            .map(|a| format!("`bindcmdaddress {}`", a))
            .collect();
        exposed.extend(config.all("cmdallow").map(directive));
        result(exposed.is_empty(), || exposed.join(", "))
    })
}

/// Check that chronyd drops root privileges: `user` is not `root`.
pub fn check_user() -> check::CheckReturn {
    CHRONY_CONFIG.with(|config| match config.value("user") {
        Some(user) => result(user != "root", || "`user root`".to_string()),
        None => (check::CheckState::Pass, None),
    })
}

/// Check that the configuration files are owned by root and not writable by
/// group or others, and that the key file is not readable by others.
pub fn check_permissions() -> check::CheckReturn {
    CHRONY_CONFIG.with(|config| {
        let mut failures: Vec<String> = config
            .files
            .iter()
            .filter_map(|path| match rootfs::metadata(path) {
                Ok(m) if m.uid() != 0 => {
                    Some(format!("`{}` is owned by uid {}", path.display(), m.uid()))
                }
                Ok(m) if m.mode() & 0o022 != 0 => Some(format!(
                    "`{}` has permissions {:o}",
                    path.display(),
                    m.mode() & 0o7777
                )),
                Ok(_) => None,
                Err(err) => Some(format!("`{}`: {}", path.display(), err)),
            })
            .collect();
        if let Some(keyfile) = config.value("keyfile")
            && let Ok(m) = rootfs::metadata(keyfile)
            && m.mode() & 0o007 != 0
        {
            failures.push(format!(
                "`{}` has permissions {:o}",
                keyfile,
                m.mode() & 0o7777
            ));
        }
        result(failures.is_empty(), || failures.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_line() {
        assert_eq!(parse_line("# comment"), None);
        assert_eq!(parse_line("! pool x"), None);
        assert_eq!(parse_line("   "), None);
        assert_eq!(
            parse_line("Pool 2.debian.pool.ntp.org  iburst"),
            Some((
                "pool".to_string(),
                vec!["2.debian.pool.ntp.org".to_string(), "iburst".to_string()]
            ))
        );
    }

    #[test]
    fn test_local_cmd_address() {
        assert!(local_cmd_address("127.0.0.1"));
        assert!(local_cmd_address("::1"));
        assert!(local_cmd_address("/var/run/chrony/chronyd.sock"));
        assert!(!local_cmd_address("0.0.0.0"));
        assert!(!local_cmd_address("192.168.1.1"));
    }
}
