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

//! ProFTPD server configuration.
//!
//! Reads `proftpd.conf` and its `Include` files. Directives are grouped by
//! server: the main server and each `<VirtualHost>`, `<Global>` directives
//! apply to every server. `<IfModule>` and `<IfDefine>` blocks are assumed
//! active, directives in `<Anonymous>`, `<Directory>` and `<Limit>` blocks
//! are not server settings.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::tls::{self, TlsLibrary, WEAK_PROTOCOLS, curve_list_has_mlkem, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Configuration files used by the distribution packages, first found wins.
const PROFTPD_CONF_PATHS: [&str; 2] = ["/etc/proftpd/proftpd.conf", "/etc/proftpd.conf"];

/// Maximum `Include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 8;

const MAIN_SERVER: &str = "main server";

static PROFTPD_CONFIG: State<Config> = State::new("proftpd configuration");

static PROFTPD_TLS_LIBRARY: State<TlsLibrary> = State::new("proftpd TLS library");

/// `mod_tls` shared object of the distribution packages, linked into the
/// `proftpd` binary when none exists.
const MOD_TLS_PATHS: [&str; 5] = [
    "/usr/lib/proftpd/mod_tls.so",
    "/usr/lib64/proftpd/mod_tls.so",
    "/usr/libexec/proftpd/mod_tls.so",
    "/usr/sbin/proftpd",
    "/usr/bin/proftpd",
];

/// Directive name (lowercase) and its arguments.
type Directive = (String, Vec<String>);

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Server {
    /// `main server` or `<VirtualHost ...>`.
    pub name: String,
    pub directives: Vec<Directive>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Main server first, then the virtual hosts.
    pub servers: Vec<Server>,
    /// `<Global>` directives.
    pub global: Vec<Directive>,
    /// Every directive, in any context.
    pub all: Vec<Directive>,
    /// `<Anonymous>` blocks, by their directory argument.
    pub anonymous: Vec<String>,
    /// Configuration files read.
    pub files: Vec<PathBuf>,
}

fn last<'a>(directives: &'a [Directive], name: &str) -> Option<&'a [String]> {
    directives
        .iter()
        .rev()
        .find(|(n, _)| n == name)
        .map(|(_, args)| args.as_slice())
}

impl Config {
    /// Effective arguments of a directive for a server: its own, else the
    /// `<Global>` one.
    fn get<'a>(&'a self, server: &'a Server, name: &str) -> Option<&'a [String]> {
        last(&server.directives, name).or_else(|| last(&self.global, name))
    }
}

/// Skip if ProFTPD is not installed.
pub fn skip_no_proftpd() -> bool {
    utils::which("proftpd").is_none()
}

/// Split a line in words, double quoted words keep their spaces.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut in_word = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                in_word = true;
            }
            c if c.is_whitespace() && !quoted => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            c => {
                current.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

/// Files of an `Include` path: a folder includes every file in it, a `*` in
/// the file name matches any characters.
fn expand_include(pattern: &str) -> Vec<PathBuf> {
    let path = Path::new(pattern);
    if path.rooted().is_dir() {
        let mut paths: Vec<PathBuf> = rootfs::read_dir(path)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| p.rooted().is_file())
                    .collect()
            })
            .unwrap_or_default();
        paths.sort();
        return paths;
    }
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return Vec::new();
    };
    let Some((prefix, suffix)) = name.split_once('*') else {
        return vec![path.to_path_buf()];
    };
    let dir = path.parent().unwrap_or(Path::new("/"));
    let mut paths: Vec<PathBuf> = rootfs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| {
                    let n = entry.file_name().to_string_lossy().into_owned();
                    n.len() >= prefix.len() + suffix.len()
                        && n.starts_with(prefix)
                        && n.ends_with(suffix)
                })
                .map(|entry| entry.path())
                .filter(|path| path.rooted().is_file())
                .collect()
        })
        .unwrap_or_default();
    paths.sort();
    paths
}

/// Block contexts that are not server settings.
const INNER_BLOCKS: [&str; 4] = ["anonymous", "directory", "limit", "class"];

#[derive(Default)]
struct Parser {
    config: Config,
    /// Open blocks, lowercase names.
    stack: Vec<String>,
}

impl Parser {
    fn new() -> Self {
        let mut parser = Parser::default();
        parser.config.servers.push(Server {
            name: MAIN_SERVER.to_string(),
            directives: Vec::new(),
        });
        parser
    }

    fn parse(
        &mut self,
        file: &Path,
        content: &str,
        read: &dyn Fn(&str) -> Vec<(PathBuf, String)>,
        depth: usize,
    ) {
        self.config.files.push(file.to_path_buf());
        let mut pending = String::new();
        for line in content.lines() {
            if let Some(stripped) = line.trim_end().strip_suffix('\\') {
                pending.push_str(stripped);
                pending.push(' ');
                continue;
            }
            pending.push_str(line);
            let line = std::mem::take(&mut pending);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(close) = line.strip_prefix("</") {
                let name = close.trim_end_matches('>').trim().to_ascii_lowercase();
                if self.stack.last() == Some(&name) {
                    self.stack.pop();
                }
                continue;
            }
            if let Some(open) = line.strip_prefix('<') {
                let open = open.trim_end_matches('>');
                let mut words = split_words(open).into_iter();
                let name = words.next().unwrap_or_default().to_ascii_lowercase();
                let arg = words.collect::<Vec<_>>().join(" ");
                match name.as_str() {
                    "virtualhost" => self.config.servers.push(Server {
                        name: format!("<VirtualHost {}>", arg),
                        directives: Vec::new(),
                    }),
                    "anonymous" => self.config.anonymous.push(arg),
                    _ => {}
                }
                self.stack.push(name);
                continue;
            }
            let mut words = split_words(line).into_iter();
            let Some(name) = words.next() else { continue };
            let name = name.to_ascii_lowercase();
            let args: Vec<String> = words.collect();

            if name == "include" {
                if depth < MAX_INCLUDE_DEPTH
                    && let Some(pattern) = args.first()
                {
                    for (path, included) in read(pattern) {
                        self.parse(&path, &included, read, depth + 1);
                    }
                }
                continue;
            }
            self.config.all.push((name.clone(), args.clone()));
            if self
                .stack
                .iter()
                .any(|b| INNER_BLOCKS.contains(&b.as_str()))
            {
                continue;
            }
            if self.stack.iter().any(|b| b == "global") {
                self.config.global.push((name, args));
            } else if self.stack.iter().any(|b| b == "virtualhost") {
                if let Some(server) = self.config.servers.last_mut() {
                    server.directives.push((name, args));
                }
            } else {
                self.config.servers[0].directives.push((name, args));
            }
        }
    }
}

/// Parse a configuration, `Include` directives are followed through `read`.
pub fn parse_config(
    file: &Path,
    content: &str,
    read: &dyn Fn(&str) -> Vec<(PathBuf, String)>,
) -> Config {
    let mut parser = Parser::new();
    parser.parse(file, content, read, 0);
    parser.config
}

fn read_config() -> Result<Config, String> {
    let path = PROFTPD_CONF_PATHS
        .iter()
        .find(|path| Path::new(path).rooted().is_file())
        .ok_or_else(|| {
            format!(
                "no configuration file in: {}",
                PROFTPD_CONF_PATHS.join(", ")
            )
        })?;
    let content = rootfs::read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {}", path, err))?;
    let read = |pattern: &str| {
        expand_include(pattern)
            .into_iter()
            .filter_map(|p| rootfs::read_to_string(&p).ok().map(|c| (p, c)))
            .collect()
    };
    Ok(parse_config(Path::new(path), &content, &read))
}

/// Init the ProFTPD configuration.
pub fn init_proftpd_config() {
    PROFTPD_CONFIG.init(read_config);
}

fn result(ok: bool, fail_message: impl FnOnce() -> String) -> check::CheckReturn {
    if ok {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(fail_message()))
    }
}

/// Run `failure` on every server, fail with the messages returned.
fn check_servers<F>(failure: F) -> check::CheckReturn
where
    F: Fn(&Config, &Server) -> Option<String>,
{
    PROFTPD_CONFIG.with(|config| {
        let failures: Vec<String> = config
            .servers
            .iter()
            .filter_map(|server| failure(config, server).map(|f| format!("{}: {}", server.name, f)))
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

fn is_on(args: &[String]) -> bool {
    args.first()
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "yes" | "true"))
}

fn tls_engine(config: &Config, server: &Server) -> bool {
    config.get(server, "tlsengine").is_some_and(is_on)
}

/// Check that TLS is enabled on every server.
pub fn check_tls_engine() -> check::CheckReturn {
    check_servers(|config, server| {
        (!tls_engine(config, server)).then(|| "`TLSEngine` is not on".to_string())
    })
}

/// Check that TLS is required for the control and data channels.
pub fn check_tls_required() -> check::CheckReturn {
    check_servers(|config, server| {
        let value = config
            .get(server, "tlsrequired")
            .and_then(|args| args.first())
            .map(|v| v.to_ascii_lowercase());
        match value.as_deref() {
            Some("on") | Some("auth+data") => None,
            Some(v) => Some(format!("`TLSRequired {}`", v)),
            None => Some("`TLSRequired` is not set".to_string()),
        }
    })
}

/// Protocols enabled by a `TLSProtocol` value: `ALL`, `+PROTO` and `-PROTO`
/// are applied in order.
fn protocols(args: &[String]) -> Vec<String> {
    const ALL: [&str; 5] = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    let mut enabled: Vec<String> = Vec::new();
    for arg in args {
        if arg.eq_ignore_ascii_case("all") {
            enabled = ALL.iter().map(|s| s.to_string()).collect();
        } else if let Some(p) = arg.strip_prefix('-') {
            enabled.retain(|e| !e.eq_ignore_ascii_case(p));
        } else {
            let p = arg.strip_prefix('+').unwrap_or(arg);
            if !enabled.iter().any(|e| e.eq_ignore_ascii_case(p)) {
                enabled.push(p.to_string());
            }
        }
    }
    enabled
}

/// Run `failure` on the servers with TLS enabled.
fn check_tls_servers<F>(failure: F) -> check::CheckReturn
where
    F: Fn(&Config, &Server) -> Option<String>,
{
    check_servers(|config, server| {
        if tls_engine(config, server) {
            failure(config, server)
        } else {
            Some("TLS is disabled".to_string())
        }
    })
}

/// Check that no protocol older than TLS 1.2 is enabled. The default varies
/// with the version, an unset `TLSProtocol` fails.
pub fn check_tls_protocols() -> check::CheckReturn {
    check_tls_servers(|config, server| match config.get(server, "tlsprotocol") {
        Some(args) => {
            let weak: Vec<String> = protocols(args)
                .into_iter()
                .filter(|p| WEAK_PROTOCOLS.iter().any(|w| w.eq_ignore_ascii_case(p)))
                .collect();
            (!weak.is_empty()).then(|| format!("weak protocols enabled: {}", weak.join(", ")))
        }
        None => Some("`TLSProtocol` is not set, the default depends on the version".to_string()),
    })
}

/// Check that TLS 1.3 is enabled, an unset `TLSProtocol` enables it since
/// ProFTPD 1.3.7.
pub fn check_tls13_enabled() -> check::CheckReturn {
    check_tls_servers(|config, server| {
        let args = config.get(server, "tlsprotocol")?;
        (!protocols(args)
            .iter()
            .any(|p| p.eq_ignore_ascii_case("TLSv1.3")))
        .then(|| format!("TLSv1.3 not in `TLSProtocol {}`", args.join(" ")))
    })
}

fn get_proftpd_tls_library() -> Result<TlsLibrary, String> {
    tls::linked_tls_library_at(&MOD_TLS_PATHS)
}

/// Init the TLS library `mod_tls` is linked against.
pub fn init_proftpd_tls_library() {
    PROFTPD_TLS_LIBRARY.init(get_proftpd_tls_library);
}

/// Check that `mod_tls` is linked against a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    PROFTPD_TLS_LIBRARY.with(tls::check_library_pqc)
}

/// Check that every TLS server offers an ML-KEM hybrid group, an unset
/// `TLSECDHCurve` uses the TLS library defaults.
pub fn check_groups_pqc() -> check::CheckReturn {
    let library = PROFTPD_TLS_LIBRARY.try_get().ok();
    check_tls_servers(|config, server| match config.get(server, "tlsecdhcurve") {
        Some(args) => {
            let groups = args.join(":");
            (!curve_list_has_mlkem(&groups)).then(|| {
                format!(
                    "has no ML-KEM hybrid group in `TLSECDHCurve {}`",
                    args.join(" ")
                )
            })
        }
        None => (!library.is_some_and(TlsLibrary::mlkem_by_default)).then(|| {
            format!(
                "sets no `TLSECDHCurve` and `{}` offers no ML-KEM hybrid group by default",
                library.map_or_else(|| "unknown TLS library".to_string(), TlsLibrary::name)
            )
        }),
    })
}

/// Check that `TLSCipherSuite` enables no weak cipher, the default is safe.
pub fn check_tls_ciphers() -> check::CheckReturn {
    check_tls_servers(|config, server| {
        let value = config.get(server, "tlsciphersuite")?.join(" ");
        let weak = weak_ciphers(&value);
        (!weak.is_empty()).then(|| format!("weak ciphers: {}", weak.join(", ")))
    })
}

/// Check that `root` cannot log in, in any context.
pub fn check_root_login() -> check::CheckReturn {
    PROFTPD_CONFIG.with(|config| {
        result(
            !config
                .all
                .iter()
                .any(|(n, args)| n == "rootlogin" && is_on(args)),
            || "`RootLogin on` is set".to_string(),
        )
    })
}

/// Check that there is no anonymous login.
pub fn check_no_anonymous() -> check::CheckReturn {
    PROFTPD_CONFIG.with(|config| {
        result(config.anonymous.is_empty(), || {
            format!(
                "`<Anonymous {}>` is configured",
                config.anonymous.join(">`, `<Anonymous ")
            )
        })
    })
}

/// Check that users are jailed in their home directory with `DefaultRoot`.
pub fn check_default_root() -> check::CheckReturn {
    check_servers(|config, server| match config.get(server, "defaultroot") {
        Some(args) if args.first().is_some_and(|d| d != "/") => None,
        Some(_) => Some("`DefaultRoot /` does not restrict the users".to_string()),
        None => Some("`DefaultRoot` is not set".to_string()),
    })
}

/// Check that the banner does not reveal the server version: `ServerIdent
/// off`, or `on` with a custom message.
pub fn check_server_ident() -> check::CheckReturn {
    check_servers(|config, server| match config.get(server, "serverident") {
        Some(args) if !is_on(args) || args.len() > 1 => None,
        Some(_) => Some("`ServerIdent on` shows the version".to_string()),
        None => Some("`ServerIdent` is not set, the version is shown".to_string()),
    })
}

/// Check that the configuration files are owned by root and not writable by
/// group or others.
pub fn check_config_permissions() -> check::CheckReturn {
    PROFTPD_CONFIG.with(|config| {
        let failures: Vec<String> = config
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
        result(failures.is_empty(), || failures.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> Config {
        parse_config(Path::new("/etc/proftpd.conf"), content, &|_| {
            vec![(
                PathBuf::from("/etc/proftpd/tls.conf"),
                "<IfModule mod_tls.c>\nTLSEngine on\n</IfModule>\n".to_string(),
            )]
        })
    }

    #[test]
    fn test_parse_config() {
        let config = parse(
            "# c\nServerIdent on \"FTP Server\"\nInclude /etc/proftpd/tls.conf\n\
             <Global>\nDefaultRoot ~\n</Global>\n\
             <Anonymous ~ftp>\nRootLogin on\n<Limit WRITE>\nDenyAll\n</Limit>\n</Anonymous>\n\
             <VirtualHost 10.0.0.1>\nTLSEngine off\n</VirtualHost>\n",
        );
        assert_eq!(config.servers.len(), 2);
        let main = &config.servers[0];
        let vhost = &config.servers[1];
        assert_eq!(vhost.name, "<VirtualHost 10.0.0.1>");
        assert_eq!(
            config.get(main, "serverident"),
            Some(&["on".to_string(), "FTP Server".to_string()][..])
        );
        assert!(tls_engine(&config, main));
        assert!(!tls_engine(&config, vhost));
        assert!(config.get(vhost, "defaultroot").is_some());
        assert!(config.get(main, "rootlogin").is_none());
        assert_eq!(config.anonymous, vec!["~ftp"]);
        assert_eq!(config.files.len(), 2);
    }

    #[test]
    fn test_protocols() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        assert_eq!(
            protocols(&args("TLSv1.2 TLSv1.3")),
            vec!["TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(
            protocols(&args("ALL -SSLv3 -TLSv1")),
            vec!["TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
    }

    #[test]
    fn test_split_words() {
        assert_eq!(
            split_words("ServerIdent on \"My  FTP\""),
            vec!["ServerIdent", "on", "My  FTP"]
        );
    }
}
