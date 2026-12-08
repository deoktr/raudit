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

//! HAProxy configuration and TLS library collection.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process;
use std::process::Stdio;

use crate::tls::{self, TlsLibrary, curve_list_has_mlkem, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Main configuration file used by the distribution packages.
const HAPROXY_CONF_PATH: &str = "/etc/haproxy/haproxy.cfg";

/// Drop-in directory loaded with a second `-f` by some packages (RHEL).
const HAPROXY_CONF_DIR: &str = "/etc/haproxy/conf.d";

/// Keywords opening a configuration section.
const SECTIONS: [&str; 16] = [
    "global",
    "defaults",
    "frontend",
    "backend",
    "listen",
    "peers",
    "resolvers",
    "userlist",
    "mailers",
    "program",
    "http-errors",
    "ring",
    "cache",
    "log-forward",
    "crt-store",
    "traces",
];

/// TLS protocol versions, oldest first, with their HAProxy option suffix.
const VERSIONS: [(&str, &str); 5] = [
    ("SSLv3", "sslv3"),
    ("TLSv1.0", "tlsv10"),
    ("TLSv1.1", "tlsv11"),
    ("TLSv1.2", "tlsv12"),
    ("TLSv1.3", "tlsv13"),
];

/// Index of TLSv1.2 in `VERSIONS`, the default minimum since HAProxy 2.2.
const DEFAULT_MIN: usize = 3;

/// One configuration line, split in words, with the section holding it.
#[derive(Debug, Clone)]
struct HaproxyLine {
    /// Section keyword and name, such as `frontend https`.
    section: String,
    /// Unique index of the section holding the line, in parse order.
    section_id: usize,
    words: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct HaproxyConfig {
    lines: Vec<HaproxyLine>,
    /// Number of sections parsed so far, across files.
    sections: usize,
}

static HAPROXY_CONFIG: State<HaproxyConfig> = State::new("haproxy configuration");
static HAPROXY_TLS_LIBRARY: State<TlsLibrary> = State::new("haproxy TLS library");

/// Skip if HAProxy is not installed.
pub fn skip_no_haproxy() -> bool {
    utils::which("haproxy").is_none()
}

/// Split a configuration line in words, honoring quotes and backslash
/// escapes, stopping at an unquoted `#` comment.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) if c == '\\' => current.extend(chars.next()),
            Some(_) => current.push(c),
            None if c == '\\' => {
                current.extend(chars.next());
                in_word = true;
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_word = true;
            }
            None if c == '#' => break,
            None if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            None => {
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

/// Parse a configuration file content into `config`, every file starts
/// outside of any section.
fn parse_haproxy_config(content: &str, config: &mut HaproxyConfig) {
    let mut section = String::new();
    // lines outside of any section get their own id per file
    config.sections += 1;
    for line in content.lines() {
        let words = split_words(line);
        let Some(first) = words.first() else { continue };
        // conditional blocks (`.if`, `.endif`) and diagnostics directives
        if first.starts_with('.') {
            continue;
        }
        if SECTIONS.contains(&first.as_str()) {
            section = words.join(" ");
            config.sections += 1;
            continue;
        }
        config.lines.push(HaproxyLine {
            section: section.clone(),
            section_id: config.sections,
            words,
        });
    }
}

/// Read the main configuration file, then the `.cfg` files of the drop-in
/// directory in name order.
fn get_haproxy_config() -> Result<HaproxyConfig, String> {
    let content = rootfs::read_to_string(HAPROXY_CONF_PATH)
        .map_err(|err| format!("failed to read {:?}: {}", HAPROXY_CONF_PATH, err))?;
    let mut config = HaproxyConfig::default();
    parse_haproxy_config(&content, &mut config);

    if let Ok(entries) = rootfs::read_dir(HAPROXY_CONF_DIR) {
        let mut paths: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "cfg"))
            .collect();
        paths.sort();
        for path in paths {
            if let Ok(content) = rootfs::read_to_string(&path) {
                parse_haproxy_config(&content, &mut config);
            }
        }
    }
    Ok(config)
}

/// Init the HAProxy configuration.
pub fn init_haproxy_config() {
    HAPROXY_CONFIG.init(get_haproxy_config);
}

impl HaproxyConfig {
    /// Arguments of the last `global` directive `name`, joined by spaces.
    fn global(&self, name: &str) -> Option<String> {
        self.lines
            .iter()
            .rev()
            .filter(|line| line.section == "global")
            .find(|line| line.words[0] == name)
            .map(|line| line.words[1..].join(" "))
    }

    /// `bind` lines terminating TLS: with the `ssl` keyword, or QUIC.
    fn tls_binds(&self) -> Vec<&HaproxyLine> {
        self.lines
            .iter()
            .filter(|line| line.section != "global" && line.words[0] == "bind")
            .filter(|line| bind_is_tls(line))
            .collect()
    }
}

/// Short label of a bind line for messages: its section and address.
fn bind_label(line: &HaproxyLine) -> String {
    format!(
        "{}: bind {}",
        line.section,
        line.words.get(1).map(String::as_str).unwrap_or_default()
    )
}

/// Value following the keyword `name` on a line.
fn option<'a>(words: &'a [String], name: &str) -> Option<&'a str> {
    words
        .iter()
        .position(|word| word == name)
        .and_then(|pos| words.get(pos + 1))
        .map(String::as_str)
}

fn version_index(name: &str) -> Option<usize> {
    VERSIONS
        .iter()
        .position(|(version, _)| version.eq_ignore_ascii_case(name))
}

/// Enabled TLS versions of a listener, as indexes in `VERSIONS`.
#[derive(Debug, Clone, Copy)]
struct Protocols {
    min: usize,
    max: usize,
    disabled: [bool; 5],
}

impl Protocols {
    /// HAProxy 2.2+ default: TLSv1.2 and TLSv1.3.
    fn new() -> Self {
        Protocols {
            min: DEFAULT_MIN,
            max: VERSIONS.len() - 1,
            disabled: [false; 5],
        }
    }

    /// Apply the protocol options of a line, in order.
    fn apply(&mut self, words: &[String]) {
        let mut iter = words.iter();
        while let Some(word) = iter.next() {
            let suffix_index = |prefix: &str| {
                word.strip_prefix(prefix)
                    .and_then(|suffix| VERSIONS.iter().position(|(_, s)| *s == suffix))
            };
            match word.as_str() {
                "ssl-min-ver" => {
                    if let Some(i) = iter.next().and_then(|v| version_index(v)) {
                        self.min = i;
                    }
                }
                "ssl-max-ver" => {
                    if let Some(i) = iter.next().and_then(|v| version_index(v)) {
                        self.max = i;
                    }
                }
                _ => {
                    if let Some(i) = suffix_index("no-") {
                        self.disabled[i] = true;
                    } else if let Some(i) = suffix_index("force-") {
                        self.min = i;
                        self.max = i;
                        self.disabled[i] = false;
                    }
                }
            }
        }
    }

    fn enabled(&self) -> Vec<usize> {
        (self.min..=self.max)
            .filter(|i| !self.disabled[*i])
            .collect()
    }
}

/// TLS versions a bind line enables: the HAProxy default, then
/// `ssl-default-bind-options`, then the bind line options. QUIC only speaks
/// TLS 1.3.
fn bind_protocols(config: &HaproxyConfig, bind: &HaproxyLine) -> Vec<&'static str> {
    if bind
        .words
        .get(1)
        .is_some_and(|addr| addr.starts_with("quic"))
    {
        return vec!["TLSv1.3"];
    }
    let mut protocols = Protocols::new();
    if let Some(defaults) = config.global("ssl-default-bind-options") {
        protocols.apply(&split_words(&defaults));
    }
    protocols.apply(&bind.words);
    protocols
        .enabled()
        .into_iter()
        .map(|i| VERSIONS[i].0)
        .collect()
}

/// Effective value of a bind option, falling back to its global default.
fn bind_value(
    config: &HaproxyConfig,
    bind: &HaproxyLine,
    name: &str,
    global: &str,
) -> Option<String> {
    option(&bind.words, name)
        .map(str::to_string)
        .or_else(|| config.global(global))
}

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Run `checker` on every TLS bind line, collect the failure messages, pass
/// with a message when no bind line uses TLS.
fn for_each_bind<F>(checker: F) -> check::CheckReturn
where
    F: Fn(&HaproxyConfig, &HaproxyLine) -> Option<String>,
{
    HAPROXY_CONFIG.with(|config| {
        let binds = config.tls_binds();
        if binds.is_empty() {
            return (
                check::CheckState::Pass,
                Some("no bind line uses TLS".to_string()),
            );
        }
        result(
            binds
                .into_iter()
                .filter_map(|bind| {
                    checker(config, bind).map(|msg| format!("`{}` {}", bind_label(bind), msg))
                })
                .collect(),
        )
    })
}

/// Check that no bind line enables a protocol older than TLS 1.2.
pub fn check_no_weak_protocols() -> check::CheckReturn {
    for_each_bind(|config, bind| {
        let weak: Vec<&str> = bind_protocols(config, bind)
            .into_iter()
            .filter(|version| version_index(version).is_some_and(|i| i < DEFAULT_MIN))
            .collect();
        (!weak.is_empty()).then(|| format!("enables `{}`", weak.join("`, `")))
    })
}

/// Check that every bind line enables TLS 1.3.
pub fn check_tls13_enabled() -> check::CheckReturn {
    for_each_bind(|config, bind| {
        let protocols = bind_protocols(config, bind);
        (!protocols.contains(&"TLSv1.3")).then(|| "disables `TLSv1.3`".to_string())
    })
}

/// Check that no bind line enables a weak TLS 1.2 cipher, an unset list uses
/// the OpenSSL defaults which exclude them.
pub fn check_no_weak_ciphers() -> check::CheckReturn {
    for_each_bind(|config, bind| {
        let weak = bind_value(config, bind, "ciphers", "ssl-default-bind-ciphers")
            .map(|value| weak_ciphers(&value))
            .unwrap_or_default();
        (!weak.is_empty()).then(|| format!("enables weak ciphers `{}`", weak.join("`, `")))
    })
}

/// Check that every bind line offers an ML-KEM hybrid group, an unset list
/// uses the TLS library defaults.
pub fn check_curves_pqc() -> check::CheckReturn {
    let library = HAPROXY_TLS_LIBRARY.try_get().ok();
    for_each_bind(|config, bind| {
        match bind_value(config, bind, "curves", "ssl-default-bind-curves") {
            Some(curves) => (!curve_list_has_mlkem(&curves))
                .then(|| format!("has no ML-KEM hybrid group in `curves {}`", curves)),
            None => (!library.is_some_and(TlsLibrary::mlkem_by_default)).then(|| {
                format!(
                    "sets no `curves` and `{}` offers no ML-KEM hybrid group by default",
                    library.map_or_else(|| "unknown TLS library".to_string(), TlsLibrary::name)
                )
            }),
        }
    })
}

/// Check that HAProxy verifies the certificates of its TLS backend servers:
/// no global `ssl-server-verify none`, no `verify none` on a `server` or
/// `default-server` line.
pub fn check_server_verify() -> check::CheckReturn {
    HAPROXY_CONFIG.with(|config| {
        let mut failures = Vec::new();
        if config
            .global("ssl-server-verify")
            .is_some_and(|value| value.eq_ignore_ascii_case("none"))
        {
            failures.push("global `ssl-server-verify none`".to_string());
        }
        for line in &config.lines {
            if !matches!(line.words[0].as_str(), "server" | "default-server") {
                continue;
            }
            if option(&line.words, "verify").is_some_and(|v| v.eq_ignore_ascii_case("none")) {
                failures.push(format!(
                    "`{}: {} {}` uses `verify none`",
                    line.section,
                    line.words[0],
                    line.words.get(1).map(String::as_str).unwrap_or_default()
                ));
            }
        }
        result(failures)
    })
}

/// A proxy section (`frontend`, `backend` or `listen`) with the lines of the
/// `defaults` section preceding it, which it inherits.
struct Proxy<'a> {
    /// Section keyword and name, such as `frontend https`.
    name: &'a str,
    lines: Vec<&'a HaproxyLine>,
    defaults: Vec<&'a HaproxyLine>,
}

impl<'a> Proxy<'a> {
    fn keyword(&self) -> &str {
        self.name.split_whitespace().next().unwrap_or_default()
    }

    /// Own lines first, then the inherited `defaults` ones.
    fn effective(&self) -> impl Iterator<Item = &'a HaproxyLine> + '_ {
        self.lines.iter().chain(self.defaults.iter()).copied()
    }

    /// Whether the proxy runs in HTTP mode, HAProxy defaults to TCP.
    fn is_http(&self) -> bool {
        self.lines
            .iter()
            .chain(self.defaults.iter())
            .find(|line| line.words[0] == "mode")
            .is_some_and(|line| line.words.get(1).is_some_and(|mode| mode == "http"))
    }

    fn binds(&self) -> impl Iterator<Item = &'a HaproxyLine> + '_ {
        self.lines
            .iter()
            .copied()
            .filter(|line| line.words[0] == "bind")
    }

    /// Whether any own or inherited line starts with `words`.
    fn has(&self, words: &[&str]) -> bool {
        self.effective().any(|line| {
            line.words.len() >= words.len() && line.words.iter().zip(words).all(|(a, b)| a == b)
        })
    }
}

/// Whether a bind line terminates TLS: with the `ssl` keyword, or QUIC.
fn bind_is_tls(line: &HaproxyLine) -> bool {
    line.words.iter().any(|word| word == "ssl")
        || line
            .words
            .get(1)
            .is_some_and(|addr| addr.starts_with("quic"))
}

impl HaproxyConfig {
    /// Proxy sections, each with the last `defaults` section before it.
    fn proxies(&self) -> Vec<Proxy<'_>> {
        let mut proxies: Vec<Proxy> = Vec::new();
        let mut defaults: Vec<&HaproxyLine> = Vec::new();
        let mut defaults_id = None;
        let mut current_id = None;
        for line in &self.lines {
            let keyword = line.section.split_whitespace().next().unwrap_or_default();
            if keyword == "defaults" {
                if defaults_id != Some(line.section_id) {
                    defaults_id = Some(line.section_id);
                    defaults.clear();
                }
                defaults.push(line);
                continue;
            }
            if !matches!(keyword, "frontend" | "backend" | "listen") {
                continue;
            }
            if current_id != Some(line.section_id) {
                current_id = Some(line.section_id);
                proxies.push(Proxy {
                    name: &line.section,
                    lines: Vec::new(),
                    defaults: defaults.clone(),
                });
            }
            if let Some(proxy) = proxies.last_mut() {
                proxy.lines.push(line);
            }
        }
        proxies
    }
}

/// Check that every statistics page asks for credentials.
fn stats_auth_failures(config: &HaproxyConfig) -> Vec<String> {
    config
        .proxies()
        .iter()
        .filter(|proxy| {
            proxy.effective().any(|line| {
                line.words[0] == "stats"
                    && line
                        .words
                        .get(1)
                        .is_some_and(|w| matches!(w.as_str(), "enable" | "uri"))
            })
        })
        .filter(|proxy| {
            !proxy.has(&["stats", "auth"])
                && !proxy.has(&["stats", "http-request", "auth"])
                && !proxy.has(&["http-request", "auth"])
        })
        .map(|proxy| {
            format!(
                "`{}` serves the statistics page without `stats auth`",
                proxy.name
            )
        })
        .collect()
}

pub fn check_stats_auth() -> check::CheckReturn {
    HAPROXY_CONFIG.with(|config| result(stats_auth_failures(config)))
}

/// Whether a `stats socket` address listens on the network.
fn socket_is_network(addr: &str) -> bool {
    !(addr.starts_with('/')
        || addr.starts_with("unix@")
        || addr.starts_with("abns@")
        || addr.starts_with("fd@")
        || addr.starts_with("sockpair@"))
}

/// Check that the runtime API sockets are neither on the network nor
/// accessible by other users.
fn stats_socket_failures(config: &HaproxyConfig) -> Vec<String> {
    {
        let mut failures = Vec::new();
        for line in &config.lines {
            if line.section != "global"
                || line.words.get(1).map(String::as_str) != Some("socket")
                || line.words[0] != "stats"
            {
                continue;
            }
            let Some(addr) = line.words.get(2) else {
                continue;
            };
            if socket_is_network(addr) {
                failures.push(format!("`stats socket {}` listens on the network", addr));
            } else if let Some(mode) = option(&line.words, "mode")
                && u32::from_str_radix(mode, 8).is_ok_and(|mode| mode & 0o007 != 0)
            {
                failures.push(format!("`stats socket {}` has `mode {}`", addr, mode));
            }
        }
        failures
    }
}

pub fn check_stats_socket() -> check::CheckReturn {
    HAPROXY_CONFIG.with(|config| result(stats_socket_failures(config)))
}

/// Check that every HTTP proxy terminating TLS sends an HSTS header.
fn hsts_failures(config: &HaproxyConfig) -> Vec<String> {
    config
        .proxies()
        .iter()
        .filter(|proxy| proxy.keyword() != "backend" && proxy.is_http())
        .filter(|proxy| proxy.binds().any(bind_is_tls))
        .filter(|proxy| {
            !proxy.effective().any(|line| {
                line.words[0] == "http-response"
                    && line
                        .words
                        .get(1)
                        .is_some_and(|w| w == "set-header" || w == "add-header")
                    && line
                        .words
                        .get(2)
                        .is_some_and(|h| h.eq_ignore_ascii_case("Strict-Transport-Security"))
            })
        })
        .map(|proxy| {
            format!(
                "`{}` sends no `Strict-Transport-Security` header",
                proxy.name
            )
        })
        .collect()
}

pub fn check_hsts() -> check::CheckReturn {
    HAPROXY_CONFIG.with(|config| result(hsts_failures(config)))
}

/// Check that every HTTP proxy listening without TLS redirects to HTTPS.
fn https_redirect_failures(config: &HaproxyConfig) -> Vec<String> {
    config
        .proxies()
        .iter()
        .filter(|proxy| proxy.keyword() != "backend" && proxy.is_http())
        .filter(|proxy| proxy.binds().any(|bind| !bind_is_tls(bind)))
        .filter(|proxy| {
            !proxy.has(&["redirect", "scheme", "https"])
                && !proxy.has(&["http-request", "redirect", "scheme", "https"])
        })
        .map(|proxy| {
            format!(
                "`{}` serves plaintext HTTP without redirecting to HTTPS",
                proxy.name
            )
        })
        .collect()
}

pub fn check_https_redirect() -> check::CheckReturn {
    HAPROXY_CONFIG.with(|config| result(https_redirect_failures(config)))
}

/// Private key and certificate files referenced by `crt` and `key` options,
/// relative paths resolved against `crt-base` and `key-base`. A directory
/// stands for every file in it.
fn key_files(config: &HaproxyConfig) -> Vec<std::path::PathBuf> {
    let crt_base = config.global("crt-base");
    let key_base = config.global("key-base");
    let mut paths = Vec::new();
    for line in &config.lines {
        if !matches!(line.words[0].as_str(), "bind" | "server" | "default-server") {
            continue;
        }
        for (name, base) in [("crt", &crt_base), ("key", &key_base)] {
            let Some(value) = option(&line.words, name) else {
                continue;
            };
            let path = match base {
                Some(base) if !value.starts_with('/') => Path::new(base).join(value),
                _ => Path::new(value).to_path_buf(),
            };
            match rootfs::read_dir(&path) {
                Ok(entries) => paths.extend(
                    entries
                        .filter_map(Result::ok)
                        .map(|entry| entry.path())
                        .filter(|path| path.rooted().is_file()),
                ),
                Err(_) => paths.push(path),
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Check that the TLS private key files are not accessible by other users,
/// nor writable by their group.
pub fn check_key_permissions() -> check::CheckReturn {
    HAPROXY_CONFIG.with(|config| {
        result(
            key_files(config)
                .iter()
                .filter_map(|path| match rootfs::metadata(path) {
                    Ok(metadata) => {
                        let mode = metadata.mode() & 0o777;
                        (mode & 0o037 != 0)
                            .then(|| format!("`{}` has permissions {:o}", path.display(), mode))
                    }
                    Err(err) => Some(format!("`{}`: {}", path.display(), err)),
                })
                .collect(),
        )
    })
}

/// Find the TLS library HAProxy runs with in `haproxy -vv`, the `Running on`
/// line wins over the `Built with` one.
fn parse_tls_library(output: &str) -> Option<TlsLibrary> {
    // `Running on OpenSSL version : OpenSSL 3.5.1 1 Jul 2025`
    let library = |prefix: &str| {
        output
            .lines()
            .filter(|line| line.trim_start().starts_with(prefix) && line.contains("SSL"))
            .find_map(|line| {
                line.split_once(':')
                    .and_then(|(_, v)| tls::parse_library(v))
            })
    };
    library("Running on").or_else(|| library("Built with"))
}

fn get_haproxy_tls_library() -> Result<TlsLibrary, String> {
    rootfs::live()?;
    let binary = utils::which("haproxy").ok_or("haproxy not found")?;
    let output = process::Command::new(Path::new(&binary))
        .stdin(Stdio::null())
        .arg("-vv")
        .output()
        .map_err(|err| format!("failed to run `haproxy -vv`: {}", err))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok(parse_tls_library(&text).unwrap_or_else(|| {
        TlsLibrary::Unknown("no TLS library found in `haproxy -vv`".to_string())
    }))
}

/// Init the TLS library HAProxy runs with.
pub fn init_haproxy_tls_library() {
    HAPROXY_TLS_LIBRARY.init(get_haproxy_tls_library);
}

/// Check that HAProxy runs with a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    HAPROXY_TLS_LIBRARY.with(|library| {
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

/// Main configuration file path, for the permission checks.
pub fn config_path() -> &'static str {
    HAPROXY_CONF_PATH
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proxies_inherit_defaults() {
        let config = parse(
            "defaults\n mode http\nfrontend a\n bind :80\ndefaults\n mode tcp\nlisten b\n bind :81\nbackend c\n server s 1.2.3.4:80\n",
        );
        let proxies = config.proxies();
        assert_eq!(proxies.len(), 3);
        assert!(proxies[0].is_http());
        assert!(!proxies[1].is_http());
        assert_eq!(proxies[2].keyword(), "backend");
    }

    #[test]
    fn test_http_checks() {
        let tls = "defaults\n mode http\nfrontend web\n bind :80\n bind :443 ssl crt /a.pem\n";
        assert_eq!(hsts_failures(&parse(tls)).len(), 1);
        assert_eq!(https_redirect_failures(&parse(tls)).len(), 1);
        let fixed = format!(
            "{tls} http-request redirect scheme https unless {{ ssl_fc }}\n http-response set-header Strict-Transport-Security max-age=63072000\n"
        );
        assert!(hsts_failures(&parse(&fixed)).is_empty());
        assert!(https_redirect_failures(&parse(&fixed)).is_empty());
        // TCP mode, the default, carries no HTTP header
        assert!(hsts_failures(&parse("frontend f\n bind :443 ssl crt /a.pem\n")).is_empty());
    }

    #[test]
    fn test_stats_checks() {
        let stats = "defaults\n mode http\n stats enable\nlisten stats\n bind :8404\n";
        assert_eq!(stats_auth_failures(&parse(stats)).len(), 1);
        assert!(
            stats_auth_failures(&parse(&format!("{stats} stats auth admin:secret\n"))).is_empty()
        );
        let sockets = "global\n stats socket /run/a.sock mode 660 level admin\n stats socket /run/b.sock mode 666\n stats socket ipv4@127.0.0.1:9999 level admin\n";
        assert_eq!(stats_socket_failures(&parse(sockets)).len(), 2);
    }

    #[test]
    fn test_socket_is_network() {
        assert!(!socket_is_network("/run/haproxy/admin.sock"));
        assert!(!socket_is_network("unix@/run/a.sock"));
        assert!(socket_is_network("ipv4@0.0.0.0:9999"));
        assert!(socket_is_network("127.0.0.1:9999"));
    }

    fn parse(content: &str) -> HaproxyConfig {
        let mut config = HaproxyConfig::default();
        parse_haproxy_config(content, &mut config);
        config
    }

    fn protocols(content: &str) -> Vec<&'static str> {
        let config = parse(content);
        let bind = config.tls_binds()[0].clone();
        bind_protocols(&config, &bind)
    }

    #[test]
    fn test_split_words() {
        assert_eq!(
            split_words(r#"  bind :443 ssl crt "/etc/a b.pem" # comment"#),
            vec!["bind", ":443", "ssl", "crt", "/etc/a b.pem"]
        );
        assert_eq!(
            split_words(r"http-request set-header X a\ b"),
            vec!["http-request", "set-header", "X", "a b"]
        );
        assert!(split_words("# only a comment").is_empty());
    }

    #[test]
    fn test_parse_sections() {
        let config = parse(
            "global\n  ssl-default-bind-curves X25519\n\nfrontend web\n  bind :80\n  bind :443 ssl crt /a.pem\n  bind quic4@:443 ssl crt /a.pem\n",
        );
        assert_eq!(
            config.global("ssl-default-bind-curves").as_deref(),
            Some("X25519")
        );
        let binds = config.tls_binds();
        assert_eq!(binds.len(), 2);
        assert_eq!(bind_label(binds[0]), "frontend web: bind :443");
    }

    #[test]
    fn test_bind_protocols() {
        let bind = "frontend f\n bind :443 ssl crt /a.pem";
        assert_eq!(protocols(bind), vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(
            protocols(&format!("{bind} ssl-min-ver TLSv1.0")),
            vec!["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(
            protocols(&format!("{bind} ssl-max-ver TLSv1.2")),
            vec!["TLSv1.2"]
        );
        assert_eq!(protocols(&format!("{bind} no-tlsv13")), vec!["TLSv1.2"]);
        assert_eq!(protocols(&format!("{bind} force-tlsv11")), vec!["TLSv1.1"]);
        assert_eq!(
            protocols(&format!(
                "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n{bind}"
            )),
            vec!["TLSv1.3"]
        );
        assert_eq!(
            protocols(&format!(
                "global\n ssl-default-bind-options ssl-min-ver TLSv1.1 no-tls-tickets\n{bind}"
            )),
            vec!["TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(
            protocols("frontend f\n bind quic4@:443 ssl crt /a.pem"),
            vec!["TLSv1.3"]
        );
    }

    #[test]
    fn test_parse_tls_library() {
        let output = "HAProxy version 3.0.5\nBuilt with OpenSSL version : OpenSSL 3.5.0 8 Apr 2025\nRunning on OpenSSL version : OpenSSL 3.5.1 1 Jul 2025\n";
        assert_eq!(parse_tls_library(output), Some(TlsLibrary::OpenSsl(3, 5)));
        let output = "Built with OpenSSL version : OpenSSL 3.0.13 30 Jan 2024\n";
        assert_eq!(parse_tls_library(output), Some(TlsLibrary::OpenSsl(3, 0)));
        let output = "Built with SSL library version : OpenSSL 1.1.1 (compatible; AWS-LC 1.40.0)\nRunning on SSL library version : AWS-LC 1.40.0\n";
        assert_eq!(parse_tls_library(output), Some(TlsLibrary::AwsLc));
        assert_eq!(parse_tls_library("no ssl"), None);
    }
}
