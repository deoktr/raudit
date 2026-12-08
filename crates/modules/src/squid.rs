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

//! Squid proxy configuration collection.

use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::tls::{self, TlsLibrary, curve_list_has_mlkem, weak_ciphers};
use crate::utils;
use raudit_core::check;
use raudit_core::check::State;

/// Main configuration file, the same path on every distribution package.
const SQUID_CONF_PATH: &str = "/etc/squid/squid.conf";

/// Maximum `include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 16;

/// One configuration directive, with the file it comes from.
#[derive(Debug, Clone, PartialEq)]
struct Directive {
    file: PathBuf,
    name: String,
    args: Vec<String>,
}

/// Effective Squid configuration, directives in file order.
#[derive(Debug, Default)]
pub struct SquidConfig {
    directives: Vec<Directive>,
    files: Vec<PathBuf>,
}

/// One `http_access` rule.
#[derive(Debug)]
struct AccessRule<'a> {
    allow: bool,
    /// ACL names, negated ones keep their `!` prefix.
    acls: &'a [String],
}

impl AccessRule<'_> {
    fn text(&self) -> String {
        format!(
            "http_access {} {}",
            if self.allow { "allow" } else { "deny" },
            self.acls.join(" ")
        )
    }

    fn has(&self, acl: &str) -> bool {
        self.acls.iter().any(|a| a == acl)
    }
}

static SQUID_CONFIG: State<SquidConfig> = State::new("squid configuration");
static SQUID_TLS_LIBRARY: State<TlsLibrary> = State::new("squid TLS library");

/// Skip if Squid is not installed.
pub fn skip_no_squid() -> bool {
    utils::which("squid").is_none()
}

/// Expand an `include` path, a `*` in the file name matches any characters.
fn expand_include(pattern: &str) -> Vec<PathBuf> {
    let path = Path::new(pattern);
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

/// Parse a configuration file content into `config`. Lines ending with `\`
/// continue on the next one, `include` directives are followed through
/// `read`.
fn parse_squid_config(
    file: &Path,
    content: &str,
    config: &mut SquidConfig,
    read: &dyn Fn(&str) -> Vec<(PathBuf, String)>,
    depth: usize,
) {
    config.files.push(file.to_path_buf());
    let mut pending = String::new();
    for line in content.lines() {
        if let Some(stripped) = line.strip_suffix('\\') {
            pending.push_str(stripped);
            pending.push(' ');
            continue;
        }
        pending.push_str(line);
        let full = std::mem::take(&mut pending);
        let full = full.trim();
        if full.is_empty() || full.starts_with('#') {
            continue;
        }
        let mut words = full.split_whitespace().map(str::to_string);
        let Some(name) = words.next() else { continue };
        let name = name.to_ascii_lowercase();
        let args: Vec<String> = words.collect();

        if name == "include" {
            if depth < MAX_INCLUDE_DEPTH {
                for pattern in &args {
                    for (path, included) in read(pattern) {
                        parse_squid_config(&path, &included, config, read, depth + 1);
                    }
                }
            }
            continue;
        }
        config.directives.push(Directive {
            file: file.to_path_buf(),
            name,
            args,
        });
    }
}

fn get_squid_config() -> Result<SquidConfig, String> {
    let content = rootfs::read_to_string(SQUID_CONF_PATH)
        .map_err(|err| format!("failed to read {:?}: {}", SQUID_CONF_PATH, err))?;
    let mut config = SquidConfig::default();
    parse_squid_config(
        Path::new(SQUID_CONF_PATH),
        &content,
        &mut config,
        &|pattern| {
            expand_include(pattern)
                .into_iter()
                .filter_map(|path| rootfs::read_to_string(&path).ok().map(|c| (path, c)))
                .collect()
        },
        0,
    );
    Ok(config)
}

/// Init the Squid configuration.
pub fn init_squid_config() {
    SQUID_CONFIG.init(get_squid_config);
}

impl SquidConfig {
    /// Arguments of the last occurrence of a directive.
    fn last(&self, name: &str) -> Option<&[String]> {
        self.directives
            .iter()
            .rev()
            .find(|d| d.name == name)
            .map(|d| d.args.as_slice())
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Directive> {
        self.directives.iter().filter(move |d| d.name == name)
    }

    /// `http_access` rules in evaluation order.
    fn access_rules(&self) -> Vec<AccessRule<'_>> {
        self.all("http_access")
            .filter_map(|d| {
                let (action, acls) = d.args.split_first()?;
                Some(AccessRule {
                    allow: action.eq_ignore_ascii_case("allow"),
                    acls,
                })
            })
            .collect()
    }

    /// ACL definitions, name to its type and values (merged across lines).
    fn acls(&self) -> HashMap<&str, (&str, Vec<&str>)> {
        let mut acls: HashMap<&str, (&str, Vec<&str>)> = HashMap::new();
        for d in self.all("acl") {
            let [name, kind, values @ ..] = d.args.as_slice() else {
                continue;
            };
            let entry = acls.entry(name).or_insert((kind, Vec::new()));
            entry.1.extend(
                values
                    .iter()
                    .map(String::as_str)
                    .filter(|v| !v.starts_with('-')),
            );
        }
        acls
    }

    /// ACL names of a given type.
    fn acls_of_type(&self, kind: &str) -> HashSet<String> {
        self.acls()
            .into_iter()
            .filter(|(_, (k, _))| k.eq_ignore_ascii_case(kind))
            .map(|(name, _)| name.to_string())
            .collect()
    }

    /// ACL names matching every client address: the predefined `all`, and
    /// `src` ACLs listing `all`, `0.0.0.0/0` or `::/0`.
    fn any_source_acls(&self) -> HashSet<String> {
        let mut names: HashSet<String> = self
            .acls()
            .into_iter()
            .filter(|(_, (kind, values))| {
                kind.eq_ignore_ascii_case("src")
                    && values
                        .iter()
                        .any(|v| matches!(*v, "all" | "0.0.0.0/0" | "0.0.0.0/0.0.0.0" | "::/0"))
            })
            .map(|(name, _)| name.to_string())
            .collect();
        names.insert("all".to_string());
        names
    }

    /// ACL names matching only loopback clients: the predefined `localhost`,
    /// and `src` ACLs listing only loopback addresses.
    fn localhost_acls(&self) -> HashSet<String> {
        let mut names: HashSet<String> = self
            .acls()
            .into_iter()
            .filter(|(_, (kind, values))| {
                kind.eq_ignore_ascii_case("src")
                    && !values.is_empty()
                    && values.iter().all(|v| {
                        v.starts_with("127.") || matches!(*v, "::1" | "::1/128" | "localhost")
                    })
            })
            .map(|(name, _)| name.to_string())
            .collect();
        names.insert("localhost".to_string());
        names
    }
}

/// Value of a `key=value` option among the words of a directive.
fn option<'a>(args: &'a [String], key: &str) -> Option<&'a str> {
    args.iter().find_map(|arg| {
        arg.split_once('=')
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

fn result(ok: bool, fail_message: impl FnOnce() -> String) -> check::CheckReturn {
    if ok {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(fail_message()))
    }
}

fn result_list(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Check that the last `http_access` rule is `deny all`. When no rule
/// matches, Squid applies the opposite of the last rule action, a final
/// `deny` rule then allows everything else.
pub fn check_deny_all_last() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let rules = config.access_rules();
        let Some(last) = rules.last() else {
            return (
                check::CheckState::Pass,
                Some("no `http_access` rule, Squid denies every request".to_string()),
            );
        };
        result(!last.allow && last.acls == ["all"], || {
            format!("last rule is `{}`, not `http_access deny all`", last.text())
        })
    })
}

/// Check that no `http_access allow` rule matches every client.
pub fn check_no_allow_all() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let any = config.any_source_acls();
        result_list(
            config
                .access_rules()
                .iter()
                .filter(|rule| rule.allow && rule.acls.iter().all(|acl| any.contains(acl)))
                .map(|rule| format!("`{}` makes an open proxy", rule.text()))
                .collect(),
        )
    })
}

/// Index of the first `allow` rule, the deny rules guarding every client
/// must come before it.
fn first_allow(rules: &[AccessRule]) -> usize {
    rules.iter().position(|r| r.allow).unwrap_or(rules.len())
}

/// Check that `CONNECT` is denied to ports outside the SSL ports, before
/// any rule allows a client.
pub fn check_connect_restricted() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let rules = config.access_rules();
        let methods = config.acls();
        let connect: HashSet<&str> = methods
            .iter()
            .filter(|(_, (kind, values))| {
                kind.eq_ignore_ascii_case("method")
                    && values.iter().any(|v| v.eq_ignore_ascii_case("CONNECT"))
            })
            .map(|(name, _)| *name)
            .collect();
        let ports = config.acls_of_type("port");
        let guarded = rules[..first_allow(&rules)].iter().any(|rule| {
            !rule.allow
                && rule.acls.iter().any(|acl| connect.contains(acl.as_str()))
                && rule.acls.iter().any(|acl| {
                    acl.strip_prefix('!')
                        .is_some_and(|name| ports.contains(name))
                })
        });
        result(guarded, || {
            "no `http_access deny CONNECT !SSL_ports` before the first allow rule".to_string()
        })
    })
}

/// Check that requests to ports outside the safe ports are denied, before
/// any rule allows a client.
pub fn check_unsafe_ports_denied() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let rules = config.access_rules();
        let ports = config.acls_of_type("port");
        let guarded = rules[..first_allow(&rules)].iter().any(|rule| {
            !rule.allow
                && rule.acls.len() == 1
                && rule.acls[0]
                    .strip_prefix('!')
                    .is_some_and(|name| ports.contains(name))
        });
        result(guarded, || {
            "no `http_access deny !Safe_ports` before the first allow rule".to_string()
        })
    })
}

/// Check that the cache manager is only reachable from localhost: every rule
/// before `deny manager` that could match a manager request is restricted to
/// loopback clients.
pub fn check_manager_restricted() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let localhost = config.localhost_acls();
        for rule in config.access_rules() {
            if !rule.allow {
                if rule.acls == ["manager"] || rule.acls == ["all"] {
                    return (check::CheckState::Pass, None);
                }
                continue;
            }
            if rule.has("!manager") {
                continue;
            }
            if !rule.acls.iter().any(|acl| localhost.contains(acl)) {
                return (
                    check::CheckState::Fail,
                    Some(format!(
                        "`{}` comes before `http_access deny manager`",
                        rule.text()
                    )),
                );
            }
        }
        (check::CheckState::Pass, None)
    })
}

/// Check that Squid hides its version in error pages and headers.
pub fn check_suppress_version() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let current = config.last("httpd_suppress_version_string");
        result(
            current.is_some_and(|v| v.first().is_some_and(|v| v.eq_ignore_ascii_case("on"))),
            || {
                format!(
                    "`httpd_suppress_version_string` is `{}`",
                    current.map_or("off (default)".to_string(), |v| v.join(" "))
                )
            },
        )
    })
}

/// Check that the `Via` header is not added to requests and replies.
pub fn check_via_off() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let current = config.last("via");
        result(
            current.is_some_and(|v| v.first().is_some_and(|v| v.eq_ignore_ascii_case("off"))),
            || {
                format!(
                    "`via` is `{}`",
                    current.map_or("on (default)".to_string(), |v| v.join(" "))
                )
            },
        )
    })
}

/// Check that client addresses are not leaked in `X-Forwarded-For`.
pub fn check_forwarded_for() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let current = config.last("forwarded_for").and_then(|v| v.first());
        result(
            current.is_some_and(|v| {
                ["off", "delete", "transparent"]
                    .iter()
                    .any(|ok| v.eq_ignore_ascii_case(ok))
            }),
            || {
                format!(
                    "`forwarded_for` is `{}`",
                    current.map_or("on (default)", String::as_str)
                )
            },
        )
    })
}

/// Check that the configuration files are owned by root and not writable by
/// group or others.
pub fn check_config_permissions() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        result_list(
            config
                .files
                .iter()
                .filter_map(|path| match rootfs::metadata(path) {
                    Ok(metadata) => {
                        let mode = metadata.mode() & 0o7777;
                        if metadata.uid() != 0 {
                            Some(format!(
                                "`{}` is owned by uid {}",
                                path.display(),
                                metadata.uid()
                            ))
                        } else if mode & 0o022 != 0 {
                            Some(format!("`{}` has permissions {:o}", path.display(), mode))
                        } else {
                            None
                        }
                    }
                    Err(err) => Some(format!("`{}`: {}", path.display(), err)),
                })
                .collect(),
        )
    })
}

/// Listening ports doing TLS: every `https_port`, and `http_port` with a
/// certificate (SSL-Bump).
fn tls_listeners(config: &SquidConfig) -> Vec<&Directive> {
    config
        .directives
        .iter()
        .filter(|d| {
            d.name == "https_port"
                || (d.name == "http_port"
                    && (option(&d.args, "tls-cert").is_some() || option(&d.args, "cert").is_some()))
        })
        .collect()
}

/// Whether TLS options disable every protocol older than TLS 1.2, with
/// `min-version=` (`tls-min-version=` on ports) or the OpenSSL `NO_TLSv1`
/// and `NO_TLSv1_1` options.
fn min_tls12(args: &[String], min_key: &str) -> bool {
    if let Some(version) = option(args, min_key) {
        return matches!(version, "1.2" | "1.3");
    }
    option(args, "options")
        .or(option(args, "sslflags"))
        .is_some_and(|opts| {
            let opts: Vec<&str> = opts.split([',', ':']).collect();
            ["NO_TLSv1", "NO_TLSv1_1"]
                .iter()
                .all(|no| opts.iter().any(|o| o.eq_ignore_ascii_case(no)))
        })
}

fn listener_name(d: &Directive) -> String {
    format!("{} {}", d.name, d.args.first().map_or("", String::as_str))
}

/// Check that TLS listeners refuse protocols older than TLS 1.2.
pub fn check_listener_min_tls() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let listeners = tls_listeners(config);
        if listeners.is_empty() {
            return (check::CheckState::Pass, Some("no TLS listener".to_string()));
        }
        result_list(
            listeners
                .into_iter()
                .filter(|d| !min_tls12(&d.args, "tls-min-version"))
                .map(|d| format!("`{}` accepts TLS older than 1.2", listener_name(d)))
                .collect(),
        )
    })
}

/// Check that connections to origin servers refuse protocols older than
/// TLS 1.2.
pub fn check_outgoing_min_tls() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let current = config.last("tls_outgoing_options");
        result(
            current.is_some_and(|args| min_tls12(args, "min-version")),
            || match current {
                Some(args) => format!(
                    "`tls_outgoing_options {}` accepts TLS older than 1.2",
                    args.join(" ")
                ),
                None => "`tls_outgoing_options` is not set".to_string(),
            },
        )
    })
}

/// Check that origin server certificates are verified.
pub fn check_outgoing_verify() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let mut failures = Vec::new();
        for name in ["tls_outgoing_options", "sslproxy_flags"] {
            if let Some(args) = config.last(name) {
                let flags = if name == "sslproxy_flags" {
                    Some(args.join(","))
                } else {
                    option(args, "flags").map(str::to_string)
                };
                if flags.is_some_and(|f| {
                    f.split([',', ' '])
                        .any(|f| f.eq_ignore_ascii_case("DONT_VERIFY_PEER"))
                }) {
                    failures.push(format!("`{}` sets `DONT_VERIFY_PEER`", name));
                }
            }
        }
        let any = config.any_source_acls();
        for d in config.all("sslproxy_cert_error") {
            if let Some((action, acls)) = d.args.split_first()
                && action.eq_ignore_ascii_case("allow")
                && acls.iter().all(|acl| any.contains(acl))
            {
                failures.push(format!("`sslproxy_cert_error {}`", d.args.join(" ")));
            }
        }
        result_list(failures)
    })
}

/// Check that no TLS listener nor outgoing connection enables a weak cipher.
pub fn check_no_weak_ciphers() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let mut failures = Vec::new();
        for d in tls_listeners(config) {
            if let Some(ciphers) = option(&d.args, "tls-cipher").or(option(&d.args, "cipher")) {
                let weak = weak_ciphers(ciphers);
                if !weak.is_empty() {
                    failures.push(format!(
                        "`{}` enables `{}`",
                        listener_name(d),
                        weak.join("`, `")
                    ));
                }
            }
        }
        if let Some(args) = config.last("tls_outgoing_options")
            && let Some(ciphers) = option(args, "cipher")
        {
            let weak = weak_ciphers(ciphers);
            if !weak.is_empty() {
                failures.push(format!(
                    "`tls_outgoing_options` enables `{}`",
                    weak.join("`, `")
                ));
            }
        }
        result_list(failures)
    })
}

/// Whether TLS options disable TLS 1.3 with the `NO_TLSv1_3` option.
fn no_tls13(args: &[String]) -> bool {
    option(args, "options")
        .or(option(args, "sslflags"))
        .is_some_and(|opts| {
            opts.split([',', ':'])
                .any(|o| o.eq_ignore_ascii_case("NO_TLSv1_3"))
        })
}

/// Check that no TLS listener nor outgoing connection disables TLS 1.3, the
/// hybrid ML-KEM groups only exist in it.
pub fn check_tls13_enabled() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let mut failures: Vec<String> = tls_listeners(config)
            .into_iter()
            .filter(|d| no_tls13(&d.args))
            .map(|d| format!("`{}` disables TLS 1.3", listener_name(d)))
            .collect();
        if config.last("tls_outgoing_options").is_some_and(no_tls13) {
            failures.push("`tls_outgoing_options` disables TLS 1.3".to_string());
        }
        result_list(failures)
    })
}

/// Get the TLS library `squid` is linked against.
fn get_squid_tls_library() -> Result<TlsLibrary, String> {
    tls::linked_tls_library("squid")
}

/// Init the TLS library Squid runs with.
pub fn init_squid_tls_library() {
    SQUID_TLS_LIBRARY.init(get_squid_tls_library);
}

/// Check that Squid runs with a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc() -> check::CheckReturn {
    SQUID_TLS_LIBRARY.with(|library| {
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

/// Curve forced by a `tls-dh=[curve:]file` (or older `dhparams=`) port
/// option, `None` when only a DH parameters file is given.
fn dh_curve(args: &[String]) -> Option<&str> {
    let value = option(args, "tls-dh").or(option(args, "dhparams"))?;
    value
        .split_once(':')
        .map(|(curve, _)| curve)
        .filter(|curve| !curve.is_empty() && !curve.starts_with('/'))
}

/// Check that every TLS listener offers an ML-KEM hybrid group: a curve
/// forced with `tls-dh=` replaces the TLS library group list, otherwise the
/// library defaults apply.
pub fn check_groups_pqc() -> check::CheckReturn {
    SQUID_CONFIG.with(|config| {
        let listeners = tls_listeners(config);
        if listeners.is_empty() {
            return (check::CheckState::Pass, Some("no TLS listener".to_string()));
        }
        let library = SQUID_TLS_LIBRARY.try_get().ok();
        result_list(
            listeners
                .into_iter()
                .filter_map(|d| {
                    let name = listener_name(d);
                    if no_tls13(&d.args) {
                        return Some(format!("`{}` disables TLS 1.3", name));
                    }
                    match dh_curve(&d.args) {
                        Some(curve) => (!curve_list_has_mlkem(curve))
                            .then(|| format!("`{}` forces the `{}` curve", name, curve)),
                        None => (!library.is_some_and(TlsLibrary::mlkem_by_default)).then(|| {
                            format!(
                                "`{}` uses the defaults of `{}`, which offer no ML-KEM hybrid group",
                                name,
                                library.map_or_else(
                                    || "unknown TLS library".to_string(),
                                    TlsLibrary::name
                                )
                            )
                        }),
                    }
                })
                .collect(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> SquidConfig {
        let mut config = SquidConfig::default();
        parse_squid_config(
            Path::new("/etc/squid/squid.conf"),
            content,
            &mut config,
            &|pattern| {
                if pattern == "/etc/squid/conf.d/*.conf" {
                    vec![(
                        PathBuf::from("/etc/squid/conf.d/a.conf"),
                        "via off\n".to_string(),
                    )]
                } else {
                    Vec::new()
                }
            },
            0,
        );
        config
    }

    const STOCK: &str = "\
acl localnet src 10.0.0.0/8
acl SSL_ports port 443
acl Safe_ports port 80 443 \\
    21
acl CONNECT method CONNECT
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost manager
http_access deny manager
include /etc/squid/conf.d/*.conf
http_access allow localhost
http_access allow localnet
http_access deny all
";

    #[test]
    fn test_parse() {
        let config = parse(STOCK);
        assert_eq!(config.files.len(), 2);
        assert_eq!(config.last("via"), Some(&["off".to_string()][..]));
        assert_eq!(config.acls()["Safe_ports"].1, vec!["80", "443", "21"]);
        assert_eq!(config.access_rules().len(), 7);
    }

    #[test]
    fn test_access_rules() {
        let config = parse(STOCK);
        let rules = config.access_rules();
        let last = rules.last().unwrap();
        assert!(!last.allow && last.acls == ["all"]);
        assert_eq!(first_allow(&rules), 2);
        assert!(config.any_source_acls().contains("all"));

        let open = parse("acl any src 0.0.0.0/0\nhttp_access allow any\n");
        assert!(open.any_source_acls().contains("any"));
        assert!(open.localhost_acls().contains("localhost"));
    }

    #[test]
    fn test_min_tls12() {
        let args = |s: &str| s.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        assert!(min_tls12(&args("min-version=1.2"), "min-version"));
        assert!(!min_tls12(&args("min-version=1.0"), "min-version"));
        assert!(min_tls12(
            &args("3129 tls-cert=/x options=NO_SSLv3,NO_TLSv1,NO_TLSv1_1"),
            "tls-min-version"
        ));
        assert!(!min_tls12(&args("3129 tls-cert=/x"), "tls-min-version"));
    }

    #[test]
    fn test_expand_include_literal() {
        assert_eq!(
            expand_include("/etc/squid/extra.conf"),
            vec![PathBuf::from("/etc/squid/extra.conf")]
        );
    }

    #[test]
    fn test_tls13_and_curve() {
        let args = |s: &str| s.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        assert!(no_tls13(&args("3129 options=NO_TLSv1,NO_TLSv1_3")));
        assert!(!no_tls13(&args("3129 options=NO_TLSv1")));
        assert_eq!(
            dh_curve(&args("3129 tls-dh=prime256v1:/etc/dh.pem")),
            Some("prime256v1")
        );
        assert_eq!(dh_curve(&args("3129 tls-dh=/etc/dh.pem")), None);
        assert_eq!(dh_curve(&args("3129")), None);
    }
}
