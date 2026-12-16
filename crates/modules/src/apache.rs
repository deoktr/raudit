//! Apache HTTP server configuration collection.
//!
//! Apache has no full configuration dump (`-D DUMP_CONFIG` needs `mod_info`),
//! the main configuration file is parsed directly, following the `Include`
//! and `IncludeOptional` directives.

use raudit_core::Ctx;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use raudit_core::Rooted;
use raudit_core::check;
use raudit_core::check::State;

use crate::tls::{self, TlsLibrary, curve_list_has_mlkem, weak_ciphers};
use crate::utils;

/// Main configuration file candidates, with the default `ServerRoot` of each.
const CONF_PATHS: [(&str, &str); 3] = [
    // Debian, Ubuntu
    ("/etc/apache2/apache2.conf", "/etc/apache2"),
    // RHEL, Fedora
    ("/etc/httpd/conf/httpd.conf", "/etc/httpd"),
    // Alpine, Arch-like layouts
    ("/etc/apache2/httpd.conf", "/etc/apache2"),
];

/// Debian environment file defining the `${APACHE_RUN_USER}` like variables.
const ENVVARS_PATH: &str = "/etc/apache2/envvars";

/// Maximum `Include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Conditional sections, considered always true and transparent.
const CONDITIONAL_SECTIONS: [&str; 5] =
    ["ifmodule", "ifdefine", "ifversion", "ifdirective", "iffile"];

/// TLS protocol versions known to `SSLProtocol`, oldest first.
const PROTOCOLS: [&str; 5] = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

/// Protocols older than TLS 1.2.
const WEAK_PROTOCOLS: [&str; 3] = ["SSLv3", "TLSv1", "TLSv1.1"];

/// A section enclosing a directive, such as `<VirtualHost *:443>`.
#[derive(Debug, Clone)]
struct Section {
    /// Lowercase section name, such as `virtualhost`.
    name: String,
    args: String,
    /// Unique index of the section, in parse order.
    id: usize,
}

/// A directive with its enclosing, non conditional, sections.
#[derive(Debug, Clone)]
struct Directive {
    /// Lowercase directive name, Apache directives are case insensitive.
    name: String,
    args: Vec<String>,
    sections: Vec<Section>,
}

#[derive(Debug, Clone, Default)]
struct ApacheConfig {
    directives: Vec<Directive>,
    server_root: PathBuf,
    /// Number of sections parsed so far.
    sections: usize,
}

/// A server: a `<VirtualHost>` or the main server.
#[derive(Debug, Clone)]
struct Server {
    label: String,
    /// `None` for the main server.
    vhost: Option<usize>,
    args: String,
}

static APACHE_CONFIG: State<ApacheConfig> = State::new("apache configuration");

static APACHE_TLS_LIBRARY: State<TlsLibrary> = State::new("apache TLS library");

/// `mod_ssl` locations of the distribution packages.
const MOD_SSL_PATHS: [&str; 6] = [
    "/usr/lib/apache2/modules/mod_ssl.so",
    "/usr/lib64/httpd/modules/mod_ssl.so",
    "/usr/lib/httpd/modules/mod_ssl.so",
    "/usr/lib64/apache2/mod_ssl.so",
    "/usr/lib64/apache2-prefork/mod_ssl.so",
    "/usr/lib/apache2/mod_ssl.so",
];

/// Skip if Apache is not installed.
pub fn skip_no_apache(ctx: &Ctx) -> bool {
    utils::which(ctx, "apache2").is_none() && utils::which(ctx, "httpd").is_none()
}

/// Main configuration file path, the first candidate found.
pub fn config_path(ctx: &Ctx) -> &'static str {
    CONF_PATHS
        .iter()
        .map(|(path, _)| *path)
        .find(|path| Path::new(path).rooted(ctx).is_file())
        .unwrap_or(CONF_PATHS[0].0)
}

/// Split a configuration line in words, honoring double quotes.
fn split_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => current.extend(chars.next()),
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

/// Parse the `export NAME=value` lines of the Debian envvars file.
fn parse_envvars(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .filter_map(|line| line.trim().strip_prefix("export "))
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| {
            (
                name.trim().to_string(),
                value.trim().trim_matches(['"', '\'']).to_string(),
            )
        })
        .filter(|(_, value)| !value.contains('$'))
        .collect()
}

/// Replace the `${NAME}` variables known from `env`, others are kept.
fn substitute(word: &str, env: &HashMap<String, String>) -> String {
    let mut result = String::new();
    let mut rest = word;
    while let Some(start) = rest.find("${") {
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        let name = &rest[start + 2..start + end];
        result.push_str(&rest[..start]);
        match env.get(name) {
            Some(value) => result.push_str(value),
            None => result.push_str(&rest[start..=start + end]),
        }
        rest = &rest[start + end + 1..];
    }
    result.push_str(rest);
    result
}

/// Whether `name` matches the `*` and `?` wildcard `pattern`.
fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Files matched by an `Include` argument: a file, every file of a directory,
/// or a wildcard in the last path component, sorted like Apache does.
fn include_files(ctx: &Ctx, path: &Path) -> Vec<PathBuf> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (dir, pattern) = if name.contains(['*', '?']) {
        (path.parent().unwrap_or(Path::new("/")), Some(name))
    } else if path.rooted(ctx).is_dir() {
        (path, None)
    } else {
        return vec![path.to_path_buf()];
    };
    let Ok(entries) = ctx.read_dir(dir) else {
        return vec![];
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.rooted(ctx).is_file())
        .filter(|path| {
            pattern.as_deref().is_none_or(|pattern| {
                path.file_name()
                    .is_some_and(|name| wildcard_match(pattern, &name.to_string_lossy()))
            })
        })
        .collect();
    files.sort();
    files
}

impl ApacheConfig {
    /// Resolve a path relative to the `ServerRoot`.
    fn resolve(&self, path: &str) -> PathBuf {
        if path.starts_with('/') {
            PathBuf::from(path)
        } else {
            self.server_root.join(path)
        }
    }

    /// Parse a configuration content, `stack` holds the sections open when
    /// the content starts, an included file inherits them.
    fn parse(
        &mut self,
        ctx: &Ctx,
        content: &str,
        stack: &mut Vec<Option<Section>>,
        env: &HashMap<String, String>,
        depth: usize,
    ) {
        let mut pending = String::new();
        for line in content.lines() {
            // line continuation
            if let Some(start) = line.strip_suffix('\\') {
                pending.push_str(start);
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
                // only close a section matching by name, ignore stray ones
                if let Some(position) = stack.iter().rposition(|section| {
                    section.as_ref().map_or_else(
                        || CONDITIONAL_SECTIONS.contains(&name.as_str()),
                        |s| s.name == name,
                    )
                }) {
                    stack.truncate(position);
                }
                continue;
            }

            if let Some(open) = line.strip_prefix('<') {
                let open = open.trim_end_matches('>').trim();
                let (name, args) = open.split_once(char::is_whitespace).unwrap_or((open, ""));
                let name = name.to_ascii_lowercase();
                if CONDITIONAL_SECTIONS.contains(&name.as_str()) {
                    stack.push(None);
                } else {
                    self.sections += 1;
                    stack.push(Some(Section {
                        name,
                        args: substitute(args.trim(), env),
                        id: self.sections,
                    }));
                }
                continue;
            }

            let words: Vec<String> = split_words(line)
                .iter()
                .map(|word| substitute(word, env))
                .collect();
            let Some(first) = words.first() else { continue };
            let name = first.to_ascii_lowercase();
            let args = words[1..].to_vec();

            match name.as_str() {
                "serverroot" => {
                    if let Some(root) = args.first() {
                        self.server_root = PathBuf::from(root);
                    }
                }
                "include" | "includeoptional" if depth < MAX_INCLUDE_DEPTH => {
                    if let Some(target) = args.first() {
                        for file in include_files(ctx, &self.resolve(target)) {
                            if let Ok(content) = ctx.read_to_string(&file) {
                                let mut nested = stack.clone();
                                self.parse(ctx, &content, &mut nested, env, depth + 1);
                            }
                        }
                    }
                    continue;
                }
                _ => {}
            }

            self.directives.push(Directive {
                name,
                args,
                sections: stack.iter().flatten().cloned().collect(),
            });
        }
    }

    /// Directives named `name` (lowercase) at the server or virtual host
    /// level, out of any `<Directory>`, `<Location>` or `<Files>` section.
    fn server_level(&self, name: &str, vhost: Option<usize>) -> Option<&Directive> {
        self.server_level_matching(|directive| directive.name == name, vhost)
    }

    /// Last directive matching `matches` at the server or virtual host level.
    fn server_level_matching<F>(&self, matches: F, vhost: Option<usize>) -> Option<&Directive>
    where
        F: Fn(&Directive) -> bool,
    {
        self.directives.iter().rev().find(|directive| {
            matches(directive)
                && match vhost {
                    None => directive.sections.is_empty(),
                    Some(id) => {
                        directive.sections.len() == 1
                            && directive.sections[0].name == "virtualhost"
                            && directive.sections[0].id == id
                    }
                }
        })
    }

    /// Effective value of `name` for a server: its own, else the main
    /// server one.
    fn effective(&self, name: &str, server: &Server) -> Option<&Directive> {
        server
            .vhost
            .and_then(|id| self.server_level(name, Some(id)))
            .or_else(|| self.server_level(name, None))
    }

    /// Every directive in a server, at any depth.
    fn in_server<'a>(&'a self, server: &'a Server) -> impl Iterator<Item = &'a Directive> + 'a {
        self.directives
            .iter()
            .filter(move |directive| match server.vhost {
                None => !directive
                    .sections
                    .iter()
                    .any(|section| section.name == "virtualhost"),
                Some(id) => directive
                    .sections
                    .first()
                    .is_some_and(|section| section.name == "virtualhost" && section.id == id),
            })
    }

    /// Every `<VirtualHost>`, or the main server alone when there is none.
    fn servers(&self) -> Vec<Server> {
        let mut servers: Vec<Server> = Vec::new();
        for directive in &self.directives {
            if let Some(section) = directive.sections.first()
                && section.name == "virtualhost"
                && !servers
                    .iter()
                    .any(|server| server.vhost == Some(section.id))
            {
                servers.push(Server {
                    label: self.vhost_label(section),
                    vhost: Some(section.id),
                    args: section.args.clone(),
                });
            }
        }
        if servers.is_empty() {
            servers.push(Server {
                label: "main server".to_string(),
                vhost: None,
                args: String::new(),
            });
        }
        servers
    }

    fn vhost_label(&self, section: &Section) -> String {
        let name = self
            .directives
            .iter()
            .find(|directive| {
                directive.name == "servername"
                    && directive.sections.len() == 1
                    && directive.sections[0].id == section.id
            })
            .and_then(|directive| directive.args.first().cloned());
        match name {
            Some(name) => format!("{} ({})", section.args, name),
            None => section.args.clone(),
        }
    }

    /// Servers with `SSLEngine on`.
    fn tls_servers(&self) -> Vec<Server> {
        self.servers()
            .into_iter()
            .filter(|server| {
                self.effective("sslengine", server)
                    .is_some_and(|directive| {
                        directive
                            .args
                            .first()
                            .is_some_and(|arg| arg.eq_ignore_ascii_case("on"))
                    })
            })
            .collect()
    }
}

/// Read and parse the main configuration file.
fn get_apache_config(ctx: &Ctx) -> Result<ApacheConfig, String> {
    let (path, root) = CONF_PATHS
        .iter()
        .find(|(path, _)| Path::new(path).rooted(ctx).is_file())
        .ok_or_else(|| {
            format!(
                "no configuration file found in: {}",
                CONF_PATHS
                    .iter()
                    .map(|(path, _)| *path)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
    let content = ctx
        .read_to_string(path)
        .map_err(|err| format!("failed to read {:?}: {}", path, err))?;
    let env = ctx
        .read_to_string(ENVVARS_PATH)
        .map(|content| parse_envvars(&content))
        .unwrap_or_default();

    let mut config = ApacheConfig {
        server_root: PathBuf::from(root),
        ..Default::default()
    };
    config.parse(ctx, &content, &mut Vec::new(), &env, 0);
    Ok(config)
}

/// Init the Apache configuration.
pub fn init_apache_config(ctx: &Ctx) {
    APACHE_CONFIG.init(ctx, || get_apache_config(ctx));
}

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// First argument of a directive, lowercase.
fn first_arg(directive: Option<&Directive>) -> Option<String> {
    directive.and_then(|directive| directive.args.first().map(|arg| arg.to_ascii_lowercase()))
}

fn server_tokens_failure(config: &ApacheConfig) -> Option<String> {
    match first_arg(config.server_level("servertokens", None)).as_deref() {
        Some("prod") | Some("productonly") => None,
        Some(value) => Some(format!("`ServerTokens {}`", value)),
        None => Some("`ServerTokens` not set, defaults to `Full`".to_string()),
    }
}

/// Check that `ServerTokens` is set to `Prod`.
pub fn check_server_tokens(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| match server_tokens_failure(config) {
        Some(message) => (check::CheckState::Fail, Some(message)),
        None => (check::CheckState::Pass, None),
    })
}

/// Every instance of `name` whose first argument is not `expected`, with
/// the default when the main server does not set it.
fn all_values_failures(
    config: &ApacheConfig,
    name: &str,
    expected: &str,
    default: &str,
) -> Vec<String> {
    let mut failures: Vec<String> = config
        .directives
        .iter()
        .filter(|directive| directive.name == name)
        .filter(|directive| {
            !directive
                .args
                .first()
                .is_some_and(|arg| arg.eq_ignore_ascii_case(expected))
        })
        .map(|directive| format!("`{}`", directive.args.join(" ")))
        .collect();
    if config.server_level(name, None).is_none() && !default.eq_ignore_ascii_case(expected) {
        failures.push(format!("not set, defaults to `{}`", default));
    }
    failures
}

/// Check that `ServerSignature` is off everywhere, the default.
pub fn check_server_signature(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| {
        result(
            all_values_failures(config, "serversignature", "off", "off")
                .into_iter()
                .map(|failure| format!("ServerSignature {}", failure))
                .collect(),
        )
    })
}

/// Check that `TraceEnable` is off everywhere, it defaults to on.
pub fn check_trace_enable(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| {
        result(
            all_values_failures(config, "traceenable", "off", "on")
                .into_iter()
                .map(|failure| format!("TraceEnable {}", failure))
                .collect(),
        )
    })
}

/// Label of the innermost section of a directive, for messages.
fn context(directive: &Directive) -> String {
    match directive.sections.last() {
        Some(section) => format!("<{} {}>", section.name, section.args),
        None => "server config".to_string(),
    }
}

fn indexes_failures(config: &ApacheConfig) -> Vec<String> {
    config
        .directives
        .iter()
        .filter(|directive| directive.name == "options")
        .filter(|directive| {
            directive.args.iter().any(|arg| {
                let arg = arg.to_ascii_lowercase();
                arg == "indexes" || arg == "+indexes" || arg == "all"
            })
        })
        .map(|directive| {
            format!(
                "`Options {}` in `{}`",
                directive.args.join(" "),
                context(directive)
            )
        })
        .collect()
}

/// Check that no `Options` directive enables the directory listing.
pub fn check_no_indexes(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| result(indexes_failures(config)))
}

fn user_failure(config: &ApacheConfig) -> Option<String> {
    let user = config.server_level("user", None)?.args.first()?;
    if user == "root" || user == "#0" {
        Some(format!("`User {}`", user))
    } else if user.contains("${") {
        Some(format!("`User {}` could not be resolved", user))
    } else {
        None
    }
}

/// Check that the worker processes do not run as root, the default user is
/// `#-1`.
pub fn check_user_not_root(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| match user_failure(config) {
        Some(message) => (check::CheckState::Fail, Some(message)),
        None => (check::CheckState::Pass, None),
    })
}

/// Protocols enabled by an `SSLProtocol` value.
///
/// A keyword without `+` or `-` replaces the set, `all` stands for every
/// TLS version, SSLv3 is not in it with the current OpenSSL builds.
fn enabled_protocols(args: &[String]) -> Vec<&'static str> {
    let mut enabled: Vec<bool> = vec![false; PROTOCOLS.len()];
    for arg in args {
        let (action, name) = match arg.chars().next() {
            Some('+') => ('+', &arg[1..]),
            Some('-') => ('-', &arg[1..]),
            _ => ('=', arg.as_str()),
        };
        let name = name.to_ascii_lowercase();
        let selected: Vec<bool> = PROTOCOLS
            .iter()
            .map(|protocol| match name.as_str() {
                "all" => *protocol != "SSLv3",
                "tlsv1.0" => *protocol == "TLSv1",
                _ => protocol.eq_ignore_ascii_case(&name),
            })
            .collect();
        for (index, selected) in selected.iter().enumerate() {
            match action {
                '+' => enabled[index] |= selected,
                '-' => enabled[index] &= !selected,
                _ => enabled[index] = *selected,
            }
        }
    }
    PROTOCOLS
        .iter()
        .zip(enabled)
        .filter(|(_, enabled)| *enabled)
        .map(|(protocol, _)| *protocol)
        .collect()
}

/// Protocols of a TLS server, the default is `all -SSLv3`.
fn server_protocols(config: &ApacheConfig, server: &Server) -> Vec<&'static str> {
    match config.effective("sslprotocol", server) {
        Some(directive) => enabled_protocols(&directive.args),
        None => enabled_protocols(&["all".to_string(), "-SSLv3".to_string()]),
    }
}

/// Run `checker` on every TLS server, pass with a message when there is none.
fn for_each_tls_server<F>(ctx: &Ctx, checker: F) -> check::CheckReturn
where
    F: Fn(&ApacheConfig, &Server) -> Option<String>,
{
    APACHE_CONFIG.with(ctx, |config| {
        let servers = config.tls_servers();
        if servers.is_empty() {
            return (
                check::CheckState::Pass,
                Some("no server with `SSLEngine on`".to_string()),
            );
        }
        result(
            servers
                .iter()
                .filter_map(|server| {
                    checker(config, server).map(|message| format!("`{}` {}", server.label, message))
                })
                .collect(),
        )
    })
}

fn weak_protocols_failure(config: &ApacheConfig, server: &Server) -> Option<String> {
    let weak: Vec<&str> = server_protocols(config, server)
        .into_iter()
        .filter(|protocol| WEAK_PROTOCOLS.contains(protocol))
        .collect();
    (!weak.is_empty()).then(|| format!("enables {}", weak.join(", ")))
}

/// Check that no TLS server enables a protocol older than TLS 1.2.
pub fn check_no_weak_protocols(ctx: &Ctx) -> check::CheckReturn {
    for_each_tls_server(ctx, weak_protocols_failure)
}

/// Check that every TLS server enables TLS 1.3.
pub fn check_tls13_enabled(ctx: &Ctx) -> check::CheckReturn {
    for_each_tls_server(ctx, |config, server| {
        (!server_protocols(config, server).contains(&"TLSv1.3"))
            .then(|| "has TLSv1.3 disabled".to_string())
    })
}

/// Key exchange groups of a server, set with `SSLOpenSSLConfCmd Curves` or
/// `SSLOpenSSLConfCmd Groups`, its own else the main server one.
fn server_groups(config: &ApacheConfig, server: &Server) -> Option<String> {
    let matches = |directive: &Directive| {
        directive.name == "sslopensslconfcmd"
            && directive.args.first().is_some_and(|command| {
                command.eq_ignore_ascii_case("curves") || command.eq_ignore_ascii_case("groups")
            })
    };
    server
        .vhost
        .and_then(|id| config.server_level_matching(matches, Some(id)))
        .or_else(|| config.server_level_matching(matches, None))
        .map(|directive| directive.args[1..].join(" "))
}

fn get_apache_tls_library(ctx: &Ctx) -> Result<TlsLibrary, String> {
    tls::linked_tls_library_at(ctx, &MOD_SSL_PATHS)
}

/// Init the TLS library `mod_ssl` is linked against.
pub fn init_apache_tls_library(ctx: &Ctx) {
    APACHE_TLS_LIBRARY.init(ctx, || get_apache_tls_library(ctx));
}

/// Check that `mod_ssl` is linked against a TLS library implementing ML-KEM.
pub fn check_tls_library_pqc(ctx: &Ctx) -> check::CheckReturn {
    APACHE_TLS_LIBRARY.with(ctx, tls::check_library_pqc)
}

/// Check that every TLS server offers an ML-KEM hybrid group, an unset
/// group list uses the TLS library defaults.
pub fn check_groups_pqc(ctx: &Ctx) -> check::CheckReturn {
    let library = APACHE_TLS_LIBRARY.try_get(ctx).ok();
    for_each_tls_server(ctx, |config, server| {
        match server_groups(config, server) {
        Some(groups) => (!curve_list_has_mlkem(&groups))
            .then(|| format!("has no ML-KEM hybrid group in `{}`", groups)),
        None => (!library.is_some_and(TlsLibrary::mlkem_by_default)).then(|| {
            format!(
                "sets no `SSLOpenSSLConfCmd Groups` and `{}` offers no ML-KEM hybrid group by default",
                library.map_or_else(|| "unknown TLS library".to_string(), TlsLibrary::name)
            )
        }),
    }
    })
}

/// Weak TLS 1.2 ciphers of a server, `SSLCipherSuite TLSv1.3 ...` selects
/// TLS 1.3 suites and is ignored, the OpenSSL defaults exclude weak ciphers.
fn weak_ciphers_failure(config: &ApacheConfig, server: &Server) -> Option<String> {
    let tls12 = |directive: &&Directive| {
        directive.name == "sslciphersuite"
            && !(directive.args.len() > 1 && directive.args[0].eq_ignore_ascii_case("TLSv1.3"))
    };
    let at_level = |vhost: Option<usize>| {
        config
            .directives
            .iter()
            .rev()
            .filter(tls12)
            .find(|directive| match vhost {
                Some(id) => directive.sections.len() == 1 && directive.sections[0].id == id,
                None => directive.sections.is_empty(),
            })
    };
    let directive = server
        .vhost
        .and_then(|id| at_level(Some(id)))
        .or_else(|| at_level(None))?;
    let weak = weak_ciphers(directive.args.last()?);
    (!weak.is_empty()).then(|| format!("enables weak ciphers: {}", weak.join(", ")))
}

/// Check that no TLS server enables a weak TLS 1.2 cipher.
pub fn check_no_weak_ciphers(ctx: &Ctx) -> check::CheckReturn {
    for_each_tls_server(ctx, weak_ciphers_failure)
}

fn proxy_verify_failures(config: &ApacheConfig) -> Vec<String> {
    let mut servers = config.servers();
    if servers.iter().all(|server| server.vhost.is_some()) {
        servers.push(Server {
            label: "main server".to_string(),
            vhost: None,
            args: String::new(),
        });
    }
    let is = |directive: Option<&Directive>, value: &str| {
        first_arg(directive).is_some_and(|arg| arg == value)
    };
    let mut failures = Vec::new();
    for server in &servers {
        if !is(config.effective("sslproxyengine", server), "on") {
            continue;
        }
        if !is(config.effective("sslproxyverify", server), "require") {
            failures.push(format!(
                "`{}` without `SSLProxyVerify require`",
                server.label
            ));
        }
        if is(config.effective("sslproxycheckpeername", server), "off") {
            failures.push(format!(
                "`{}` with `SSLProxyCheckPeerName off`",
                server.label
            ));
        }
    }
    failures
}

/// Check that the TLS certificates of the proxied backends are verified.
pub fn check_proxy_verify(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| result(proxy_verify_failures(config)))
}

/// Whether a `Header` directive sets `header`.
fn header_sets(directive: &Directive, header: &str) -> bool {
    if directive.name != "header" {
        return false;
    }
    let mut args = directive.args.iter().peekable();
    // optional condition
    if args.peek().is_some_and(|arg| {
        arg.eq_ignore_ascii_case("always") || arg.eq_ignore_ascii_case("onsuccess")
    }) {
        args.next();
    }
    let action = args.next().map(|arg| arg.to_ascii_lowercase());
    matches!(
        action.as_deref(),
        Some("set" | "add" | "append" | "merge" | "setifempty")
    ) && args
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case(header))
}

/// Whether a server sets `header` at its level or inherits it from the main
/// server.
fn server_sets_header(config: &ApacheConfig, server: &Server, header: &str) -> bool {
    config.directives.iter().any(|directive| {
        header_sets(directive, header)
            && (directive.sections.is_empty()
                || server.vhost.is_some_and(|id| {
                    directive.sections.len() == 1 && directive.sections[0].id == id
                }))
    })
}

fn header_failures(config: &ApacheConfig, servers: &[Server], header: &str) -> Vec<String> {
    servers
        .iter()
        .filter(|server| !server_sets_header(config, server, header))
        .map(|server| format!("`{}` does not set `{}`", server.label, header))
        .collect()
}

/// Check that every server sets the `header` response header.
pub fn check_header(ctx: &Ctx, header: &str) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| {
        result(header_failures(config, &config.servers(), header))
    })
}

/// Check that every TLS server sets the `Strict-Transport-Security` header.
pub fn check_hsts(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| {
        let servers = config.tls_servers();
        if servers.is_empty() {
            return (
                check::CheckState::Pass,
                Some("no server with `SSLEngine on`".to_string()),
            );
        }
        result(header_failures(
            config,
            &servers,
            "Strict-Transport-Security",
        ))
    })
}

/// Whether a `<VirtualHost>` address, or a `Listen` value, uses the port 80.
fn address_is_http(address: &str) -> bool {
    address.split_whitespace().any(|address| {
        address == "80"
            || address
                .rsplit_once(':')
                .is_some_and(|(_, port)| port == "80")
    })
}

/// Whether a server redirects to HTTPS with `Redirect` or `RewriteRule`.
fn server_redirects_to_https(config: &ApacheConfig, server: &Server) -> bool {
    config
        .in_server(server)
        .any(|directive| match directive.name.as_str() {
            "redirect" | "redirectmatch" | "redirectpermanent" | "redirecttemp" => directive
                .args
                .iter()
                .any(|arg| arg.to_ascii_lowercase().starts_with("https://")),
            "rewriterule" => directive
                .args
                .get(1)
                .is_some_and(|target| target.to_ascii_lowercase().starts_with("https://")),
            _ => false,
        })
}

fn https_redirect_failures(config: &ApacheConfig) -> Vec<String> {
    config
        .servers()
        .iter()
        .filter(|server| match server.vhost {
            Some(_) => address_is_http(&server.args),
            None => config.directives.iter().any(|directive| {
                directive.name == "listen"
                    && directive
                        .args
                        .first()
                        .is_some_and(|arg| address_is_http(arg))
            }),
        })
        .filter(|server| !server_redirects_to_https(config, server))
        .map(|server| {
            format!(
                "`{}` listens on port 80 without an HTTPS redirect",
                server.label
            )
        })
        .collect()
}

/// Check that every server listening on the port 80 redirects to HTTPS.
pub fn check_https_redirect(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| result(https_redirect_failures(config)))
}

/// Private key files of `SSLCertificateKeyFile`, relative to the
/// `ServerRoot`.
fn key_files(config: &ApacheConfig) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = config
        .directives
        .iter()
        .filter(|directive| directive.name == "sslcertificatekeyfile")
        .filter_map(|directive| directive.args.first())
        .map(|path| config.resolve(path))
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Check that the TLS private key files are not accessible by other users,
/// nor writable by their group.
pub fn check_key_permissions(ctx: &Ctx) -> check::CheckReturn {
    APACHE_CONFIG.with(ctx, |config| {
        result(
            key_files(config)
                .iter()
                .filter_map(|path| match ctx.metadata(path) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(ctx: &Ctx, content: &str) -> ApacheConfig {
        let mut config = ApacheConfig {
            server_root: PathBuf::from("/nonexistent"),
            ..Default::default()
        };
        config.parse(ctx, content, &mut Vec::new(), &HashMap::new(), 0);
        config
    }

    const DEBIAN: &str = r#"
ServerTokens OS
ServerSignature On
TraceEnable Off
User ${APACHE_RUN_USER}
<Directory /var/www/>
    Options Indexes FollowSymLinks
    AllowOverride None
</Directory>
<IfModule ssl_module>
    Listen 443
</IfModule>
<VirtualHost *:80>
    ServerName example.com
    DocumentRoot /var/www/html
</VirtualHost>
<VirtualHost *:443>
    ServerName example.com
    SSLEngine on
    SSLCertificateKeyFile /etc/ssl/private/ssl-cert-snakeoil.key
</VirtualHost>
"#;

    const HARDENED: &str = r#"
ServerTokens Prod
ServerSignature Off
TraceEnable Off
User www-data
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
<Directory /var/www/>
    Options -Indexes +FollowSymLinks
</Directory>
<VirtualHost *:80>
    ServerName example.com
    RewriteEngine on
    RewriteRule ^(.*)$ https://%{HTTP_HOST}$1 [R=301,L]
</VirtualHost>
<VirtualHost *:443>
    ServerName example.com
    SSLEngine on
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"
    SSLProxyEngine on
    SSLProxyVerify require
</VirtualHost>
"#;

    #[test]
    fn test_split_words() {
        assert_eq!(
            split_words(r#"Header always set X-Frame-Options "DENY""#),
            vec!["Header", "always", "set", "X-Frame-Options", "DENY"]
        );
        assert_eq!(
            split_words(r#"Header set A "a \"b\" c""#),
            vec!["Header", "set", "A", r#"a "b" c"#]
        );
    }

    #[test]
    fn test_substitute() {
        let env = parse_envvars("export APACHE_RUN_USER=www-data\nexport X=$Y\n");
        assert_eq!(substitute("${APACHE_RUN_USER}", &env), "www-data");
        assert_eq!(substitute("${X}/a", &env), "${X}/a");
    }

    #[test]
    fn test_wildcard_match() {
        assert!(wildcard_match("*.conf", "000-default.conf"));
        assert!(wildcard_match("*.load", "ssl.load"));
        assert!(!wildcard_match("*.conf", "ssl.load"));
        assert!(wildcard_match("a?c", "abc"));
    }

    #[test]
    fn test_parse_sections() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(ctx, DEBIAN);
        let servers = config.servers();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].label, "*:80 (example.com)");
        // IfModule is transparent
        let listen = config
            .directives
            .iter()
            .find(|d| d.name == "listen")
            .unwrap();
        assert!(listen.sections.is_empty());
        assert_eq!(config.tls_servers().len(), 1);
    }

    #[test]
    fn test_debian_defaults_fail() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(ctx, DEBIAN);
        assert!(server_tokens_failure(&config).is_some());
        assert_eq!(
            all_values_failures(&config, "serversignature", "off", "off").len(),
            1
        );
        assert!(all_values_failures(&config, "traceenable", "off", "on").is_empty());
        assert_eq!(indexes_failures(&config).len(), 1);
        assert!(user_failure(&config).is_some());
        let tls = &config.tls_servers()[0];
        assert!(weak_protocols_failure(&config, tls).is_some());
        assert_eq!(
            header_failures(&config, &config.servers(), "X-Frame-Options").len(),
            2
        );
        assert_eq!(https_redirect_failures(&config).len(), 1);
        assert_eq!(
            key_files(&config),
            vec![PathBuf::from("/etc/ssl/private/ssl-cert-snakeoil.key")]
        );
    }

    #[test]
    fn test_hardened_passes() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(ctx, HARDENED);
        assert!(server_tokens_failure(&config).is_none());
        assert!(all_values_failures(&config, "serversignature", "off", "off").is_empty());
        assert!(indexes_failures(&config).is_empty());
        assert!(user_failure(&config).is_none());
        let tls = &config.tls_servers()[0];
        assert!(weak_protocols_failure(&config, tls).is_none());
        assert!(weak_ciphers_failure(&config, tls).is_none());
        assert!(proxy_verify_failures(&config).is_empty());
        assert!(header_failures(&config, &config.servers(), "X-Frame-Options").is_empty());
        assert!(
            header_failures(&config, &config.tls_servers(), "Strict-Transport-Security").is_empty()
        );
        assert!(https_redirect_failures(&config).is_empty());
    }

    #[test]
    fn test_trace_enable_default_and_override() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(
            ctx,
            "<VirtualHost *:80>\nTraceEnable extended\n</VirtualHost>\n",
        );
        assert_eq!(
            all_values_failures(&config, "traceenable", "off", "on").len(),
            2
        );
    }

    #[test]
    fn test_enabled_protocols() {
        let protocols = |value: &str| {
            enabled_protocols(
                &value
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            protocols("all -SSLv3"),
            vec!["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(
            protocols("-all +TLSv1.2 +TLSv1.3"),
            vec!["TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(protocols("all -TLSv1 -TLSv1.1"), vec!["TLSv1.2", "TLSv1.3"]);
        // a keyword without sign replaces the set
        assert_eq!(protocols("TLSv1.2 TLSv1.3"), vec!["TLSv1.3"]);
        assert_eq!(protocols("-all +TLSv1.2"), vec!["TLSv1.2"]);
    }

    #[test]
    fn test_vhost_overrides() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(
            ctx,
            "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLCipherSuite HIGH:!aNULL\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol all\nSSLCipherSuite HIGH:RC4-SHA\nSSLProxyEngine on\n</VirtualHost>\n",
        );
        let tls = &config.tls_servers()[0];
        assert!(weak_protocols_failure(&config, tls).is_some());
        assert!(weak_ciphers_failure(&config, tls).is_some());
        assert_eq!(proxy_verify_failures(&config).len(), 1);
    }

    #[test]
    fn test_header_in_directory_does_not_count() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(
            ctx,
            "<VirtualHost *:443>\n<Location />\nHeader set X-Frame-Options DENY\n</Location>\n</VirtualHost>\n",
        );
        assert_eq!(
            header_failures(&config, &config.servers(), "X-Frame-Options").len(),
            1
        );
    }

    #[test]
    fn test_main_server_redirect() {
        let ctx = &raudit_core::Ctx::new();
        let config = parse(ctx, "Listen 80\n");
        assert_eq!(https_redirect_failures(&config).len(), 1);
        let config = parse(
            ctx,
            "Listen 80\nRedirect permanent / https://example.com/\n",
        );
        assert!(https_redirect_failures(&config).is_empty());
        let config = parse(ctx, "Listen 443\n");
        assert!(https_redirect_failures(&config).is_empty());
    }
}
