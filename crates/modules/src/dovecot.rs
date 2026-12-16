//! Dovecot IMAP/POP3 server configuration.
//!
//! Reads `/etc/dovecot/dovecot.conf` and the files it includes with
//! `!include` and `!include_try` (relative paths are relative to the
//! including file, `*` globs in the file name). Only the global settings are
//! kept, the last value wins; the settings of a one-word section, such as the
//! Dovecot 2.4 `ssl_server { cert_file = ... }`, are kept with the section
//! name as prefix (`ssl_server_cert_file`). Settings inside `protocol`,
//! `service`, `local`, `remote`, `passdb`... sections are ignored.
//!
//! Both the Dovecot 2.3 and 2.4 setting names are handled, unset settings
//! take the defaults of the version.

use raudit_core::Ctx;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use raudit_core::check;
use raudit_core::check::State;

use crate::tls::{self, TlsLibrary, WEAK_PROTOCOLS, curve_list_has_mlkem, weak_ciphers};
use crate::utils;

const DOVECOT_CONF: &str = "/etc/dovecot/dovecot.conf";

/// Maximum `!include` nesting, guards against include loops.
const MAX_INCLUDE_DEPTH: usize = 8;

/// Dovecot loads OpenSSL from this plugin, not from the main binary.
const SSL_IOSTREAM_PATHS: [&str; 4] = [
    "/usr/lib/dovecot/libssl_iostream_openssl.so",
    "/usr/lib64/dovecot/libssl_iostream_openssl.so",
    "/usr/lib/x86_64-linux-gnu/dovecot/libssl_iostream_openssl.so",
    "/usr/lib/aarch64-linux-gnu/dovecot/libssl_iostream_openssl.so",
];

/// SASL mechanisms needing a plaintext-equivalent password storage, or
/// broken.
const LEGACY_MECHANISMS: [&str; 7] = [
    "cram-md5",
    "digest-md5",
    "ntlm",
    "rpa",
    "apop",
    "skey",
    "otp",
];

static DOVECOT_CONFIG: State<Config> = State::new("Dovecot configuration");

static DOVECOT_TLS_LIBRARY: State<TlsLibrary> = State::new("Dovecot TLS library");

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Global setting values, by name.
    pub settings: HashMap<String, String>,
    /// Configuration files read, the main one first.
    pub files: Vec<PathBuf>,
}

impl Config {
    fn get(&self, name: &str) -> Option<&str> {
        self.settings.get(name).map(String::as_str)
    }

    /// First set setting of `names`, Dovecot 2.4 renamed many settings.
    fn get_any(&self, names: &[&str]) -> Option<&str> {
        names.iter().find_map(|name| self.get(name))
    }

    /// Boolean setting, `None` when unset.
    fn bool(&self, name: &str) -> Option<bool> {
        self.get(name).map(is_yes)
    }

    /// TLS is enabled: `ssl` is `yes` (the default) or `required`.
    fn tls_enabled(&self) -> bool {
        self.get("ssl").is_none_or(|value| value != "no")
    }
}

fn is_yes(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "yes" | "true" | "1")
}

/// Skip if Dovecot is not installed.
pub fn skip_no_dovecot(ctx: &Ctx) -> bool {
    utils::which(ctx, "dovecot").is_none()
}

/// Remove a `#` comment, Dovecot has no comment inside quoted values in
/// the settings checked.
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

#[derive(Default)]
struct Parser {
    config: Config,
    /// Open sections: the prefix of a one-word section, `None` for the
    /// ignored ones.
    stack: Vec<Option<String>>,
}

impl Parser {
    /// Prefix of the settings of the current section, `None` when ignored.
    fn prefix(&self) -> Option<String> {
        let mut prefix = String::new();
        for section in &self.stack {
            prefix.push_str(section.as_ref()?);
            prefix.push('_');
        }
        Some(prefix)
    }

    fn parse(
        &mut self,
        file: &Path,
        content: &str,
        read: &dyn Fn(&str) -> Vec<(PathBuf, String)>,
        depth: usize,
    ) {
        self.config.files.push(file.to_path_buf());
        for line in content.lines() {
            let line = strip_comment(line).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line
                .strip_prefix("!include_try")
                .or_else(|| line.strip_prefix("!include"))
            {
                if depth >= MAX_INCLUDE_DEPTH {
                    continue;
                }
                let pattern = unquote(rest.trim());
                let pattern = if pattern.starts_with('/') {
                    pattern.to_string()
                } else {
                    file.parent()
                        .unwrap_or(Path::new("/"))
                        .join(pattern)
                        .to_string_lossy()
                        .into_owned()
                };
                for (path, included) in read(&pattern) {
                    self.parse(&path, &included, read, depth + 1);
                }
                continue;
            }
            if line == "}" {
                self.stack.pop();
                continue;
            }
            if let Some(header) = line.strip_suffix('{') {
                let words: Vec<&str> = header.split_whitespace().collect();
                let section =
                    (words.len() == 1 && !header.contains('=')).then(|| words[0].to_string());
                self.stack.push(section);
                continue;
            }
            let Some((name, value)) = line.split_once('=') else {
                continue;
            };
            if let Some(prefix) = self.prefix() {
                self.config.settings.insert(
                    format!("{}{}", prefix, name.trim()),
                    unquote(value.trim()).to_string(),
                );
            }
        }
    }
}

/// Parse a configuration, `read` returns the files of an `!include` pattern.
pub fn parse_config(
    file: &Path,
    content: &str,
    read: &dyn Fn(&str) -> Vec<(PathBuf, String)>,
) -> Config {
    let mut parser = Parser::default();
    parser.parse(file, content, read, 0);
    parser.config
}

fn read_config(ctx: &Ctx) -> Result<Config, String> {
    let content = ctx
        .read_to_string(DOVECOT_CONF)
        .map_err(|err| format!("failed to read `{}`: {}", DOVECOT_CONF, err))?;
    let read = |pattern: &str| {
        utils::expand_include(ctx, pattern)
            .into_iter()
            .filter_map(|p| ctx.read_to_string(&p).ok().map(|c| (p, c)))
            .collect()
    };
    Ok(parse_config(Path::new(DOVECOT_CONF), &content, &read))
}

/// Init the Dovecot configuration.
pub fn init_dovecot_config(ctx: &Ctx) {
    DOVECOT_CONFIG.init(ctx, || read_config(ctx));
}

/// Run `failure` on the configuration, fail with the message returned.
fn check_config<F>(ctx: &Ctx, failure: F) -> check::CheckReturn
where
    F: Fn(&Config) -> Option<String>,
{
    DOVECOT_CONFIG.with(ctx, |config| match failure(config) {
        None => (check::CheckState::Pass, None),
        Some(message) => (check::CheckState::Fail, Some(message)),
    })
}

/// Run `failure` when TLS is enabled, fail otherwise.
fn check_tls<F>(ctx: &Ctx, failure: F) -> check::CheckReturn
where
    F: Fn(&Config) -> Option<String>,
{
    check_config(ctx, |config| {
        if config.tls_enabled() {
            failure(config)
        } else {
            Some("TLS is disabled (`ssl = no`)".to_string())
        }
    })
}

/// Check that TLS is enabled.
pub fn check_ssl_enabled(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        (!config.tls_enabled()).then(|| "`ssl = no`".to_string())
    })
}

/// Check that cleartext authentication is refused without TLS: Dovecot 2.3
/// `disable_plaintext_auth` (default yes), 2.4 `auth_allow_cleartext`
/// (default no).
pub fn check_no_cleartext_auth(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        if config.bool("disable_plaintext_auth") == Some(false) {
            Some("`disable_plaintext_auth = no`".to_string())
        } else if config.bool("auth_allow_cleartext") == Some(true) {
            Some("`auth_allow_cleartext = yes`".to_string())
        } else {
            None
        }
    })
}

/// Check that `ssl_min_protocol` is TLS 1.2 or later, the default since
/// Dovecot 2.3.15.
pub fn check_ssl_min_protocol(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| {
        let value = config.get("ssl_min_protocol")?;
        (value.eq_ignore_ascii_case("ANY")
            || WEAK_PROTOCOLS
                .iter()
                .any(|weak| value.eq_ignore_ascii_case(weak)))
        .then(|| format!("`ssl_min_protocol = {}`", value))
    })
}

/// Check that `ssl_cipher_list` enables no weak cipher, the default is safe.
pub fn check_ssl_ciphers(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| {
        let value = config.get("ssl_cipher_list")?;
        let weak = weak_ciphers(value);
        (!weak.is_empty()).then(|| format!("weak ciphers: {}", weak.join(", ")))
    })
}

/// Mechanisms of `auth_mechanisms`, lowercase, default `plain`.
fn mechanisms(config: &Config) -> Vec<String> {
    config
        .get("auth_mechanisms")
        .unwrap_or("plain")
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Check that the `anonymous` SASL mechanism is not enabled.
pub fn check_no_anonymous(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        mechanisms(config)
            .contains(&"anonymous".to_string())
            .then(|| "`anonymous` in `auth_mechanisms`".to_string())
    })
}

/// Check that no legacy SASL mechanism is enabled.
pub fn check_no_legacy_mechanisms(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let legacy: Vec<String> = mechanisms(config)
            .into_iter()
            .filter(|m| LEGACY_MECHANISMS.contains(&m.as_str()))
            .collect();
        (!legacy.is_empty()).then(|| format!("`auth_mechanisms` has {}", legacy.join(", ")))
    })
}

/// Whether a Dovecot time value is zero: `0`, `0s`, `0 secs`...
fn is_zero_time(value: &str) -> bool {
    value
        .split_whitespace()
        .next()
        .map(|n| n.trim_end_matches(|c: char| c.is_ascii_alphabetic()))
        .is_some_and(|n| n.parse::<f64>() == Ok(0.0))
}

/// Check that the delay after an authentication failure is not disabled,
/// the default is 2 seconds.
pub fn check_auth_failure_delay(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let value = config.get("auth_failure_delay")?;
        is_zero_time(value).then(|| format!("`auth_failure_delay = {}`", value))
    })
}

/// Check that the authentication failures are logged.
pub fn check_auth_verbose(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        (config.bool("auth_verbose") != Some(true)).then(|| "`auth_verbose` is not yes".to_string())
    })
}

/// Check that mail processes cannot run as root, `first_valid_uid` is
/// 500 by default.
pub fn check_first_valid_uid(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let value = config.get("first_valid_uid")?;
        (value.parse::<u32>() == Ok(0)).then(|| "`first_valid_uid = 0`".to_string())
    })
}

fn file_failure(ctx: &Ctx, path: &Path, writable_mask: u32) -> Option<String> {
    match ctx.metadata(path) {
        Ok(m) if m.uid() != 0 => Some(format!("`{}` is owned by uid {}", path.display(), m.uid())),
        Ok(m) if m.mode() & writable_mask != 0 => Some(format!(
            "`{}` has permissions {:o}",
            path.display(),
            m.mode() & 0o7777
        )),
        Ok(_) => None,
        Err(err) => Some(format!("`{}`: {}", path.display(), err)),
    }
}

/// Check that the configuration files are owned by root and not writable by
/// group or others.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let failures: Vec<String> = config
            .files
            .iter()
            .filter_map(|path| file_failure(ctx, path, 0o022))
            .collect();
        (!failures.is_empty()).then(|| failures.join(", "))
    })
}

/// Check that the TLS private key is owned by root and not accessible to
/// others: Dovecot 2.3 `ssl_key = </path`, 2.4 `ssl_server_key_file`.
pub fn check_key_permissions(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| {
        let value = config.get_any(&["ssl_server_key_file", "ssl_key"])?;
        let path = value.trim_start_matches('<').trim();
        if path.is_empty() || !path.starts_with('/') {
            return None;
        }
        file_failure(ctx, Path::new(path), 0o007)
    })
}

fn get_dovecot_tls_library(ctx: &Ctx) -> Result<TlsLibrary, String> {
    tls::linked_tls_library_at(ctx, &SSL_IOSTREAM_PATHS)
}

/// Init the TLS library Dovecot is linked against.
pub fn init_dovecot_tls_library(ctx: &Ctx) {
    DOVECOT_TLS_LIBRARY.init(ctx, || get_dovecot_tls_library(ctx));
}

pub fn check_tls_library_pqc(ctx: &Ctx) -> check::CheckReturn {
    DOVECOT_TLS_LIBRARY.with(ctx, tls::check_library_pqc)
}

/// Check that the key exchange offers an ML-KEM hybrid group, an unset
/// `ssl_curve_list` uses the TLS library defaults.
pub fn check_groups_pqc(ctx: &Ctx) -> check::CheckReturn {
    let library = DOVECOT_TLS_LIBRARY.try_get(ctx).ok();
    check_tls(ctx, |config| match config.get("ssl_curve_list") {
        Some(value) => (!curve_list_has_mlkem(value))
            .then(|| format!("no ML-KEM hybrid group in `ssl_curve_list = {}`", value)),
        None => (!library.is_some_and(TlsLibrary::mlkem_by_default)).then(|| {
            format!(
                "`ssl_curve_list` is not set and `{}` offers no ML-KEM hybrid group by default",
                library.map_or_else(|| "unknown TLS library".to_string(), TlsLibrary::name)
            )
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str, included: &'static str) -> Config {
        parse_config(
            Path::new("/etc/dovecot/dovecot.conf"),
            content,
            &|pattern| {
                assert_eq!(pattern, "/etc/dovecot/conf.d/*.conf");
                vec![(
                    PathBuf::from("/etc/dovecot/conf.d/10-ssl.conf"),
                    included.to_string(),
                )]
            },
        )
    }

    #[test]
    fn test_parse_config() {
        let config = parse(
            "ssl = yes # comment\n!include conf.d/*.conf\nprotocol imap {\n  ssl = no\n}\nssl_server {\n  key_file = /k\n}\nauth_mechanisms = \"plain login\"\n",
            "ssl = required\nssl_min_protocol = TLSv1.1\n",
        );
        assert_eq!(config.get("ssl"), Some("required"));
        assert_eq!(config.get("ssl_min_protocol"), Some("TLSv1.1"));
        assert_eq!(config.get("ssl_server_key_file"), Some("/k"));
        assert_eq!(mechanisms(&config), vec!["plain", "login"]);
        assert_eq!(config.files.len(), 2);
    }

    #[test]
    fn test_is_zero_time() {
        assert!(is_zero_time("0"));
        assert!(is_zero_time("0s"));
        assert!(is_zero_time("0 secs"));
        assert!(!is_zero_time("2 secs"));
    }
}
