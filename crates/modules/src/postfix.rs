//! Postfix configuration.
//!
//! Reads `/etc/postfix/main.cf` and the `smtpd` services of
//! `/etc/postfix/master.cf` with their `-o` overrides. `$name` references
//! are expanded from the parameters set in the configuration, unset
//! parameters take the Postfix defaults the checks rely on.

use raudit_core::Ctx;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;

use raudit_core::check;
use raudit_core::check::State;

use crate::tls;
use crate::tls::TlsLibrary;
use crate::utils;
use crate::utils::pass_or_fail as result;

const MAIN_CF: &str = "/etc/postfix/main.cf";
const MASTER_CF: &str = "/etc/postfix/master.cf";

/// `smtpd` binary, across distributions.
const SMTPD_PATHS: [&str; 4] = [
    "/usr/lib/postfix/sbin/smtpd",
    "/usr/libexec/postfix/smtpd",
    "/usr/lib/postfix/smtpd",
    "/usr/lib64/postfix/smtpd",
];

/// A `master.cf` service running `smtpd`, with its `-o` overrides.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Service {
    pub name: String,
    pub overrides: BTreeMap<String, String>,
}

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub main: BTreeMap<String, String>,
    /// The `smtpd` services, `main.cf` alone when there is no `master.cf`.
    pub smtpd: Vec<Service>,
    /// Every configuration file read.
    pub files: Vec<PathBuf>,
}

impl Config {
    /// Expand the `$name`, `${name}` and `$(name)` references of a value,
    /// looking them up in `lookup`.
    fn expand(&self, value: &str, lookup: &dyn Fn(&str) -> Option<String>, depth: u8) -> String {
        if depth > 8 || !value.contains('$') {
            return value.to_string();
        }
        let mut out = String::new();
        let mut chars = value.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '$' {
                out.push(c);
                continue;
            }
            let name: String = match chars.peek() {
                Some('{') | Some('(') => {
                    let close = if chars.next() == Some('{') { '}' } else { ')' };
                    chars.by_ref().take_while(|&c| c != close).collect()
                }
                _ => {
                    let mut name = String::new();
                    while let Some(&c) = chars.peek() {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            name.push(c);
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    name
                }
            };
            // `${name?value}` and `${name:value}` conditional forms
            if let Some(v) = lookup(name.split(['?', ':']).next().unwrap_or_default()) {
                out.push_str(&self.expand(&v, lookup, depth + 1));
            }
        }
        out
    }

    /// Raw value of a `main.cf` parameter.
    pub fn main_raw(&self, key: &str) -> Option<&str> {
        self.main.get(key).map(String::as_str)
    }

    /// Expanded value of a `main.cf` parameter.
    pub fn main_get(&self, key: &str) -> Option<String> {
        let lookup = |k: &str| self.main.get(k).cloned();
        self.main.get(key).map(|v| self.expand(v, &lookup, 0))
    }

    /// Expanded value of a parameter for a service: its `-o` override, else
    /// `main.cf`.
    pub fn get(&self, service: &Service, key: &str) -> Option<String> {
        let lookup = |k: &str| {
            service
                .overrides
                .get(k)
                .or_else(|| self.main.get(k))
                .cloned()
        };
        lookup(key).map(|v| self.expand(&v, &lookup, 0))
    }
}

/// Parameters of a `main.cf`: `key = value`, a line starting with
/// whitespace continues the previous one.
pub fn parse_main(content: &str) -> BTreeMap<String, String> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = entries.last_mut() {
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(trimmed);
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            entries.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    entries.into_iter().collect()
}

/// Logical lines of a `master.cf`: a line starting with whitespace
/// continues the previous one.
fn logical_lines(content: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with([' ', '\t'])
            && let Some(last) = lines.last_mut()
        {
            last.push(' ');
            last.push_str(trimmed);
            continue;
        }
        lines.push(trimmed.to_string());
    }
    lines
}

/// Services of a `master.cf` running `smtpd`.
pub fn parse_master(content: &str) -> Vec<Service> {
    let mut services = Vec::new();
    for line in logical_lines(content) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[7] != "smtpd" {
            continue;
        }
        let mut overrides = BTreeMap::new();
        let mut args = fields[8..].iter();
        while let Some(arg) = args.next() {
            let setting = if *arg == "-o" {
                match args.next() {
                    // `-o { key = value with spaces }`
                    Some(&"{") => {
                        let words: Vec<&str> =
                            args.by_ref().take_while(|w| **w != "}").copied().collect();
                        words.join(" ")
                    }
                    Some(next) => next.to_string(),
                    None => break,
                }
            } else if let Some(rest) = arg.strip_prefix("-o") {
                rest.to_string()
            } else {
                continue;
            };
            if let Some((k, v)) = setting.split_once('=') {
                overrides.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        services.push(Service {
            name: format!("{}/{}", fields[0], fields[1]),
            overrides,
        });
    }
    services
}

static POSTFIX_CONFIG: State<Config> = State::new("Postfix configuration");
static POSTFIX_TLS_LIBRARY: State<TlsLibrary> = State::new("Postfix TLS library");

/// Skip if Postfix is not installed.
pub fn skip_no_postfix(ctx: &Ctx) -> bool {
    utils::which(ctx, "postfix").is_none() && utils::first_existing(ctx, &SMTPD_PATHS).is_none()
}

fn read_config(ctx: &Ctx) -> Result<Config, String> {
    let content = ctx
        .read_to_string(MAIN_CF)
        .map_err(|err| format!("failed to read `{}`: {}", MAIN_CF, err))?;
    let mut config = Config {
        main: parse_main(&content),
        files: vec![PathBuf::from(MAIN_CF)],
        ..Default::default()
    };
    match ctx.read_to_string(MASTER_CF) {
        Ok(content) => {
            config.smtpd = parse_master(&content);
            config.files.push(PathBuf::from(MASTER_CF));
        }
        Err(_) => config.smtpd.push(Service {
            name: "main.cf".to_string(),
            ..Default::default()
        }),
    }
    Ok(config)
}

/// Init the Postfix configuration.
pub fn init_postfix_config(ctx: &Ctx) {
    POSTFIX_CONFIG.init(ctx, || read_config(ctx));
}

/// Split a Postfix list: comma or whitespace separated.
fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split([',', ' ', '\t']).filter(|w| !w.is_empty())
}

fn is_yes(value: Option<String>) -> bool {
    value.is_some_and(|v| v.eq_ignore_ascii_case("yes"))
}

/// Fail with the services for which `failure` returns a message.
fn check_smtpd(
    ctx: &Ctx,
    failure: impl Fn(&Config, &Service) -> Option<String>,
) -> check::CheckReturn {
    POSTFIX_CONFIG.with(ctx, |config| {
        let failures: Vec<String> = config
            .smtpd
            .iter()
            .filter_map(|service| {
                failure(config, service).map(|m| format!("{}: {}", service.name, m))
            })
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

/// Whether a restriction list stops relaying: `reject_unauth_destination`,
/// `defer_unauth_destination`, `reject` or `defer` comes before any
/// `permit`.
pub fn restrictions_block_relay(value: &str) -> bool {
    list(value)
        .find(|r| {
            matches!(
                *r,
                "permit"
                    | "reject_unauth_destination"
                    | "defer_unauth_destination"
                    | "reject"
                    | "defer"
            )
        })
        .is_some_and(|r| r != "permit")
}

const DEFAULT_RELAY_RESTRICTIONS: &str =
    "permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination";

/// Check that every `smtpd` service refuses to relay to unauthorized
/// destinations, in `smtpd_relay_restrictions` or
/// `smtpd_recipient_restrictions`.
pub fn check_no_open_relay(ctx: &Ctx) -> check::CheckReturn {
    check_smtpd(ctx, |config, service| {
        let relay = config
            .get(service, "smtpd_relay_restrictions")
            .unwrap_or_else(|| DEFAULT_RELAY_RESTRICTIONS.to_string());
        let recipient = config
            .get(service, "smtpd_recipient_restrictions")
            .unwrap_or_default();
        (!restrictions_block_relay(&relay) && !restrictions_block_relay(&recipient)).then(|| {
            "neither `smtpd_relay_restrictions` nor `smtpd_recipient_restrictions` has `reject_unauth_destination`".to_string()
        })
    })
}

/// Whether a `mynetworks` entry matches every address: `0.0.0.0/0`,
/// `[::]/0`, `0/0`.
fn is_any_network(entry: &str) -> bool {
    let Some((addr, prefix)) = entry.rsplit_once('/') else {
        return false;
    };
    let addr = addr.trim_start_matches('[').trim_end_matches(']');
    prefix == "0" && (addr == "0" || addr.parse::<IpAddr>().is_ok())
}

/// Check that `mynetworks`, whose clients may relay, does not match every
/// address.
pub fn check_mynetworks(ctx: &Ctx) -> check::CheckReturn {
    POSTFIX_CONFIG.with(ctx, |config| {
        let value = config.main_get("mynetworks").unwrap_or_default();
        let open: Vec<&str> = list(&value).filter(|e| is_any_network(e)).collect();
        result(open.is_empty(), || {
            format!("`mynetworks` includes {}", open.join(", "))
        })
    })
}

/// Check that the SMTP banner does not show the Postfix version.
pub fn check_banner(ctx: &Ctx) -> check::CheckReturn {
    check_smtpd(ctx, |config, service| {
        let raw = service
            .overrides
            .get("smtpd_banner")
            .map(String::as_str)
            .or_else(|| config.main_raw("smtpd_banner"))?;
        raw.contains("mail_version")
            .then(|| format!("`smtpd_banner = {}`", raw))
    })
}

/// Check that the `VRFY` command, which tells whether an address exists, is
/// disabled.
pub fn check_vrfy_disabled(ctx: &Ctx) -> check::CheckReturn {
    POSTFIX_CONFIG.with(ctx, |config| {
        result(is_yes(config.main_get("disable_vrfy_command")), || {
            "`disable_vrfy_command` is not `yes`".to_string()
        })
    })
}

/// TLS security level of an `smtpd` service, with the legacy
/// `smtpd_use_tls` and `smtpd_enforce_tls` settings.
fn smtpd_tls_level(config: &Config, service: &Service) -> String {
    if let Some(level) = config
        .get(service, "smtpd_tls_security_level")
        .filter(|v| !v.is_empty())
    {
        return level;
    }
    if is_yes(config.get(service, "smtpd_enforce_tls")) {
        "encrypt".to_string()
    } else if is_yes(config.get(service, "smtpd_use_tls")) {
        "may".to_string()
    } else {
        "none".to_string()
    }
}

/// Check that every `smtpd` service offers STARTTLS.
pub fn check_smtpd_tls(ctx: &Ctx) -> check::CheckReturn {
    check_smtpd(ctx, |config, service| {
        let level = smtpd_tls_level(config, service);
        (!matches!(level.as_str(), "may" | "encrypt"))
            .then(|| format!("`smtpd_tls_security_level = {}`", level))
    })
}

/// Check that the SMTP client uses TLS when the server offers it.
pub fn check_smtp_tls(ctx: &Ctx) -> check::CheckReturn {
    POSTFIX_CONFIG.with(ctx, |config| {
        let level = config
            .main_get("smtp_tls_security_level")
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                if is_yes(config.main_get("smtp_enforce_tls")) {
                    "encrypt".to_string()
                } else if is_yes(config.main_get("smtp_use_tls")) {
                    "may".to_string()
                } else {
                    "none".to_string()
                }
            });
        result(level != "none", || {
            format!("`smtp_tls_security_level = {}`", level)
        })
    })
}

/// Protocols in Postfix order, oldest first.
const PROTOCOLS: [&str; 6] = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
const WEAK_PROTOCOL_COUNT: usize = 4;

/// Protocols enabled by a Postfix protocol list: `>=TLSv1.2`, `<=TLSv1.3`,
/// `!SSLv3, !TLSv1` exclusions or a list of included protocols.
pub fn enabled_protocols(value: &str) -> Vec<&'static str> {
    let index = |name: &str| PROTOCOLS.iter().position(|p| p.eq_ignore_ascii_case(name));
    let mut low = 0;
    let mut high = PROTOCOLS.len() - 1;
    let mut excluded = Vec::new();
    let mut included = Vec::new();
    for word in list(value)
        .flat_map(|w| w.split(':'))
        .filter(|w| !w.is_empty())
    {
        if let Some(name) = word.strip_prefix(">=") {
            low = index(name).unwrap_or(low);
        } else if let Some(name) = word.strip_prefix("<=") {
            high = index(name).unwrap_or(high);
        } else if let Some(name) = word.strip_prefix('!') {
            excluded.extend(index(name));
        } else {
            included.extend(index(word));
        }
    }
    (low..=high)
        .filter(|i| !excluded.contains(i))
        .filter(|i| included.is_empty() || included.contains(i))
        .map(|i| PROTOCOLS[i])
        .collect()
}

/// Check that no `smtpd` service accepts a protocol older than TLS 1.2,
/// both with opportunistic and mandatory TLS. Both default to `>=TLSv1`.
pub fn check_smtpd_protocols(ctx: &Ctx) -> check::CheckReturn {
    check_smtpd(ctx, |config, service| {
        let failures: Vec<String> = ["smtpd_tls_protocols", "smtpd_tls_mandatory_protocols"]
            .iter()
            .filter_map(|key| {
                let value = config.get(service, key);
                let weak: Vec<&str> = enabled_protocols(value.as_deref().unwrap_or(">=TLSv1"))
                    .into_iter()
                    .filter(|p| PROTOCOLS[..WEAK_PROTOCOL_COUNT].contains(p))
                    .collect();
                (!weak.is_empty()).then(|| match value {
                    Some(v) => format!("`{} = {}` enables {}", key, v, weak.join(", ")),
                    None => format!("`{}` is not set and enables {}", key, weak.join(", ")),
                })
            })
            .collect();
        (!failures.is_empty()).then(|| failures.join(", "))
    })
}

/// Check that no `smtpd` service selects the `export`, `low` or `null`
/// cipher grades.
pub fn check_smtpd_ciphers(ctx: &Ctx) -> check::CheckReturn {
    check_smtpd(ctx, |config, service| {
        let failures: Vec<String> = ["smtpd_tls_ciphers", "smtpd_tls_mandatory_ciphers"]
            .iter()
            .filter_map(|key| {
                let value = config.get(service, key)?;
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "export" | "low" | "null"
                )
                .then(|| format!("`{} = {}`", key, value))
            })
            .collect();
        (!failures.is_empty()).then(|| failures.join(", "))
    })
}

/// Check that the `smtpd` services with SASL authentication only offer it
/// over TLS.
pub fn check_auth_only_tls(ctx: &Ctx) -> check::CheckReturn {
    check_smtpd(ctx, |config, service| {
        (is_yes(config.get(service, "smtpd_sasl_auth_enable"))
            && !is_yes(config.get(service, "smtpd_tls_auth_only"))
            && smtpd_tls_level(config, service) != "encrypt")
            .then(|| "SASL authentication is offered without TLS".to_string())
    })
}

/// Check that the configuration files are owned by root and not writable
/// by group or others.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    POSTFIX_CONFIG.with(ctx, |config| {
        let failures: Vec<String> = config
            .files
            .iter()
            .filter_map(|path| utils::file_failure(ctx, path, true, 0o022))
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

/// Private key files of the server and client TLS settings.
fn key_files(config: &Config) -> Vec<PathBuf> {
    let mut values: Vec<String> = Vec::new();
    for service in &config.smtpd {
        for key in [
            "smtpd_tls_key_file",
            "smtpd_tls_eckey_file",
            "smtpd_tls_dkey_file",
            "smtpd_tls_chain_files",
        ] {
            values.extend(config.get(service, key));
        }
        if config.get(service, "smtpd_tls_key_file").is_none() {
            values.extend(config.get(service, "smtpd_tls_cert_file"));
        }
    }
    for key in ["smtp_tls_key_file", "smtp_tls_chain_files"] {
        values.extend(config.main_get(key));
    }
    let mut paths: Vec<PathBuf> = values
        .iter()
        .flat_map(|v| list(v).map(PathBuf::from).collect::<Vec<_>>())
        .filter(|p| p.is_absolute())
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Check that the TLS private keys are owned by root and not accessible to
/// others.
pub fn check_key_permissions(ctx: &Ctx) -> check::CheckReturn {
    POSTFIX_CONFIG.with(ctx, |config| {
        let failures: Vec<String> = key_files(config)
            .iter()
            .filter(|path| ctx.metadata(path).is_ok())
            .filter_map(|path| utils::file_failure(ctx, path, true, 0o007))
            .collect();
        result(failures.is_empty(), || failures.join(", "))
    })
}

fn get_postfix_tls_library(ctx: &Ctx) -> Result<TlsLibrary, String> {
    tls::linked_tls_library_at(ctx, &SMTPD_PATHS)
}

/// Init the TLS library Postfix is linked against.
pub fn init_postfix_tls_library(ctx: &Ctx) {
    POSTFIX_TLS_LIBRARY.init(ctx, || get_postfix_tls_library(ctx));
}

pub fn check_tls_library_pqc(ctx: &Ctx) -> check::CheckReturn {
    POSTFIX_TLS_LIBRARY.with(ctx, tls::check_library_pqc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_main() {
        let main = parse_main(
            "# comment\nmyhostname = mx.example.com\nsmtpd_relay_restrictions = permit_mynetworks,\n    reject_unauth_destination\nmynetworks=127.0.0.0/8\nmynetworks = 10.0.0.0/8\n",
        );
        assert_eq!(main.get("myhostname").unwrap(), "mx.example.com");
        assert_eq!(
            main.get("smtpd_relay_restrictions").unwrap(),
            "permit_mynetworks, reject_unauth_destination"
        );
        assert_eq!(main.get("mynetworks").unwrap(), "10.0.0.0/8");
    }

    #[test]
    fn test_parse_master() {
        let services = parse_master(
            "smtp      inet  n       -       y       -       -       smtpd\nsubmission inet n       -       y       -       -       smtpd\n  -o syslog_name=postfix/submission\n  -o smtpd_tls_security_level=encrypt\n  -o { smtpd_banner = $myhostname ESMTP }\npickup    unix  n       -       y       60      1       pickup\n",
        );
        assert_eq!(services.len(), 2);
        assert_eq!(services[0].name, "smtp/inet");
        assert_eq!(
            services[1]
                .overrides
                .get("smtpd_tls_security_level")
                .unwrap(),
            "encrypt"
        );
        assert_eq!(
            services[1].overrides.get("smtpd_banner").unwrap(),
            "$myhostname ESMTP"
        );
    }

    #[test]
    fn test_expand() {
        let config = Config {
            main: parse_main("a = $b, ${c}\nb = one\nc = $(d)\nd = two\n"),
            ..Default::default()
        };
        assert_eq!(config.main_get("a").unwrap(), "one, two");
        let service = Service {
            name: "x".into(),
            overrides: [("b".to_string(), "three".to_string())].into(),
        };
        assert_eq!(config.get(&service, "a").unwrap(), "three, two");
    }

    #[test]
    fn test_restrictions_block_relay() {
        assert!(restrictions_block_relay(DEFAULT_RELAY_RESTRICTIONS));
        assert!(restrictions_block_relay(
            "permit_mynetworks reject_unauth_destination permit"
        ));
        assert!(!restrictions_block_relay("permit_mynetworks, permit"));
        assert!(!restrictions_block_relay(""));
        assert!(!restrictions_block_relay(
            "permit, reject_unauth_destination"
        ));
    }

    #[test]
    fn test_is_any_network() {
        assert!(is_any_network("0.0.0.0/0"));
        assert!(is_any_network("[::]/0"));
        assert!(is_any_network("0/0"));
        assert!(!is_any_network("127.0.0.0/8"));
        assert!(!is_any_network("hash:/etc/postfix/network_table"));
    }

    #[test]
    fn test_enabled_protocols() {
        assert_eq!(enabled_protocols(">=TLSv1.2"), vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(
            enabled_protocols("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1"),
            vec!["TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(
            enabled_protocols("!SSLv2 !SSLv3"),
            vec!["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(enabled_protocols("TLSv1.3"), vec!["TLSv1.3"]);
        assert_eq!(
            enabled_protocols(">=TLSv1 <=TLSv1.2"),
            vec!["TLSv1", "TLSv1.1", "TLSv1.2"]
        );
    }
}
