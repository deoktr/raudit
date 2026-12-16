//! vsftpd server configuration.
//!
//! Reads `vsftpd.conf`: one `option=value` per line, `#` comments, the last
//! value of an option wins. Unset options take the vsftpd 3.0.5 defaults.

use raudit_core::Ctx;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use raudit_core::Rooted;
use raudit_core::check;
use raudit_core::check::State;

use crate::tls::{self, TlsLibrary, weak_ciphers};
use crate::utils;

/// Configuration files used by the distribution packages, first found wins:
/// Debian and Ubuntu, then RHEL and Alpine.
const VSFTPD_CONF_PATHS: [&str; 2] = ["/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf"];

/// `userlist_file` default.
const DEFAULT_USERLIST_FILE: &str = "/etc/vsftpd.user_list";

/// `pam_service_name` default.
const DEFAULT_PAM_SERVICE: &str = "vsftpd";

const VSFTPD_BINARY_PATHS: [&str; 2] = ["/usr/sbin/vsftpd", "/usr/bin/vsftpd"];

static VSFTPD_CONFIG: State<Config> = State::new("vsftpd configuration");

static VSFTPD_TLS_LIBRARY: State<TlsLibrary> = State::new("vsftpd TLS library");

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// Option values, by name.
    pub options: HashMap<String, String>,
    /// Configuration file read.
    pub file: PathBuf,
}

impl Config {
    fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    /// Boolean option, `default` when unset.
    fn bool(&self, name: &str, default: bool) -> bool {
        self.get(name).map_or(default, is_yes)
    }
}

/// vsftpd booleans: `YES`, `TRUE` or `1`, case ignored.
fn is_yes(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "yes" | "true" | "1")
}

/// Skip if vsftpd is not installed.
pub fn skip_no_vsftpd(ctx: &Ctx) -> bool {
    utils::which(ctx, "vsftpd").is_none()
}

/// Parse a `vsftpd.conf` content.
pub fn parse_config(file: &Path, content: &str) -> Config {
    let options = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Config {
        options,
        file: file.to_path_buf(),
    }
}

fn read_config(ctx: &Ctx) -> Result<Config, String> {
    let path = VSFTPD_CONF_PATHS
        .iter()
        .find(|path| Path::new(path).rooted(ctx).is_file())
        .ok_or_else(|| format!("no configuration file in: {}", VSFTPD_CONF_PATHS.join(", ")))?;
    let content = ctx
        .read_to_string(path)
        .map_err(|err| format!("failed to read `{}`: {}", path, err))?;
    Ok(parse_config(Path::new(path), &content))
}

/// Init the vsftpd configuration.
pub fn init_vsftpd_config(ctx: &Ctx) {
    VSFTPD_CONFIG.init(ctx, || read_config(ctx));
}

fn result(failures: Vec<String>) -> check::CheckReturn {
    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(failures.join(", ")))
    }
}

/// Run `failure` on the configuration, fail with the message returned.
fn check_config<F>(ctx: &Ctx, failure: F) -> check::CheckReturn
where
    F: Fn(&Config) -> Option<String>,
{
    VSFTPD_CONFIG.with(ctx, |config| result(failure(config).into_iter().collect()))
}

/// Run `failure` when TLS is enabled, fail otherwise.
fn check_tls<F>(ctx: &Ctx, failure: F) -> check::CheckReturn
where
    F: Fn(&Config) -> Option<String>,
{
    check_config(ctx, |config| {
        if config.bool("ssl_enable", false) {
            failure(config)
        } else {
            Some("TLS is disabled".to_string())
        }
    })
}

/// Check that TLS is enabled.
pub fn check_ssl_enable(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        (!config.bool("ssl_enable", false)).then(|| "`ssl_enable` is not YES".to_string())
    })
}

/// Check that local users must use TLS for the login and the data transfers.
pub fn check_ssl_forced(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| {
        let off: Vec<&str> = ["force_local_logins_ssl", "force_local_data_ssl"]
            .into_iter()
            .filter(|name| !config.bool(name, true))
            .collect();
        (!off.is_empty()).then(|| format!("`{}` set to NO", off.join("`, `")))
    })
}

/// Check that no protocol older than TLS 1.2 is enabled.
pub fn check_ssl_protocols(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| {
        let weak: Vec<&str> = ["ssl_sslv2", "ssl_sslv3", "ssl_tlsv1", "ssl_tlsv1_1"]
            .into_iter()
            .filter(|name| config.bool(name, false))
            .collect();
        (!weak.is_empty()).then(|| format!("`{}` set to YES", weak.join("`, `")))
    })
}

/// Check that TLS 1.3 is not disabled.
pub fn check_tls13_enabled(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| {
        (!config.bool("ssl_tlsv1_3", true)).then(|| "`ssl_tlsv1_3` set to NO".to_string())
    })
}

/// Check that `ssl_ciphers` is set with no weak cipher, the default is
/// `DES-CBC3-SHA`.
pub fn check_ssl_ciphers(ctx: &Ctx) -> check::CheckReturn {
    check_tls(ctx, |config| match config.get("ssl_ciphers") {
        Some(value) => {
            let weak = weak_ciphers(value);
            (!weak.is_empty()).then(|| format!("weak ciphers: {}", weak.join(", ")))
        }
        None => Some("`ssl_ciphers` is not set, the default is `DES-CBC3-SHA`".to_string()),
    })
}

/// Check that anonymous login is disabled.
pub fn check_no_anonymous(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        config
            .bool("anonymous_enable", false)
            .then(|| "`anonymous_enable=YES`".to_string())
    })
}

/// Check that anonymous users cannot write.
pub fn check_no_anonymous_write(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        if !config.bool("anonymous_enable", false) || !config.bool("write_enable", false) {
            return None;
        }
        let write: Vec<&str> = [
            "anon_upload_enable",
            "anon_mkdir_write_enable",
            "anon_other_write_enable",
        ]
        .into_iter()
        .filter(|name| config.bool(name, false))
        .collect();
        (!write.is_empty()).then(|| format!("`{}` set to YES", write.join("`, `")))
    })
}

/// User names listed in a file, one per line.
fn list_has_user(ctx: &Ctx, path: &str, user: &str) -> bool {
    ctx.read_to_string(path)
        .is_ok_and(|content| content.lines().map(str::trim).any(|line| line == user))
}

/// Whether a `pam_listfile` line of the PAM service denies `user`.
fn pam_denies(ctx: &Ctx, service: &str, user: &str) -> bool {
    let Ok(content) = ctx.read_to_string(format!("/etc/pam.d/{}", service)) else {
        return false;
    };
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .any(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.first() != Some(&"auth")
                || !words.iter().any(|w| w.ends_with("pam_listfile.so"))
                || !words.contains(&"item=user")
                || !matches!(words.get(1), Some(&"required") | Some(&"requisite"))
            {
                return false;
            }
            let Some(file) = words.iter().find_map(|w| w.strip_prefix("file=")) else {
                return false;
            };
            if words.contains(&"sense=deny") {
                list_has_user(ctx, file, user)
            } else if words.contains(&"sense=allow") {
                !list_has_user(ctx, file, user)
            } else {
                false
            }
        })
}

/// Check that `root` cannot log in: no local users, denied by the
/// `userlist_file`, or by a `pam_listfile` line of the PAM service.
pub fn check_root_login(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        if !config.bool("local_enable", false) {
            return None;
        }
        if config.bool("userlist_enable", false) {
            let file = config.get("userlist_file").unwrap_or(DEFAULT_USERLIST_FILE);
            let listed = list_has_user(ctx, file, "root");
            if listed == config.bool("userlist_deny", true) {
                return None;
            }
        }
        let service = config
            .get("pam_service_name")
            .unwrap_or(DEFAULT_PAM_SERVICE);
        (!pam_denies(ctx, service, "root")).then(|| {
            format!(
                "`root` is neither denied by `userlist_file` nor by `pam_listfile` in `/etc/pam.d/{}`",
                service
            )
        })
    })
}

/// Check that local users are jailed in their home directory.
pub fn check_chroot_local_user(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        (config.bool("local_enable", false) && !config.bool("chroot_local_user", false))
            .then(|| "`chroot_local_user` is not YES".to_string())
    })
}

/// Check that the banner does not show the version: `ftpd_banner` or
/// `banner_file` replaces the default `(vsFTPd x.y.z)`.
pub fn check_banner(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        (config.get("ftpd_banner").is_none() && config.get("banner_file").is_none())
            .then(|| "neither `ftpd_banner` nor `banner_file` is set".to_string())
    })
}

/// Check that the transfers are logged.
pub fn check_xferlog(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        (!config.bool("xferlog_enable", false)).then(|| "`xferlog_enable` is not YES".to_string())
    })
}

/// Check that the connection origin checks are not disabled.
pub fn check_no_promiscuous(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let on: Vec<&str> = ["pasv_promiscuous", "port_promiscuous"]
            .into_iter()
            .filter(|name| config.bool(name, false))
            .collect();
        (!on.is_empty()).then(|| format!("`{}` set to YES", on.join("`, `")))
    })
}

/// Check that files uploaded by local users are not writable by group and
/// others: `local_umask` has the `022` bits, the default is `077`.
pub fn check_local_umask(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let value = config.get("local_umask")?;
        match u32::from_str_radix(value, 8) {
            Ok(umask) if umask & 0o022 == 0o022 => None,
            _ => Some(format!("`local_umask={}`", value)),
        }
    })
}

/// Check that the configuration file is owned by root and not writable by
/// group or others.
pub fn check_config_permissions(ctx: &Ctx) -> check::CheckReturn {
    check_config(ctx, |config| {
        let path = config.file.display();
        match ctx.metadata(&config.file) {
            Ok(m) if m.uid() != 0 => Some(format!("`{}` is owned by uid {}", path, m.uid())),
            Ok(m) if m.mode() & 0o022 != 0 => Some(format!(
                "`{}` has permissions {:o}",
                path,
                m.mode() & 0o7777
            )),
            Ok(_) => None,
            Err(err) => Some(format!("`{}`: {}", path, err)),
        }
    })
}

fn get_vsftpd_tls_library(ctx: &Ctx) -> Result<TlsLibrary, String> {
    tls::linked_tls_library_at(ctx, &VSFTPD_BINARY_PATHS)
}

/// Init the TLS library vsftpd is linked against.
pub fn init_vsftpd_tls_library(ctx: &Ctx) {
    VSFTPD_TLS_LIBRARY.init(ctx, || get_vsftpd_tls_library(ctx));
}

/// Check that vsftpd is linked against a TLS library offering ML-KEM by
/// default, vsftpd has no option to set the key exchange groups.
pub fn check_tls_library_pqc(ctx: &Ctx) -> check::CheckReturn {
    VSFTPD_TLS_LIBRARY.with(ctx, |library| {
        if library.mlkem_by_default() {
            (check::CheckState::Pass, Some(library.name()))
        } else {
            (
                check::CheckState::Fail,
                Some(format!(
                    "`{}` offers no ML-KEM hybrid group by default",
                    library.name()
                )),
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_config() {
        let config = parse_config(
            Path::new("/etc/vsftpd.conf"),
            "# c\nssl_enable=NO\n anonymous_enable = YES\nssl_enable=YES\nftpd_banner=Welcome to FTP\n",
        );
        assert!(config.bool("ssl_enable", false));
        assert!(config.bool("anonymous_enable", false));
        assert!(!config.bool("chroot_local_user", false));
        assert_eq!(config.get("ftpd_banner"), Some("Welcome to FTP"));
    }

    #[test]
    fn test_is_yes() {
        assert!(is_yes("YES"));
        assert!(is_yes("true"));
        assert!(is_yes("1"));
        assert!(!is_yes("NO"));
    }
}
