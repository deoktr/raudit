use raudit_core::Ctx;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::process;
use std::process::Stdio;

use raudit_core::check::State;
use raudit_core::{check, log_debug, log_error};

use crate::ps;
use crate::utils;

/// Private host keys sshd may generate.
pub const HOST_PRIVATE_KEYS: &[&str] = &[
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssh/ssh_host_dsa_key",
    "/etc/ssh/ssh_host_mldsa44_ed25519_key",
];

/// Options `sshd -T` only reports when OpenSSH was built with the matching
/// support (Kerberos, GSSAPI, PAM, lastlog). Alpine's build, for example, has
/// none of them.
const BUILD_OPTIONAL_KEYS: &[&str] = &[
    "kerberosauthentication",
    "kerberosorlocalpasswd",
    "kerberosticketcleanup",
    "gssapiauthentication",
    "gssapicleanupcredentials",
    "usepam",
    "printlastlog",
];

static SSHD_CONFIG: State<SshdConfig> = State::new("sshd config");
static SSHD_VERSION: State<SshdVersion> = State::new("sshd version");

/// OpenSSH (sshd) configuration.
type SshdConfig = HashMap<String, String>;

/// OpenSSH (sshd) version, as `(major, minor, patch)`.
type SshdVersion = (u32, u32, u32);

/// Skip if sshd is not installed, or installed but not running.
pub fn skip_no_sshd(ctx: &Ctx) -> bool {
    if utils::which(ctx, "sshd").is_none() {
        return true;
    }

    ps::init_proc(ctx);
    match ps::is_running(ctx, "sshd") {
        Ok(is_running) => !is_running,
        Err(err) => {
            log_error!("failed to verify that sshd is running: {}", err);
            false
        }
    }
}

/// Parse OpenSSH configuration from `sshd -T` command stdout.
fn parse_sshd_config(sshd_t: String) -> SshdConfig {
    sshd_t
        .lines()
        .filter_map(|line| {
            line.to_string()
                .split_once(" ")
                // normalize the key to lowercase, it was the default before
                // version 10.6 something like that, after it was mixed case,
                // like in the configuration
                .map(|(key, value)| (key.to_lowercase(), value.to_string()))
        })
        .collect()
}

/// Get the sshd (OpenSSH) configuration by running `sshd -T`.
fn get_sshd_config(ctx: &Ctx) -> Result<SshdConfig, String> {
    ctx.live()?;
    let mut cmd = process::Command::new("sshd");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["-T"]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `sshd -T`: {}", err))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`sshd -T` {}", output.status)
        } else {
            format!("`sshd -T` {}: {}", output.status, stderr)
        });
    }

    Ok(parse_sshd_config(
        String::from_utf8_lossy(&output.stdout).to_string(),
    ))
}

/// Init the sshd (OpenSSH) configuration by running `sshd -T`.
pub fn init_sshd_config(ctx: &Ctx) {
    SSHD_CONFIG.init(ctx, || get_sshd_config(ctx));
}

/// Parse the sshd (OpenSSH) version output.
///
/// Example formats:
/// - `OpenSSH_10.2p1 Ubuntu-2ubuntu3.8, OpenSSL 3.5.5 27 Jan 2026`
/// - `OpenSSH_9.2, OpenSSL 3.0.22 25 Aug 2026` (Debian sshd, no patch
///   level, parsed as `9.2.0`)
pub(crate) fn parse_sshd_version(version_string: &str) -> Option<SshdVersion> {
    // the version ends at the first space or comma (crypto library)
    let version_part = version_string
        .split(|c: char| c.is_whitespace() || c == ',')
        .find(|part| !part.is_empty())?;

    let version_numbers = version_part.strip_prefix("OpenSSH_")?;

    let (major_minor, patch) = match version_numbers.split_once('p') {
        Some((major_minor, patch)) => (major_minor, Some(patch)),
        None => (version_numbers, None),
    };

    let (major, minor) = major_minor.split_once('.')?;
    let major: u32 = major.parse().ok()?;
    let minor: u32 = minor.parse().ok()?;
    let patch: u32 = match patch {
        Some(patch) => patch.parse().ok()?,
        None => 0,
    };

    log_debug!("found sshd version: {}.{}.{}", major, minor, patch);

    Some((major, minor, patch))
}

/// Get the sshd (OpenSSH) version by running `sshd -V`.
fn get_sshd_version(ctx: &Ctx) -> Result<SshdVersion, String> {
    ctx.live()?;
    let mut cmd = process::Command::new("sshd");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["-V"]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `sshd -V`: {}", err))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        // `sshd -V` does not exist before OpenSSH 9.1, but the usage message
        // these releases print still contains the version line, ex:
        // `unknown option -- V\nOpenSSH_8.0p1, OpenSSL 1.1.1k  FIPS 25 Mar 2021`
        if let Some(version) = stderr.lines().find_map(parse_sshd_version) {
            return Ok(version);
        }

        return Err(if stderr.is_empty() {
            format!("`sshd -V` {}", output.status)
        } else {
            format!("`sshd -V` {}: {}", output.status, stderr)
        });
    }

    // `sshd -V` writes the version to stderr, but some wrappers or future
    // versions may use stdout, so accept either.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    parse_sshd_version(&stdout)
        .or_else(|| parse_sshd_version(&stderr))
        .ok_or_else(|| {
            let output = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            format!("failed to parse `sshd -V` output: `{}`", output)
        })
}

/// Init the sshd (OpenSSH) version by running `sshd -V`.
pub fn init_sshd_version(ctx: &Ctx) {
    SSHD_VERSION.init(ctx, || get_sshd_version(ctx));
}

/// Version of the installed OpenSSH server, as `(major, minor, patch)`.
///
/// Collected on first use, so other modules can compare the running sshd with
/// the release that introduced or removed an option without declaring a
/// dependency on [init_sshd_version].
pub fn sshd_version(ctx: &Ctx) -> Result<SshdVersion, String> {
    init_sshd_version(ctx);
    SSHD_VERSION.try_get(ctx).copied()
}

/// Skip a check when the installed OpenSSH is older than `version`.
pub fn skip_sshd_before(ctx: &Ctx, version: SshdVersion) -> bool {
    match is_sshd_version_before(ctx, version) {
        Ok(before) => before,
        Err(err) => {
            log_debug!("sshd version not available, keeping the check: {err}");
            false
        }
    }
}

/// Skip a check when the installed OpenSSH is `version` or newer.
///
/// No sshd check is currently limited to older releases, but this completes
/// the version skip API next to [`skip_sshd_before`].
#[allow(dead_code)]
pub fn skip_sshd_since(ctx: &Ctx, version: SshdVersion) -> bool {
    match is_sshd_version_since(ctx, version) {
        Ok(since) => since,
        Err(err) => {
            log_debug!("sshd version not available, keeping the check: {err}");
            false
        }
    }
}

/// Check whether the installed OpenSSH is older than `compared`.
pub fn is_sshd_version_before(ctx: &Ctx, compared: SshdVersion) -> Result<bool, String> {
    Ok(sshd_version(ctx)? < compared)
}

/// Check whether the installed OpenSSH is `compared` or newer.
pub fn is_sshd_version_since(ctx: &Ctx, compared: SshdVersion) -> Result<bool, String> {
    Ok(sshd_version(ctx)? >= compared)
}

/// Format an OpenSSH version, `9.6p1`, or `9.2` when the patch level was
/// not reported (portable releases start at `p1`).
pub(crate) fn format_version((major, minor, patch): SshdVersion) -> String {
    if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}p{patch}")
    }
}

/// Check that the installed OpenSSH server is `version` or newer.
pub fn check_sshd_version_since(ctx: &Ctx, version: SshdVersion) -> check::CheckReturn {
    match sshd_version(ctx) {
        Ok(installed) => {
            if installed >= version {
                (check::CheckState::Pass, Some(format_version(installed)))
            } else {
                (
                    check::CheckState::Fail,
                    Some(format!(
                        "{} < {}.{}",
                        format_version(installed),
                        version.0,
                        version.1
                    )),
                )
            }
        }
        Err(err) => (check::CheckState::Warning, Some(err)),
    }
}

/// Get sshd configuration value from a collected configuration.
pub fn get_sshd_config_value(ctx: &Ctx, key_upper: &str) -> Result<String, String> {
    // command `sshd -T` outputs configuration to lowercase
    let kl = key_upper.to_lowercase();
    let key = kl.as_str();
    match SSHD_CONFIG.try_get(ctx)?.get(key) {
        Some(val) => Ok(val.to_string()),
        None => Err(format!("`{}` not found in sshd configuration", key)),
    }
}

/// Get sshd configuration value from a collected configuration.
pub fn check_sshd_config(ctx: &Ctx, key_upper: &str, value: &str) -> check::CheckReturn {
    // command `sshd -T` outputs configuration to lowercase
    let kl = key_upper.to_lowercase();
    let key = kl.as_str();
    SSHD_CONFIG.with(ctx, |sshd_config| match sshd_config.get(key) {
        Some(val) => {
            if val == value {
                (check::CheckState::Pass, None)
            } else {
                (
                    check::CheckState::Fail,
                    Some(format!("`{}` != `{}`", val, value)),
                )
            }
        }
        None => missing_key(key),
    })
}

/// Check that sshd shows a pre-authentication banner: `Banner` set to a file,
/// not `none` (the default).
pub fn check_sshd_banner(ctx: &Ctx) -> check::CheckReturn {
    SSHD_CONFIG.with(ctx, |sshd_config| match sshd_config.get("banner") {
        Some(val) if val != "none" => (check::CheckState::Pass, Some(format!("`{}`", val))),
        Some(_) => (check::CheckState::Fail, Some("`Banner none`".to_string())),
        None => missing_key("banner"),
    })
}

/// Result for a key absent from `sshd -T`: a warning when this sshd build
/// cannot support the option at all, a failure otherwise (list options like
/// `AllowGroups` are not reported when unset).
fn missing_key(key: &str) -> check::CheckReturn {
    if BUILD_OPTIONAL_KEYS.contains(&key) {
        (
            check::CheckState::Warning,
            Some(format!(
                "`{}` not reported by `sshd -T`, unsupported by this sshd build",
                key
            )),
        )
    } else {
        (
            check::CheckState::Fail,
            Some(format!("`{}` not set, not reported by `sshd -T`", key)),
        )
    }
}

/// Check that a comma-separated algorithm list (e.g. `KexAlgorithms`,
/// `Ciphers`, `MACs`) only contains algorithms from `allowed`.
///
/// `allowed` is an "at most" list: algorithms from it may be missing, but any
/// algorithm not in it makes the check fail.
pub fn check_sshd_config_algos(ctx: &Ctx, key_upper: &str, allowed: &str) -> check::CheckReturn {
    // command `sshd -T` outputs configuration to lowercase
    let kl = key_upper.to_lowercase();
    let key = kl.as_str();
    SSHD_CONFIG.with(ctx, |sshd_config| match sshd_config.get(key) {
        Some(val) => utils::check_algos_value(val, allowed),
        None => (
            check::CheckState::Fail,
            Some(format!("`{}` not reported by `sshd -T`", key)),
        ),
    })
}

/// Check the `subsystem sftp` line reported by `sshd -T` for the logging
/// options, whatever the sftp-server path is.
///
/// The path of `sftp-server` is distro dependent, and `internal-sftp` is just
/// as valid, so only the subsystem name and the `-f`/`-l` options are compared.
pub fn check_sshd_sftp_subsystem(ctx: &Ctx, facility: &str, level: &str) -> check::CheckReturn {
    SSHD_CONFIG.with(ctx, |sshd_config| match sshd_config.get("subsystem") {
        Some(val) => check_sftp_subsystem_value(val, facility, level),
        None => (
            check::CheckState::Fail,
            Some("`subsystem` not set, not reported by `sshd -T`".to_string()),
        ),
    })
}

fn check_sftp_subsystem_value(val: &str, facility: &str, level: &str) -> check::CheckReturn {
    let mut parts = val.split_whitespace();

    if parts.next() != Some("sftp") {
        return (
            check::CheckState::Fail,
            Some(format!("`{}` is not the sftp subsystem", val)),
        );
    }

    match parts.next() {
        Some(cmd) if cmd == "internal-sftp" || cmd.ends_with("/sftp-server") => {}
        _ => {
            return (
                check::CheckState::Fail,
                Some(format!(
                    "`{}` does not run sftp-server or internal-sftp",
                    val
                )),
            );
        }
    }

    let args: Vec<&str> = parts.collect();
    let option = |flag: &str| -> Option<&str> {
        args.iter()
            .position(|arg| *arg == flag)
            .and_then(|i| args.get(i + 1).copied())
    };

    let mut errors = Vec::new();
    for (flag, expected) in [("-f", facility), ("-l", level)] {
        match option(flag) {
            Some(found) if found.eq_ignore_ascii_case(expected) => {}
            Some(found) => errors.push(format!("`{} {}` != `{} {}`", flag, found, flag, expected)),
            None => errors.push(format!("`{} {}` missing", flag, expected)),
        }
    }

    if errors.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(errors.join(", ")))
    }
}

/// Gid of the `ssh_keys` group, which RHEL before 10 gives the private host
/// keys so `ssh-keysign` can read them.
fn ssh_keys_gid(ctx: &Ctx) -> Option<u32> {
    let group = ctx.read_to_string("/etc/group").ok()?;
    parse_group_gid(&group, "ssh_keys")
}

fn parse_group_gid(group: &str, name: &str) -> Option<u32> {
    group.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        fields.nth(1)?.parse().ok()
    })
}

/// Whether a private host key owner and mode are acceptable: `root:root` and
/// `0600` or stricter, or `root:ssh_keys` and `0640` or stricter (what sshd
/// itself accepts).
fn host_key_verdict(
    uid: u32,
    gid: u32,
    mode: u32,
    ssh_keys: Option<u32>,
    check_mode: bool,
) -> Result<(), String> {
    if !check_mode {
        let group_ok = gid == 0 || Some(gid) == ssh_keys;
        if uid == 0 && group_ok {
            return Ok(());
        }
        return Err(format!(
            "wanted `0:0` or `0:ssh_keys` got `{}:{}`",
            uid, gid
        ));
    }
    // the owner is reported by the owner check, only relax the mode for the
    // ssh_keys group
    let (max, hint) = if gid != 0 && Some(gid) == ssh_keys {
        (0o640, " (ssh_keys group)")
    } else {
        (0o600, "")
    };
    if mode & !max == 0 {
        Ok(())
    } else {
        Err(format!(
            "wanted `{:03o}` or stricter{} got `{:03o}`",
            max, hint, mode
        ))
    }
}

/// Check the private host keys owner (`check_mode` false) or mode
/// (`check_mode` true), missing keys are ignored.
pub fn check_host_private_keys(ctx: &Ctx, check_mode: bool) -> check::CheckReturn {
    let ssh_keys = ssh_keys_gid(ctx);
    for key in HOST_PRIVATE_KEYS {
        let metadata = match ctx.metadata(key) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return (check::CheckState::Warning, Some(format!("{key}: {err}"))),
        };
        if let Err(msg) = host_key_verdict(
            metadata.uid(),
            metadata.gid(),
            metadata.mode() & 0o777,
            ssh_keys,
            check_mode,
        ) {
            return (
                check::CheckState::Fail,
                Some(format!("file `{key}`: {msg}")),
            );
        }
    }
    (check::CheckState::Pass, None)
}

/// `AuthorizedKeysFile` default of sshd, relative to the home directory.
const DEFAULT_AUTHORIZED_KEYS: &str = ".ssh/authorized_keys .ssh/authorized_keys2";

/// Ensure `PubkeyAuthOptions` contains `option` (`touch-required` or
/// `verify-required`).
pub fn check_sshd_pubkey_auth_option(ctx: &Ctx, option: &str) -> check::CheckReturn {
    SSHD_CONFIG.with(ctx, |sshd_config| {
        match sshd_config.get("pubkeyauthoptions") {
            Some(val) => {
                if val
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .any(|opt| opt.eq_ignore_ascii_case(option))
                {
                    (check::CheckState::Pass, Some(format!("`{}`", val)))
                } else {
                    (
                        check::CheckState::Fail,
                        Some(format!("`PubkeyAuthOptions {}`", val)),
                    )
                }
            }
            None => missing_key("pubkeyauthoptions"),
        }
    })
}

/// Options of an `authorized_keys` line, lowercased names without their
/// value, empty when the line starts with the key type. Commas and spaces
/// inside double quotes do not split the options.
fn authorized_key_options(line: &str) -> Vec<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Vec::new();
    }

    // the options end at the first space outside quotes
    let mut options = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for c in line.chars() {
        if escaped {
            escaped = false;
            current.push(c);
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => options.push(std::mem::take(&mut current)),
            c if c.is_whitespace() && !quoted => break,
            c => current.push(c),
        }
    }
    options.push(current);

    // a line without options starts with the key type, e.g. `ssh-ed25519`
    // or `sk-ssh-ed25519@openssh.com`, followed by the base64 key
    let first = &options[0];
    if options.len() == 1
        && (first.starts_with("ssh-")
            || first.starts_with("ecdsa-")
            || first.starts_with("sk-")
            || first.starts_with("rsa-")
            || first.starts_with("webauthn-"))
    {
        return Vec::new();
    }

    options
        .iter()
        .map(|opt| {
            opt.split_once('=')
                .map_or(opt.as_str(), |(name, _)| name)
                .to_lowercase()
        })
        .collect()
}

/// Expand the `%h`, `%u` and `%%` tokens of an `AuthorizedKeysFile` entry, a
/// relative path is relative to the home directory. `None` for the tokens
/// raudit cannot resolve (`%U`, `%k`...).
fn expand_authorized_keys_path(entry: &str, user: &str, home: &str) -> Option<String> {
    let mut path = String::new();
    let mut chars = entry.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            path.push(c);
            continue;
        }
        match chars.next()? {
            '%' => path.push('%'),
            'h' => path.push_str(home),
            'u' => path.push_str(user),
            _ => return None,
        }
    }
    if path.starts_with('/') {
        Some(path)
    } else {
        Some(format!("{}/{}", home.trim_end_matches('/'), path))
    }
}

/// Ensure no `authorized_keys` file of root or the regular users disables the
/// FIDO user presence test with the `no-touch-required` option.
///
/// The files come from `AuthorizedKeysFile` when `sshd -T` runs, sshd's
/// default otherwise (with `--root`).
pub fn check_authorized_keys_no_touch_required(ctx: &Ctx) -> check::CheckReturn {
    let accounts = match crate::users::home_accounts(ctx) {
        Ok(accounts) => accounts,
        Err(err) => return (check::CheckState::Warning, Some(err)),
    };
    let entries = SSHD_CONFIG
        .try_get(ctx)
        .ok()
        .and_then(|config| config.get("authorizedkeysfile").cloned())
        .unwrap_or_else(|| DEFAULT_AUTHORIZED_KEYS.to_string());

    let mut paths: Vec<String> = accounts
        .iter()
        .flat_map(|account| {
            entries
                .split_whitespace()
                .filter(|entry| *entry != "none")
                .filter_map(|entry| {
                    expand_authorized_keys_path(entry, &account.name, &account.home)
                })
        })
        .collect();
    paths.sort();
    paths.dedup();

    let mut failures = Vec::new();
    for path in paths {
        let Ok(content) = ctx.read_to_string(&path) else {
            continue;
        };
        let lines: Vec<String> = content
            .lines()
            .enumerate()
            .filter(|(_, line)| {
                authorized_key_options(line)
                    .iter()
                    .any(|opt| opt == "no-touch-required")
            })
            .map(|(i, _)| (i + 1).to_string())
            .collect();
        if !lines.is_empty() {
            failures.push(format!("`{}` line {}", path, lines.join(", ")));
        }
    }

    if failures.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (
            check::CheckState::Fail,
            Some(format!("`no-touch-required` in {}", failures.join(", "))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authorized_key_options() {
        assert!(authorized_key_options("ssh-ed25519 AAAA user@host").is_empty());
        assert!(authorized_key_options("sk-ssh-ed25519@openssh.com AAAA").is_empty());
        assert!(authorized_key_options("# no-touch-required ssh-ed25519 AAAA").is_empty());
        assert_eq!(
            authorized_key_options("no-touch-required sk-ssh-ed25519@openssh.com AAAA"),
            vec!["no-touch-required"]
        );
        assert_eq!(
            authorized_key_options(
                r#"command="echo a, b \"c\" d",No-Touch-Required,from="10.0.0.1" sk-ecdsa-sha2-nistp256@openssh.com AAAA"#
            ),
            vec!["command", "no-touch-required", "from"]
        );
    }

    #[test]
    fn test_expand_authorized_keys_path() {
        assert_eq!(
            expand_authorized_keys_path(".ssh/authorized_keys", "bob", "/home/bob"),
            Some("/home/bob/.ssh/authorized_keys".to_string())
        );
        assert_eq!(
            expand_authorized_keys_path("/etc/ssh/keys/%u", "bob", "/home/bob"),
            Some("/etc/ssh/keys/bob".to_string())
        );
        assert_eq!(
            expand_authorized_keys_path("%h/keys%%", "bob", "/home/bob"),
            Some("/home/bob/keys%".to_string())
        );
        assert_eq!(
            expand_authorized_keys_path("/keys/%U", "bob", "/home/bob"),
            None
        );
    }

    #[test]
    fn test_host_key_verdict() {
        let k = Some(996);
        // owner
        assert!(host_key_verdict(0, 0, 0o600, k, false).is_ok());
        assert!(host_key_verdict(0, 996, 0o640, k, false).is_ok());
        assert!(host_key_verdict(0, 65534, 0o600, k, false).is_err());
        assert!(host_key_verdict(0, 996, 0o600, None, false).is_err());
        // mode
        assert!(host_key_verdict(0, 0, 0o400, k, true).is_ok());
        assert!(host_key_verdict(0, 0, 0o640, k, true).is_err());
        assert!(host_key_verdict(0, 996, 0o640, k, true).is_ok());
        assert!(host_key_verdict(0, 996, 0o644, k, true).is_err());
        assert!(host_key_verdict(0, 65534, 0o640, k, true).is_err());
    }

    #[test]
    fn test_parse_group_gid() {
        let g = "root:x:0:\nssh_keys:x:996:\n";
        assert_eq!(parse_group_gid(g, "ssh_keys"), Some(996));
        assert_eq!(parse_group_gid(g, "wheel"), None);
    }

    #[test]
    fn test_missing_key() {
        assert_eq!(missing_key("usepam").0, check::CheckState::Warning);
        assert_eq!(missing_key("printlastlog").0, check::CheckState::Warning);
        assert_eq!(missing_key("allowgroups").0, check::CheckState::Fail);
    }

    #[test]
    fn test_parse_sshd_version() {
        assert_eq!(
            parse_sshd_version("OpenSSH_10.2p1 Ubuntu-2ubuntu3.8, OpenSSL 3.5.5 27 Jan 2026"),
            Some((10, 2, 1))
        );
        assert_eq!(
            parse_sshd_version("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024"),
            Some((9, 6, 1))
        );
        assert_eq!(
            parse_sshd_version("OpenSSH_8.9p1, OpenSSL 3.0.16 5 Aug 2025"),
            Some((8, 9, 1))
        );

        assert_eq!(parse_sshd_version(""), None);
        assert_eq!(parse_sshd_version("not openssh"), None);
        assert_eq!(parse_sshd_version("OpenSSH_9.6"), Some((9, 6, 0)));
        assert_eq!(
            parse_sshd_version("OpenSSH_9.2, OpenSSL 3.0.22 25 Aug 2026"),
            Some((9, 2, 0))
        );
        assert_eq!(parse_sshd_version("OpenSSH_9.6px"), None);
        assert_eq!(parse_sshd_version("unknown option -- V"), None);
        assert_eq!(parse_sshd_version("OpenSSH_9p1"), None);
    }
}
