use std::collections::HashMap;
use std::path::Path;
use std::process;
use std::process::Stdio;

use raudit_core::check::{self, State};
use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;

use crate::utils;

static APT_CONFIG: State<AptConfig> = State::new("apt config");

/// Kenel params configuration from apt.
type AptConfig = HashMap<String, String>;

/// Skip when apt is not installed (no `apt-config` binary or no `/etc/apt`).
pub fn skip_no_apt() -> bool {
    utils::which("apt-config").is_none() || !Path::new("/etc/apt").rooted().is_dir()
}

/// Parse `apt-config dump` command stdout.
fn parse_apt_config(stdout: String) -> AptConfig {
    stdout
        .lines()
        .filter_map(|line| {
            line.to_string().split_once(" ").map(|(key, value)| {
                (
                    key.to_string(),
                    value.trim_end_matches(';').trim_matches('"').to_string(),
                )
            })
        })
        .collect()
}

/// Get apt configuration by running `apt-config dump`.
fn get_apt_config() -> Result<AptConfig, String> {
    rootfs::live()?;
    let mut cmd = process::Command::new("apt-config");
    cmd.stdin(Stdio::null());
    cmd.args(vec!["dump"]);

    let output = cmd
        .output()
        .map_err(|err| format!("failed to run `apt-config dump`: {}", err))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();

        return Err(if stderr.is_empty() {
            format!("`apt-config dump` {}", output.status)
        } else {
            format!("`apt-config dump` {}: {}", output.status, stderr)
        });
    }

    Ok(parse_apt_config(
        String::from_utf8_lossy(&output.stdout).to_string(),
    ))
}

/// Init apt configuration by running `apt-config dump`.
pub fn init_apt_config() {
    APT_CONFIG.init(get_apt_config);
}

/// Ensure APT is configured correctly.
pub fn check_apt(key: &str, value: &str) -> check::CheckReturn {
    APT_CONFIG.with(|config| match config.get(key) {
        Some(conf_value) => {
            if conf_value == value {
                (check::CheckState::Pass, None)
            } else {
                (
                    check::CheckState::Fail,
                    Some(format!("found: {}", conf_value)),
                )
            }
        }
        None => (
            check::CheckState::Fail,
            Some(format!("key `{}` not present", key)),
        ),
    })
}

/// Parse an apt boolean the way apt does (`StringToBool` in
/// `apt-pkg/contrib/strutl.cc`): the integers `0` and `1`, or one of the
/// words below, case-insensitively. Any other value is `None`: apt then falls
/// back to the default of the code reading the key, which raudit cannot know.
fn parse_apt_bool(conf_value: &str) -> Option<bool> {
    if let Ok(num) = conf_value.parse::<i64>() {
        return match num {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
    }
    const FALSE: [&str; 5] = ["no", "false", "without", "off", "disable"];
    const TRUE: [&str; 5] = ["yes", "true", "with", "on", "enable"];
    if FALSE.iter().any(|v| conf_value.eq_ignore_ascii_case(v)) {
        Some(false)
    } else if TRUE.iter().any(|v| conf_value.eq_ignore_ascii_case(v)) {
        Some(true)
    } else {
        None
    }
}

/// Ensure APT is configured correctly, when the key is a boolean.
pub fn check_apt_bool(key: &str, value: bool) -> check::CheckReturn {
    APT_CONFIG.with(|config| match config.get(key) {
        Some(conf_value) => match parse_apt_bool(conf_value) {
            Some(found) if found == value => (check::CheckState::Pass, None),
            Some(_) => (
                check::CheckState::Fail,
                Some(format!("found: {}", conf_value)),
            ),
            None => (
                check::CheckState::Fail,
                Some(format!(
                    "found: {} (not an apt boolean, apt uses its built-in default)",
                    conf_value
                )),
            ),
        },
        None => (
            check::CheckState::Fail,
            Some(format!("key `{}` not present", key)),
        ),
    })
}

/// Ensure an APT boolean key has the wanted value, for keys whose built-in
/// apt default is secure: a key that is not set uses `default`.
pub fn check_apt_bool_or_default(key: &str, value: bool, default: bool) -> check::CheckReturn {
    APT_CONFIG.with(|config| match config.get(key) {
        Some(_) => check_apt_bool(key, value),
        None if default == value => (
            check::CheckState::Pass,
            Some(format!(
                "key `{}` not present, apt default: {}",
                key, default
            )),
        ),
        None => (
            check::CheckState::Fail,
            Some(format!(
                "key `{}` not present, apt default: {}",
                key, default
            )),
        ),
    })
}

/// Source options that weaken or disable repository authentication when set
/// to `yes`, in one-line (`[trusted=yes]`) and deb822 (`Trusted: yes`) form.
const INSECURE_SOURCE_OPTIONS: [&str; 4] = [
    "trusted",
    "allow-insecure",
    "allow-weak",
    "allow-downgrade-to-insecure",
];

/// Source options that disable metadata freshness checks when set to `no`.
const FRESHNESS_SOURCE_OPTIONS: [&str; 2] = ["check-valid-until", "check-date"];

/// Whether a source option `name` with value `value` is insecure.
fn insecure_source_option(name: &str, value: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    // one-line options may be `opt=a,b` or `opt+=a`/`opt-=a`, only booleans
    // matter here
    let Some(value) = parse_apt_bool(value.trim()) else {
        return false;
    };
    (value && INSECURE_SOURCE_OPTIONS.contains(&name.as_str()))
        || (!value && FRESHNESS_SOURCE_OPTIONS.contains(&name.as_str()))
}

/// Find insecure options in a one-line style sources list
/// (`deb [trusted=yes] http://... suite component`).
fn parse_sources_list_insecure(content: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (num, line) in content.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !(line.starts_with("deb") || line.starts_with("deb-src")) {
            continue;
        }
        let Some(start) = line.find('[') else {
            continue;
        };
        let Some(end) = line[start..].find(']') else {
            continue;
        };
        for option in line[start + 1..start + end].split_whitespace() {
            if let Some((name, value)) = option.split_once('=')
                && insecure_source_option(name, value)
            {
                found.push((num + 1, option.to_string()));
            }
        }
    }
    found
}

/// Find insecure fields in a deb822 style sources file (`Trusted: yes`).
fn parse_deb822_sources_insecure(content: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (num, line) in content.lines().enumerate() {
        if line.starts_with('#') || line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((name, value)) = line.split_once(':')
            && insecure_source_option(name, value)
        {
            found.push((num + 1, line.trim().to_string()));
        }
    }
    found
}

/// Ensure no APT source disables or weakens repository authentication or
/// metadata freshness checks (`trusted=yes`, `allow-insecure=yes`,
/// `check-valid-until=no`...), in `/etc/apt/sources.list` and
/// `/etc/apt/sources.list.d/*.{list,sources}`.
pub fn check_sources_insecure_options() -> check::CheckReturn {
    let mut found = Vec::new();
    for file in source_files() {
        let parse: fn(&str) -> Vec<(usize, String)> =
            match file.extension().and_then(|e| e.to_str()) {
                Some("sources") => parse_deb822_sources_insecure,
                Some("list") => parse_sources_list_insecure,
                _ => continue,
            };
        let Ok(content) = rootfs::read_to_string(&file) else {
            continue;
        };
        for (line, option) in parse(&content) {
            found.push(format!("{}:{}: `{}`", file.display(), line, option));
        }
    }

    if found.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(found.join(", ")))
    }
}

/// APT source files, in the order apt reads them: `/etc/apt/sources.list`
/// then `/etc/apt/sources.list.d/*.{list,sources}`.
fn source_files() -> Vec<std::path::PathBuf> {
    let mut files = vec![std::path::PathBuf::from("/etc/apt/sources.list")];
    if let Ok(entries) = rootfs::read_dir("/etc/apt/sources.list.d") {
        let mut entries: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("list" | "sources")
                )
            })
            .collect();
        entries.sort();
        files.extend(entries);
    }
    files
}

/// A repository of an APT source file.
#[derive(Debug, PartialEq)]
struct Source {
    /// Line of the entry, the first line of a deb822 stanza.
    line: usize,
    /// Repository URIs.
    uris: String,
    /// Value of `signed-by` / `Signed-By`.
    signed_by: Option<String>,
}

/// Repositories of a one-line style sources list
/// (`deb [signed-by=/usr/share/keyrings/a.gpg] http://... suite component`).
fn parse_sources_list(content: &str) -> Vec<Source> {
    let mut sources = Vec::new();
    for (num, line) in content.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = line
            .strip_prefix("deb-src")
            .or_else(|| line.strip_prefix("deb"))
        else {
            continue;
        };
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let rest = rest.trim_start();
        let (options, rest) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((options, rest)) => (options, rest),
            None => ("", rest),
        };
        let signed_by = options
            .split_whitespace()
            .filter_map(|option| option.split_once('='))
            .find(|(name, _)| name.eq_ignore_ascii_case("signed-by"))
            .map(|(_, value)| value.to_string());
        sources.push(Source {
            line: num + 1,
            uris: rest.split_whitespace().next().unwrap_or("").to_string(),
            signed_by,
        });
    }
    sources
}

/// Repositories of a deb822 style sources file. Stanzas are separated by
/// blank lines, a field continues on the lines starting with a space, and a
/// stanza with `Enabled: no` is ignored.
fn parse_deb822_sources(content: &str) -> Vec<Source> {
    let mut sources = Vec::new();
    // fields of the current stanza, name lowercased, and its first line
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut start = 0;

    let mut flush = |fields: &mut Vec<(String, String)>, start: usize| {
        let get = |name: &str| {
            fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.trim().to_string())
        };
        let enabled = get("enabled").is_none_or(|v| parse_apt_bool(&v) != Some(false));
        if enabled && get("types").is_some() {
            sources.push(Source {
                line: start,
                uris: get("uris").unwrap_or_default(),
                signed_by: get("signed-by"),
            });
        }
        fields.clear();
    };

    for (num, line) in content.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        if line.trim().is_empty() {
            flush(&mut fields, start);
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, value)) = fields.last_mut() {
                value.push('\n');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if fields.is_empty() {
                start = num + 1;
            }
            fields.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    flush(&mut fields, start);
    sources
}

/// Problem of the `signed-by` value of a source: unset, or naming a keyring
/// file that does not exist. The value is an inline key, or a list of
/// keyring paths and key fingerprints.
fn signed_by_issue(signed_by: Option<&str>) -> Option<String> {
    let Some(signed_by) = signed_by.map(str::trim).filter(|v| !v.is_empty()) else {
        return Some("no `signed-by`, trusts every key of the global keyrings".to_string());
    };
    if signed_by.contains("BEGIN PGP PUBLIC KEY BLOCK") {
        return None;
    }
    let missing: Vec<&str> = signed_by
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|entry| entry.starts_with('/'))
        .filter(|path| rootfs::metadata(path).is_err())
        .collect();
    if missing.is_empty() {
        None
    } else {
        Some(format!("missing keyring `{}`", missing.join("`, `")))
    }
}

/// Ensure every APT source is restricted to its signing keys with
/// `signed-by`, pointing to keyrings that exist.
pub fn check_sources_signed_by() -> check::CheckReturn {
    let mut found = Vec::new();
    for file in source_files() {
        let parse: fn(&str) -> Vec<Source> = match file.extension().and_then(|e| e.to_str()) {
            Some("sources") => parse_deb822_sources,
            _ => parse_sources_list,
        };
        let Ok(content) = rootfs::read_to_string(&file) else {
            continue;
        };
        for source in parse(&content) {
            if let Some(issue) = signed_by_issue(source.signed_by.as_deref()) {
                found.push(format!(
                    "{}:{}: `{}` {}",
                    file.display(),
                    source.line,
                    source.uris,
                    issue
                ));
            }
        }
    }

    if found.is_empty() {
        (check::CheckState::Pass, None)
    } else {
        (check::CheckState::Fail, Some(found.join(", ")))
    }
}

/// Skip the checks running apt when it is not available on the running host.
pub fn skip_no_apt_live() -> bool {
    !rootfs::is_live() || skip_no_apt() || utils::which("apt-get").is_none()
}

/// Packages upgraded from a security archive in the output of
/// `apt-get --simulate dist-upgrade`, from the lines like
/// `Inst libssl3 [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])`.
fn parse_security_upgrades(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("Inst "))
        .filter(|rest| {
            rest.split_once('(')
                .is_some_and(|(_, origins)| origins.contains("-security"))
        })
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// Ensure no security update is pending, with `apt-get --simulate
/// dist-upgrade`. The result depends on the package lists of the last
/// `apt update`.
pub fn check_security_updates() -> check::CheckReturn {
    if let Err(err) = rootfs::live() {
        return (check::CheckState::Warning, Some(err));
    }
    let output = process::Command::new("apt-get")
        .args(["--simulate", "--quiet", "dist-upgrade"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output();
    let output = match output {
        Ok(output) => output,
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!(
                    "failed to run `apt-get --simulate dist-upgrade`: {}",
                    err
                )),
            );
        }
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return (
            check::CheckState::Warning,
            Some(format!(
                "`apt-get --simulate dist-upgrade` {}: {}",
                output.status,
                stderr.trim()
            )),
        );
    }
    let packages = parse_security_upgrades(&String::from_utf8_lossy(&output.stdout));
    if packages.is_empty() {
        return (check::CheckState::Pass, None);
    }
    let mut shown: Vec<&str> = packages.iter().take(10).map(String::as_str).collect();
    if packages.len() > shown.len() {
        shown.push("...");
    }
    (
        check::CheckState::Fail,
        Some(format!(
            "{} security update(s) pending: {}",
            packages.len(),
            shown.join(", ")
        )),
    )
}

/// Whether an `APT::Periodic` interval enables the task: a number of days
/// above 0, or a duration like `always` or `1d` on recent apt.
fn periodic_enabled(value: Option<&String>) -> bool {
    value.is_some_and(|v| {
        let v = v.trim();
        !v.is_empty() && v.parse::<i64>().map_or(true, |days| days > 0)
    })
}

/// Ensure unattended-upgrades installs updates automatically: the
/// `unattended-upgrade` program installed, `APT::Periodic::Update-Package-Lists`
/// and `APT::Periodic::Unattended-Upgrade` enabled, and the daily job run by
/// `apt-daily-upgrade.timer` or the `/etc/cron.daily/apt-compat` script.
pub fn check_unattended_upgrades() -> check::CheckReturn {
    if rootfs::metadata("/usr/bin/unattended-upgrade").is_err() {
        return (
            check::CheckState::Fail,
            Some("`unattended-upgrades` is not installed".to_string()),
        );
    }
    let config = APT_CONFIG.with(|config| {
        let missing: Vec<&str> = [
            "APT::Periodic::Update-Package-Lists",
            "APT::Periodic::Unattended-Upgrade",
        ]
        .into_iter()
        .filter(|key| !periodic_enabled(config.get(*key)))
        .collect();
        utils::pass_or_fail(missing.is_empty(), || {
            format!("`{}` not enabled", missing.join("`, `"))
        })
    });
    if config.0 != check::CheckState::Pass {
        return config;
    }
    let scheduled = utils::unit_enabled("apt-daily-upgrade.timer")
        || rootfs::metadata("/etc/cron.daily/apt-compat").is_ok();
    utils::pass_or_fail(scheduled, || {
        "`apt-daily-upgrade.timer` is not enabled".to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sources_list() {
        let sources = parse_sources_list(
            "deb http://deb.debian.org/debian bookworm main
deb [arch=amd64 signed-by=/etc/apt/keyrings/a.asc] https://a bookworm main
  deb-src [ signed-by=/k.gpg ] http://b trixie main # comment
# deb [signed-by=/x] http://c trixie main
debfoo http://d
",
        );
        assert_eq!(
            sources,
            vec![
                Source {
                    line: 1,
                    uris: "http://deb.debian.org/debian".to_string(),
                    signed_by: None,
                },
                Source {
                    line: 2,
                    uris: "https://a".to_string(),
                    signed_by: Some("/etc/apt/keyrings/a.asc".to_string()),
                },
                Source {
                    line: 3,
                    uris: "http://b".to_string(),
                    signed_by: Some("/k.gpg".to_string()),
                },
            ]
        );
    }

    #[test]
    fn test_parse_deb822_sources() {
        let sources = parse_deb822_sources(
            "Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

# disabled
Types: deb
URIs: http://disabled
Enabled: no

Types: deb
URIs: https://inline
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 mQINBF
 -----END PGP PUBLIC KEY BLOCK-----

Types: deb-src
URIs: http://unsigned
",
        );
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0].line, 1);
        assert_eq!(
            sources[0].signed_by.as_deref(),
            Some("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
        );
        assert_eq!(sources[1].uris, "https://inline");
        assert!(signed_by_issue(sources[1].signed_by.as_deref()).is_none());
        assert_eq!(sources[2].line, 20);
        assert_eq!(sources[2].signed_by, None);
    }

    #[test]
    fn test_signed_by_issue() {
        assert!(signed_by_issue(None).is_some());
        assert!(signed_by_issue(Some(" ")).is_some());
        assert_eq!(
            signed_by_issue(Some("/nonexistent/raudit.gpg, ABCDEF0123456789")),
            Some("missing keyring `/nonexistent/raudit.gpg`".to_string())
        );
        assert_eq!(signed_by_issue(Some("ABCDEF0123456789")), None);
    }

    #[test]
    fn test_parse_security_upgrades() {
        let stdout = "NOTE: This is only a simulation!
Reading package lists...
Inst libssl3 [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian:12.9/stable, Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0+deb12u1] (2025a-0+deb12u1 Debian:12.9/stable-updates [all])
Inst libc6 [2.39-0ubuntu8] (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Conf libssl3 (3.0.15-1~deb12u1 Debian:12.9/stable, Debian-Security:12/stable-security [amd64])
";
        assert_eq!(
            parse_security_upgrades(stdout),
            vec!["libssl3".to_string(), "libc6".to_string()]
        );
    }

    #[test]
    fn test_periodic_enabled() {
        assert!(periodic_enabled(Some(&"1".to_string())));
        assert!(periodic_enabled(Some(&"always".to_string())));
        assert!(!periodic_enabled(Some(&"0".to_string())));
        assert!(!periodic_enabled(Some(&"".to_string())));
        assert!(!periodic_enabled(None));
    }

    #[test]
    fn test_parse_apt_config() {
        let lines = parse_apt_config(
            "Acquire::http::AllowRedirect \"false\";
Acquire::AllowDowngradeToInsecureRepositories \"false\";
APT::Sandbox::Seccomp \"1\";
"
            .to_string(),
        );
        assert_eq!(lines.len(), 3);
        assert!(lines.contains_key("Acquire::http::AllowRedirect"));
        assert_eq!(
            lines.get("Acquire::http::AllowRedirect").unwrap(),
            &"false".to_string()
        );
        assert!(lines.contains_key("Acquire::AllowDowngradeToInsecureRepositories"));
        assert_eq!(
            lines
                .get("Acquire::AllowDowngradeToInsecureRepositories")
                .unwrap(),
            &"false".to_string()
        );
        assert!(lines.contains_key("APT::Sandbox::Seccomp"));
        assert_eq!(
            lines.get("APT::Sandbox::Seccomp").unwrap(),
            &"1".to_string()
        );
    }

    #[test]
    fn test_parse_apt_bool() {
        for value in [
            "1", "01", "true", "TRUE", "yes", "Yes", "with", "on", "ON", "enable",
        ] {
            assert_eq!(parse_apt_bool(value), Some(true), "{}", value);
        }
        for value in [
            "0", "00", "false", "False", "no", "NO", "without", "off", "disable",
        ] {
            assert_eq!(parse_apt_bool(value), Some(false), "{}", value);
        }
        for value in ["2", "-1", "maybe", "", "yess", "true "] {
            assert_eq!(parse_apt_bool(value), None, "{:?}", value);
        }
    }

    #[test]
    fn test_parse_sources_list_insecure() {
        let found = parse_sources_list_insecure(
            "deb http://deb.debian.org/debian trixie main
deb [arch=amd64 signed-by=/etc/apt/keyrings/a.asc] http://a trixie main
deb [trusted=yes] http://b trixie main
deb-src [allow-insecure=yes check-valid-until=no] http://c trixie main
deb [check-valid-until=yes trusted=no] http://d trixie main
# deb [trusted=yes] http://e trixie main
",
        );
        assert_eq!(
            found,
            vec![
                (3, "trusted=yes".to_string()),
                (4, "allow-insecure=yes".to_string()),
                (4, "check-valid-until=no".to_string()),
            ]
        );
    }

    #[test]
    fn test_parse_deb822_sources_insecure() {
        let found = parse_deb822_sources_insecure(
            "Types: deb
URIs: http://deb.debian.org/debian
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
Trusted: no
Check-Valid-Until: yes

Types: deb
URIs: http://b
Trusted: yes
allow-weak: Yes
Check-Date: no
# Allow-Insecure: yes
",
        );
        assert_eq!(
            found,
            vec![
                (11, "Trusted: yes".to_string()),
                (12, "allow-weak: Yes".to_string()),
                (13, "Check-Date: no".to_string()),
            ]
        );
    }
}
