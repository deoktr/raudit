//! DNF and YUM package manager configuration.
//!
//! Reads the `[main]` section of `/etc/dnf/dnf.conf` (or `/etc/yum.conf`)
//! and the repositories of `/etc/yum.repos.d/*.repo`.

use raudit_core::Ctx;
use std::collections::BTreeMap;
use std::process;
use std::process::Stdio;

use raudit_core::check;
use raudit_core::check::State;

use crate::utils;

const MAIN_CONFS: &[&str] = &["/etc/dnf/dnf.conf", "/etc/yum.conf"];
const REPOS_DIR: &str = "/etc/yum.repos.d";
const AUTOMATIC_CONF: &str = "/etc/dnf/automatic.conf";

static DNF_CONFIG: State<Config> = State::new("dnf configuration");

/// INI section: name to options, last assignment wins.
type Section = BTreeMap<String, String>;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Config {
    /// File of the `[main]` section.
    pub main_file: String,
    pub main: Section,
    /// Repositories: (file, id, options).
    pub repos: Vec<(String, String, Section)>,
}

/// Skip when neither DNF nor YUM is configured.
pub fn skip_no_dnf(ctx: &Ctx) -> bool {
    !MAIN_CONFS.iter().any(|p| ctx.metadata(p).is_ok())
}

/// Sections of an INI file, in order.
pub fn parse_ini(content: &str) -> Vec<(String, Section)> {
    let mut sections: Vec<(String, Section)> = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push((name.trim().to_string(), Section::new()));
        } else if let Some((k, v)) = line.split_once('=')
            && let Some((_, section)) = sections.last_mut()
        {
            section.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    sections
}

fn read_config(ctx: &Ctx) -> Result<Config, String> {
    let mut config = Config::default();
    if let Some(path) = MAIN_CONFS.iter().find(|p| ctx.metadata(p).is_ok()) {
        let content = ctx
            .read_to_string(path)
            .map_err(|err| format!("failed to read `{}`: {}", path, err))?;
        config.main_file = path.to_string();
        config.main = parse_ini(&content)
            .into_iter()
            .filter(|(name, _)| name == "main")
            .flat_map(|(_, s)| s)
            .collect();
    }
    if let Ok(entries) = ctx.read_dir(REPOS_DIR) {
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "repo"))
            .collect();
        files.sort();
        for file in files {
            let content = ctx
                .read_to_string(&file)
                .map_err(|err| format!("failed to read `{}`: {}", file.display(), err))?;
            for (id, section) in parse_ini(&content) {
                config.repos.push((file.display().to_string(), id, section));
            }
        }
    }
    Ok(config)
}

/// Init the DNF configuration.
pub fn init_dnf_config(ctx: &Ctx) {
    DNF_CONFIG.init(ctx, || read_config(ctx));
}

/// DNF boolean: `1`, `yes`, `true` or `on`.
fn is_true(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on"
    )
}

fn is_false(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "0" | "no" | "false" | "off"
    )
}

/// Check that a `[main]` boolean option is enabled. An unset option fails:
/// the compiled-in default differs between DNF and YUM versions.
pub fn check_main_true(ctx: &Ctx, key: &str) -> check::CheckReturn {
    DNF_CONFIG.with(ctx, |config| match config.main.get(key) {
        Some(v) => utils::pass_or_fail(is_true(v), || {
            format!("`{}={}` in `{}`", key, v, config.main_file)
        }),
        None => utils::pass_or_fail(false, || {
            format!("`{}` is not set in `{}`", key, config.main_file)
        }),
    })
}

/// Check that no enabled repository disables an option, the repository
/// value overrides `[main]`.
pub fn check_repos_not_false(ctx: &Ctx, key: &str) -> check::CheckReturn {
    DNF_CONFIG.with(ctx, |config| {
        let weak: Vec<String> = config
            .repos
            .iter()
            .filter(|(_, _, s)| !s.get("enabled").is_some_and(|v| is_false(v)))
            .filter(|(_, _, s)| s.get(key).is_some_and(|v| is_false(v)))
            .map(|(file, id, _)| format!("`{}` (`{}`)", id, file))
            .collect();
        utils::pass_or_fail(weak.is_empty(), || {
            format!("`{}` disabled in: {}", key, weak.join(", "))
        })
    })
}

/// Check that an option is not disabled, in `[main]` or an enabled
/// repository. An unset option uses the safe default.
pub fn check_not_false(ctx: &Ctx, key: &str) -> check::CheckReturn {
    let main = DNF_CONFIG.with(ctx, |config| match config.main.get(key) {
        Some(v) if is_false(v) => utils::pass_or_fail(false, || {
            format!("`{}={}` in `{}`", key, v, config.main_file)
        }),
        _ => utils::pass_or_fail(true, String::new),
    });
    match main.0 {
        check::CheckState::Pass => check_repos_not_false(ctx, key),
        _ => main,
    }
}

/// Enabled repositories, `enabled` defaults to `1`.
fn enabled_repos(config: &Config) -> impl Iterator<Item = &(String, String, Section)> {
    config
        .repos
        .iter()
        .filter(|(_, _, s)| !s.get("enabled").is_some_and(|v| is_false(v)))
}

/// Problems of the `gpgkey` of a repository: unset, or a local `file://` key
/// that does not exist. Paths with a DNF variable (`$releasever`) are not
/// resolved.
fn gpgkey_issues(ctx: &Ctx, section: &Section) -> Option<String> {
    let keys: Vec<&str> = section
        .get("gpgkey")
        .map(|v| {
            v.split(|c: char| c.is_whitespace() || c == ',')
                .filter(|k| !k.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if keys.is_empty() {
        return Some("no `gpgkey`".to_string());
    }
    let missing: Vec<&str> = keys
        .iter()
        .filter_map(|key| key.strip_prefix("file://"))
        .filter(|path| !path.contains('$') && ctx.metadata(path).is_err())
        .collect();
    if missing.is_empty() {
        None
    } else {
        Some(format!("missing key `{}`", missing.join("`, `")))
    }
}

/// Check that every enabled repository sets `gpgkey`, and that its local
/// keys exist.
pub fn check_repos_gpgkey(ctx: &Ctx) -> check::CheckReturn {
    DNF_CONFIG.with(ctx, |config| {
        let weak: Vec<String> = enabled_repos(config)
            .filter_map(|(file, id, s)| {
                gpgkey_issues(ctx, s).map(|issue| format!("`{}` (`{}`): {}", id, file, issue))
            })
            .collect();
        utils::pass_or_fail(weak.is_empty(), || weak.join(", "))
    })
}

/// Check that a boolean option is enabled for every enabled repository: the
/// repository value, or the `[main]` one when the repository does not set
/// it. Without any enabled repository, the `[main]` value is checked.
pub fn check_repos_effective_true(ctx: &Ctx, key: &str) -> check::CheckReturn {
    DNF_CONFIG.with(ctx, |config| {
        if enabled_repos(config).next().is_none() {
            return check_main_true(ctx, key);
        }
        let main = config.main.get(key);
        let weak: Vec<String> = enabled_repos(config)
            .filter(|(_, _, s)| !s.get(key).or(main).is_some_and(|v| is_true(v)))
            .map(|(file, id, _)| format!("`{}` (`{}`)", id, file))
            .collect();
        utils::pass_or_fail(weak.is_empty(), || {
            format!("`{}` not enabled for: {}", key, weak.join(", "))
        })
    })
}

/// Skip the checks running dnf when it is not available on the running host.
pub fn skip_no_dnf_live(ctx: &Ctx) -> bool {
    !ctx.is_live()
        || skip_no_dnf(ctx)
        || (utils::which(ctx, "dnf").is_none() && utils::which(ctx, "yum").is_none())
}

/// Packages of `dnf check-update` output: the first field of each
/// `<name.arch> <version> <repository>` line, up to the `Obsoleting Packages`
/// section.
fn parse_check_update(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .take_while(|line| !line.starts_with("Obsoleting"))
        .filter(|line| !line.starts_with(char::is_whitespace))
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() == 3 && fields[0].contains('.')).then(|| fields[0].to_string())
        })
        .collect()
}

/// Turn the result of `dnf check-update --security` into a check result:
/// exit code 100 when updates are available, 0 when there are none.
fn security_updates_result(code: Option<i32>, stdout: &str, stderr: &str) -> check::CheckReturn {
    match code {
        Some(0) => (check::CheckState::Pass, None),
        Some(100) => {
            let packages = parse_check_update(stdout);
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
        _ => (
            check::CheckState::Warning,
            Some(format!(
                "`check-update --security` failed: {}",
                stderr.trim().lines().last().unwrap_or("unknown error")
            )),
        ),
    }
}

/// Check that no security update is pending, with `dnf check-update
/// --security` (or yum). The repository metadata are refreshed when expired,
/// which needs access to the repositories.
pub fn check_security_updates(ctx: &Ctx) -> check::CheckReturn {
    if let Err(err) = ctx.live() {
        return (check::CheckState::Warning, Some(err));
    }
    let bin = if utils::which(ctx, "dnf").is_some() {
        "dnf"
    } else {
        "yum"
    };
    let output = process::Command::new(bin)
        .args(["-q", "check-update", "--security"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output();
    match output {
        Ok(output) => security_updates_result(
            output.status.code(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ),
        Err(err) => (
            check::CheckState::Warning,
            Some(format!("failed to run `{} check-update`: {}", bin, err)),
        ),
    }
}

/// Whether `apply_updates` is enabled in the `[commands]` section of
/// `/etc/dnf/automatic.conf`, it is off by default.
fn automatic_applies_updates(ctx: &Ctx) -> bool {
    ctx.read_to_string(AUTOMATIC_CONF).is_ok_and(|content| {
        parse_ini(&content)
            .into_iter()
            .filter(|(name, _)| name == "commands")
            .flat_map(|(_, s)| s)
            .rfind(|(k, _)| k == "apply_updates")
            .is_some_and(|(_, v)| is_true(&v))
    })
}

/// Check that updates are installed automatically by `dnf-automatic`:
/// `dnf-automatic-install.timer` enabled, or `dnf-automatic.timer` (dnf 4) or
/// `dnf5-automatic.timer` (dnf 5) enabled with `apply_updates = yes`.
pub fn check_automatic_updates(ctx: &Ctx) -> check::CheckReturn {
    if utils::unit_enabled(ctx, "dnf-automatic-install.timer") {
        return (check::CheckState::Pass, None);
    }
    let timers: Vec<&str> = ["dnf-automatic.timer", "dnf5-automatic.timer"]
        .into_iter()
        .filter(|timer| utils::unit_enabled(ctx, timer))
        .collect();
    if timers.is_empty() {
        return (
            check::CheckState::Fail,
            Some("no dnf-automatic timer enabled".to_string()),
        );
    }
    utils::pass_or_fail(automatic_applies_updates(ctx), || {
        format!(
            "`{}` enabled but `apply_updates` is not enabled in `{}`, updates are only downloaded",
            timers.join("`, `"),
            AUTOMATIC_CONF
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ini() {
        let s = parse_ini("# c\n[main]\ngpgcheck = 1\n[epel]\nenabled=0\ngpgcheck=0\n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].1.get("gpgcheck").map(String::as_str), Some("1"));
        assert_eq!(s[1].0, "epel");
    }

    #[test]
    fn test_gpgkey_issues() {
        let ctx = &raudit_core::Ctx::new();
        let section = |v: &str| Section::from([("gpgkey".to_string(), v.to_string())]);
        assert_eq!(
            gpgkey_issues(ctx, &Section::new()),
            Some("no `gpgkey`".to_string())
        );
        assert_eq!(
            gpgkey_issues(ctx, &section("")),
            Some("no `gpgkey`".to_string())
        );
        assert_eq!(
            gpgkey_issues(ctx, &section("https://example.com/key.asc")),
            None
        );
        assert_eq!(
            gpgkey_issues(
                ctx,
                &section("file:///etc/pki/rpm-gpg/RPM-GPG-KEY-$releasever")
            ),
            None
        );
        assert_eq!(
            gpgkey_issues(
                ctx,
                &section("https://a/key, file:///nonexistent/raudit-key")
            ),
            Some("missing key `/nonexistent/raudit-key`".to_string())
        );
    }

    #[test]
    fn test_security_updates_result() {
        let stdout = "
openssl-libs.x86_64                 1:3.2.2-6.el9_5.1          baseos
kernel.x86_64                       5.14.0-503.38.1.el9_5      baseos
Obsoleting Packages
grub2-tools.x86_64                  1:2.06-94.el9              baseos
    grub2-tools.x86_64              1:2.06-92.el9              @anaconda
";
        assert_eq!(
            security_updates_result(Some(100), stdout, ""),
            (
                check::CheckState::Fail,
                Some(
                    "2 security update(s) pending: openssl-libs.x86_64, kernel.x86_64".to_string()
                )
            )
        );
        assert_eq!(
            security_updates_result(Some(0), "", ""),
            (check::CheckState::Pass, None)
        );
        assert_eq!(
            security_updates_result(Some(1), "", "Error: Failed to download metadata\n").0,
            check::CheckState::Warning
        );
    }

    #[test]
    fn test_bools() {
        assert!(is_true("True") && is_true("1") && !is_true("0"));
        assert!(is_false("False") && !is_false("1"));
    }
}
