//! GNOME Display Manager (GDM).
//!
//! The daemon configuration is read from `custom.conf` (`/etc/gdm3` on
//! Debian and Ubuntu, `/etc/gdm` on RHEL), the GNOME settings from the dconf
//! system databases keyfiles, `/etc/dconf/db/<db>.d/*`, and their locks,
//! `/etc/dconf/db/<db>.d/locks/*`.

use raudit_core::Ctx;
use std::collections::BTreeMap;
use std::path::PathBuf;

use raudit_core::Rooted;
use raudit_core::check;
use raudit_core::check::State;

use crate::utils;

/// `custom.conf` locations, Ubuntu, Debian then RHEL.
const GDM_CFG_PATHS: &[&str] = &[
    "/etc/gdm3/custom.conf",
    "/etc/gdm3/daemon.conf",
    "/etc/gdm/custom.conf",
];

/// GDM daemon binaries, also looked up in `$PATH`.
const GDM_BIN_PATHS: &[&str] = &["/usr/sbin/gdm3", "/usr/sbin/gdm", "/sbin/gdm3", "/sbin/gdm"];

const DCONF_DB_DIR: &str = "/etc/dconf/db";

/// The GDM daemon binary, if installed.
pub fn gdm_binary(ctx: &Ctx) -> Option<PathBuf> {
    utils::which(ctx, "gdm3")
        .or_else(|| utils::which(ctx, "gdm"))
        .or_else(|| utils::first_existing(ctx, GDM_BIN_PATHS).map(PathBuf::from))
}

/// Skip when GDM is not installed.
pub fn skip_no_gdm(ctx: &Ctx) -> bool {
    gdm_binary(ctx).is_none()
}

/// Check that GDM is not installed.
pub fn check_not_installed(ctx: &Ctx) -> check::CheckReturn {
    match gdm_binary(ctx) {
        Some(bin) => (
            check::CheckState::Fail,
            Some(format!("installed: `{}`", bin.display())),
        ),
        None => (check::CheckState::Pass, None),
    }
}

/// The first `custom.conf` found and its content.
fn read_gdm_config(ctx: &Ctx) -> Option<(&'static str, String)> {
    GDM_CFG_PATHS
        .iter()
        .find_map(|p| ctx.read_to_string(p).ok().map(|c| (*p, c)))
}

/// Last value of `key` in `[section]` of a GDM configuration, a boolean
/// normalized to `yes` or `no`.
fn gdm_bool(content: &str, section: &str, key: &str) -> Option<String> {
    utils::parse_systemd_section(content, section)
        .into_iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| utils::systemd_bool(&v))
}

/// Ensure no automatic logon to the system via a GUI is possible.
///
/// <https://www.stigviewer.com/stig/red_hat_enterprise_linux_9/2024-06-04/finding/V-258018>
pub fn no_gdm_auto_logon(ctx: &Ctx) -> check::CheckReturn {
    let Some((path, cfg)) = read_gdm_config(ctx) else {
        return (
            check::CheckState::Warning,
            Some(format!("failed to read `{}`", GDM_CFG_PATHS.join("`, `"))),
        );
    };
    match gdm_bool(&cfg, "daemon", "AutomaticLoginEnable").as_deref() {
        Some("no") => (check::CheckState::Pass, None),
        Some(_) => (
            check::CheckState::Fail,
            Some(format!("`AutomaticLoginEnable` is enabled in `{}`", path)),
        ),
        None => (
            check::CheckState::Fail,
            Some(format!(
                "missing `AutomaticLoginEnable=false` in `{}`",
                path
            )),
        ),
    }
}

/// Check that XDMCP is not enabled in the `[xdmcp]` section.
pub fn check_xdmcp_disabled(ctx: &Ctx) -> check::CheckReturn {
    let Some((path, cfg)) = read_gdm_config(ctx) else {
        return (check::CheckState::Pass, None);
    };
    utils::pass_or_fail(
        gdm_bool(&cfg, "xdmcp", "Enable").as_deref() != Some("yes"),
        || format!("`[xdmcp] Enable=true` in `{}`", path),
    )
}

/// Settings of the dconf system databases.
#[derive(Debug, Default, PartialEq)]
pub struct Dconf {
    /// Database name to key path (`/org/gnome/...`) to value. A database
    /// keyfile overrides the ones before it in name order, like `dconf
    /// update`.
    pub values: BTreeMap<String, BTreeMap<String, String>>,
    /// Database name to locked key paths.
    pub locks: BTreeMap<String, Vec<String>>,
}

impl Dconf {
    /// Values of a key, with their database.
    pub fn get(&self, key: &str) -> Vec<(&str, &str)> {
        self.values
            .iter()
            .filter_map(|(db, values)| values.get(key).map(|v| (db.as_str(), v.as_str())))
            .collect()
    }

    /// Whether a key is locked in any database.
    pub fn is_locked(&self, key: &str) -> bool {
        self.locks
            .values()
            .any(|keys| keys.iter().any(|k| k == key))
    }
}

/// Validation of a dconf value.
pub type ValueCheck = fn(&str) -> bool;

static DCONF: State<Dconf> = State::new("dconf databases");

/// Key paths and values of a dconf keyfile: `[org/gnome/...]` groups of
/// `key=value` lines.
pub fn parse_keyfile(content: &str) -> Vec<(String, String)> {
    let mut group = String::new();
    let mut entries = Vec::new();
    for line in content.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            group = name.trim().trim_matches('/').to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && !group.is_empty()
        {
            entries.push((format!("/{}/{}", group, k.trim()), v.trim().to_string()));
        }
    }
    entries
}

/// Key paths of a dconf locks file, one per line.
pub fn parse_locks(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('/'))
        .map(str::to_string)
        .collect()
}

/// Regular files of a folder, sorted by name.
fn files_in(ctx: &Ctx, dir: &std::path::Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = ctx
        .read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.rooted(ctx).is_file())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

fn get_dconf(ctx: &Ctx) -> Result<Dconf, String> {
    let mut dconf = Dconf::default();
    let Ok(entries) = ctx.read_dir(DCONF_DB_DIR) else {
        return Ok(dconf);
    };
    for dir in entries.filter_map(Result::ok).map(|e| e.path()) {
        let Some(db) = dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".d"))
            .map(str::to_string)
        else {
            continue;
        };
        if !dir.rooted(ctx).is_dir() {
            continue;
        }
        let values = dconf.values.entry(db.clone()).or_default();
        for file in files_in(ctx, &dir) {
            let content = ctx
                .read_to_string(&file)
                .map_err(|err| format!("failed to read `{}`: {}", file.display(), err))?;
            values.extend(parse_keyfile(&content));
        }
        let locks = dconf.locks.entry(db).or_default();
        for file in files_in(ctx, &dir.join("locks")) {
            let content = ctx
                .read_to_string(&file)
                .map_err(|err| format!("failed to read `{}`: {}", file.display(), err))?;
            locks.extend(parse_locks(&content));
        }
    }
    Ok(dconf)
}

/// Init the dconf databases.
pub fn init_dconf(ctx: &Ctx) {
    DCONF.init(ctx, || get_dconf(ctx));
}

/// Plain value of a GVariant text: quotes and a numeric type annotation
/// (`uint32 900`) removed.
pub fn gvariant(value: &str) -> &str {
    let value = value.trim();
    let value = match value.split_once(' ') {
        Some((
            "byte" | "int16" | "uint16" | "int32" | "uint32" | "int64" | "uint64" | "double",
            rest,
        )) => rest.trim(),
        _ => value,
    };
    value
        .strip_prefix('\'')
        .and_then(|v| v.strip_suffix('\''))
        .or_else(|| value.strip_prefix('"').and_then(|v| v.strip_suffix('"')))
        .unwrap_or(value)
}

/// Problems of one key: not set in any database, or set to a value `ok`
/// rejects in one of them.
fn key_problems(dconf: &Dconf, key: &str, ok: ValueCheck) -> Vec<String> {
    let values = dconf.get(key);
    if values.is_empty() {
        return vec![format!("`{}` is not set", key)];
    }
    values
        .into_iter()
        .filter(|(_, v)| !ok(gvariant(v)))
        .map(|(db, v)| format!("`{}={}` in `{}`", key, v, db))
        .collect()
}

/// Check that every key is set, in at least one database, and only to
/// values `ok` accepts.
pub fn check_keys(ctx: &Ctx, keys: &[(&str, ValueCheck)]) -> check::CheckReturn {
    DCONF.with(ctx, |dconf| {
        let problems: Vec<String> = keys
            .iter()
            .flat_map(|(key, ok)| key_problems(dconf, key, *ok))
            .collect();
        utils::pass_or_fail(problems.is_empty(), || problems.join(", "))
    })
}

/// Check that every key is locked against user override.
pub fn check_locked(ctx: &Ctx, keys: &[&str]) -> check::CheckReturn {
    DCONF.with(ctx, |dconf| {
        let unlocked: Vec<String> = keys
            .iter()
            .filter(|k| !dconf.is_locked(k))
            .map(|k| format!("`{}`", k))
            .collect();
        utils::pass_or_fail(unlocked.is_empty(), || {
            format!("not locked: {}", unlocked.join(", "))
        })
    })
}

/// A GVariant boolean `true`.
pub fn is_true(v: &str) -> bool {
    v == "true"
}

/// A GVariant boolean `false`.
pub fn is_false(v: &str) -> bool {
    v == "false"
}

/// A non-empty string.
pub fn is_non_empty(v: &str) -> bool {
    !v.trim().is_empty()
}

/// An idle delay enabling the screen saver within 15 minutes (`0` disables
/// it).
pub fn is_idle_delay_ok(v: &str) -> bool {
    v.parse::<u32>().is_ok_and(|d| (1..=900).contains(&d))
}

/// A lock delay of 5 seconds at most.
pub fn is_lock_delay_ok(v: &str) -> bool {
    v.parse::<u32>().is_ok_and(|d| d <= 5)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_keyfile() {
        let entries = parse_keyfile(
            "# c\n[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text='Authorized uses only'\n\n[/org/gnome/desktop/session/]\nidle-delay=uint32 900\n",
        );
        assert_eq!(
            entries,
            vec![
                (
                    "/org/gnome/login-screen/banner-message-enable".to_string(),
                    "true".to_string()
                ),
                (
                    "/org/gnome/login-screen/banner-message-text".to_string(),
                    "'Authorized uses only'".to_string()
                ),
                (
                    "/org/gnome/desktop/session/idle-delay".to_string(),
                    "uint32 900".to_string()
                ),
            ]
        );
    }

    #[test]
    fn test_parse_locks() {
        assert_eq!(
            parse_locks("# c\n/org/gnome/desktop/session/idle-delay\n\n"),
            vec!["/org/gnome/desktop/session/idle-delay".to_string()]
        );
    }

    #[test]
    fn test_gvariant() {
        assert_eq!(gvariant("uint32 900"), "900");
        assert_eq!(gvariant("'text'"), "text");
        assert_eq!(gvariant("\"text\""), "text");
        assert_eq!(gvariant("true"), "true");
        assert_eq!(gvariant("'a b'"), "a b");
    }

    #[test]
    fn test_delays() {
        assert!(is_idle_delay_ok("900"));
        assert!(!is_idle_delay_ok("0"));
        assert!(!is_idle_delay_ok("901"));
        assert!(is_lock_delay_ok("0"));
        assert!(!is_lock_delay_ok("6"));
    }

    #[test]
    fn test_gdm_bool() {
        let cfg = "[daemon]\nAutomaticLoginEnable=False\n[xdmcp]\nEnable=true\n";
        assert_eq!(
            gdm_bool(cfg, "daemon", "AutomaticLoginEnable").as_deref(),
            Some("no")
        );
        assert_eq!(gdm_bool(cfg, "xdmcp", "Enable").as_deref(), Some("yes"));
        assert_eq!(gdm_bool(cfg, "daemon", "Enable"), None);
    }
}
