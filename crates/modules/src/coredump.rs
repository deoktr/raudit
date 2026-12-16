//! systemd-coredump configuration.
//!
//! Reads `coredump.conf` and its `coredump.conf.d` drop-ins, keeping the
//! `[Coredump]` section.

use raudit_core::Ctx;
use raudit_core::check;
use raudit_core::check::State;
use std::path::PathBuf;

use crate::utils;
use crate::utils::SystemdConf;

const LIMITS_CONF_PATH: &str = "/etc/security/limits.conf";
const LIMITS_D_PATH: &str = "/etc/security/limits.d";

static COREDUMP_CONFIG: State<SystemdConf> = State::new("systemd-coredump configuration");

/// Skip when systemd-coredump is not installed.
pub fn skip_no_coredump(ctx: &Ctx) -> bool {
    ![
        "/usr/lib/systemd/systemd-coredump",
        "/lib/systemd/systemd-coredump",
    ]
    .iter()
    .any(|p| ctx.metadata(p).is_ok())
}

/// Init the systemd-coredump configuration.
pub fn init_coredump_config(ctx: &Ctx) {
    COREDUMP_CONFIG.init(ctx, || {
        utils::read_systemd_conf(ctx, "coredump.conf", "Coredump")
    });
}

/// Check that core dumps are not stored: `Storage=none` (default
/// `external`).
pub fn check_storage_none(ctx: &Ctx) -> check::CheckReturn {
    COREDUMP_CONFIG.with(ctx, |config| {
        match config.get("Storage").filter(|v| !v.is_empty()) {
            Some(value) => utils::pass_or_fail(value == "none", || format!("`Storage={}`", value)),
            None => utils::pass_or_fail(false, || {
                "`Storage` is not set, core dumps are stored in `/var/lib/systemd/coredump`"
                    .to_string()
            }),
        }
    })
}

/// Check that core dumps are not processed: `ProcessSizeMax=0` (default
/// 1G or 32G).
pub fn check_process_size_max(ctx: &Ctx) -> check::CheckReturn {
    COREDUMP_CONFIG.with(ctx, |config| {
        match config.get("ProcessSizeMax").filter(|v| !v.is_empty()) {
            Some(value) => {
                utils::pass_or_fail(value == "0", || format!("`ProcessSizeMax={}`", value))
            }
            None => utils::pass_or_fail(false, || "`ProcessSizeMax` is not set".to_string()),
        }
    })
}

/// Value of the last hard `core` limit of the `*` domain in a `limits.conf`
/// content: `<domain> <type> <item> <value>` lines, type `hard` or `-` (both).
fn parse_core_hard_limit(content: &str) -> Option<String> {
    content
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            match fields.as_slice() {
                ["*", "hard" | "-", "core", value] => Some(value.to_string()),
                _ => None,
            }
        })
        .next_back()
}

/// Check that core dumps are disabled for every user by `pam_limits`: a
/// `* hard core 0` line in `/etc/security/limits.conf` or a
/// `limits.d/*.conf` file, the files read in that order, the last value
/// winning.
pub fn check_core_hard_limit(ctx: &Ctx) -> check::CheckReturn {
    let mut files = vec![PathBuf::from(LIMITS_CONF_PATH)];
    let mut drop_ins: Vec<PathBuf> = ctx
        .read_dir(LIMITS_D_PATH)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
                .collect()
        })
        .unwrap_or_default();
    drop_ins.sort();
    files.extend(drop_ins);

    let last = files
        .iter()
        .filter_map(|path| {
            let content = ctx.read_to_string(path).ok()?;
            parse_core_hard_limit(&content).map(|value| (path.display().to_string(), value))
        })
        .next_back();
    match last {
        Some((path, value)) => utils::pass_or_fail(value == "0", || {
            format!("`{}`: `* hard core {}`", path, value)
        }),
        None => utils::pass_or_fail(false, || "no `* hard core` limit set".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_core_hard_limit() {
        assert_eq!(parse_core_hard_limit("# * hard core 0\n"), None);
        assert_eq!(parse_core_hard_limit("* soft core 0\n"), None);
        assert_eq!(
            parse_core_hard_limit("*  hard  core  0\n* - core unlimited # later\n"),
            Some("unlimited".to_string())
        );
        assert_eq!(parse_core_hard_limit("@users hard core 0\n"), None);
    }
}
