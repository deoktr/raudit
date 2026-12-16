//! SELinux configuration.
//!
//! Reads `/etc/selinux/config` and the kernel command line of the boot
//! entries: `GRUB_CMDLINE_LINUX*` in `/etc/default/grub` and the
//! `options` of the Boot Loader Specification entries in
//! `/boot/loader/entries`, the process contexts from `/proc/<pid>/attr`,
//! and the installed packages from the files they ship.

use raudit_core::Ctx;
use std::collections::HashMap;

use raudit_core::check;
use raudit_core::check::State;

use crate::ps;
use crate::utils;

const CONFIG: &str = "/etc/selinux/config";
const DEFAULT_GRUB: &str = "/etc/default/grub";
const BLS_DIR: &str = "/boot/loader/entries";

static SELINUX_CONFIG: State<HashMap<String, String>> = State::new("SELinux configuration");

/// Skip when SELinux is not installed.
pub fn skip_no_selinux(ctx: &Ctx) -> bool {
    ctx.metadata(CONFIG).is_err()
}

/// `KEY=value` lines, quotes removed.
pub fn parse_shell_vars(content: &str) -> HashMap<String, String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            (
                k.trim().to_string(),
                v.trim().trim_matches(['"', '\'']).to_string(),
            )
        })
        .collect()
}

/// Init the SELinux configuration.
pub fn init_selinux_config(ctx: &Ctx) {
    SELINUX_CONFIG.init(ctx, || {
        ctx.read_to_string(CONFIG)
            .map(|c| parse_shell_vars(&c))
            .map_err(|err| format!("failed to read `{}`: {}", CONFIG, err))
    });
}

/// Check that SELinux is enforcing at boot.
pub fn check_enforcing(ctx: &Ctx) -> check::CheckReturn {
    SELINUX_CONFIG.with(ctx, |config| match config.get("SELINUX") {
        Some(v) => utils::pass_or_fail(v == "enforcing", || format!("`SELINUX={}`", v)),
        None => utils::pass_or_fail(false, || format!("`SELINUX` is not set in `{}`", CONFIG)),
    })
}

/// Check that a confining policy (`targeted` or `mls`) is used.
pub fn check_policy_type(ctx: &Ctx) -> check::CheckReturn {
    SELINUX_CONFIG.with(ctx, |config| match config.get("SELINUXTYPE") {
        Some(v) => utils::pass_or_fail(v == "targeted" || v == "mls", || {
            format!("`SELINUXTYPE={}`", v)
        }),
        None => utils::pass_or_fail(false, || {
            format!("`SELINUXTYPE` is not set in `{}`", CONFIG)
        }),
    })
}

/// Kernel parameters disabling SELinux or its enforcement.
pub fn disabling_params(cmdline: &str) -> Vec<&str> {
    cmdline
        .split_whitespace()
        .filter(|p| matches!(*p, "selinux=0" | "enforcing=0"))
        .collect()
}

/// Kernel command lines of the boot configuration, with their source.
fn boot_cmdlines(ctx: &Ctx) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    if let Ok(content) = ctx.read_to_string(DEFAULT_GRUB) {
        for (k, v) in parse_shell_vars(&content) {
            if k.starts_with("GRUB_CMDLINE_LINUX") {
                lines.push((format!("{} `{}`", DEFAULT_GRUB, k), v));
            }
        }
    }
    if let Ok(entries) = ctx.read_dir(BLS_DIR) {
        for path in entries.filter_map(Result::ok).map(|e| e.path()) {
            if let Ok(content) = ctx.read_to_string(&path) {
                for line in content.lines() {
                    if let Some(opts) = line.trim().strip_prefix("options") {
                        lines.push((path.display().to_string(), opts.to_string()));
                    }
                }
            }
        }
    }
    lines.sort();
    lines
}

/// Check that no boot entry disables SELinux on the kernel command line.
pub fn check_not_disabled_at_boot(ctx: &Ctx) -> check::CheckReturn {
    let found: Vec<String> = boot_cmdlines(ctx)
        .iter()
        .flat_map(|(src, line)| {
            disabling_params(line)
                .into_iter()
                .map(move |p| format!("`{}` in {}", p, src))
        })
        .collect();
    utils::pass_or_fail(found.is_empty(), || found.join(", "))
}

/// `setroubleshootd`, from the `setroubleshoot-server` package.
pub const SETROUBLESHOOT_PATHS: &[&str] = &["/usr/sbin/setroubleshootd", "/sbin/setroubleshootd"];

/// `mcstransd`, from the `mcstrans` package.
pub const MCSTRANS_PATHS: &[&str] = &["/usr/sbin/mcstransd", "/sbin/mcstransd"];

/// Check that a package is not installed: none of its `paths` exist.
pub fn check_not_installed(ctx: &Ctx, package: &str, paths: &[&str]) -> check::CheckReturn {
    match utils::first_existing(ctx, paths) {
        Some(path) => (
            check::CheckState::Fail,
            Some(format!("`{}` is installed (`{}`)", package, path)),
        ),
        None => (check::CheckState::Pass, None),
    }
}

/// Library folders holding `libselinux.so.1`: the fixed ones and the
/// Debian multiarch `*-linux-gnu*` ones.
fn libselinux_candidates(ctx: &Ctx) -> Vec<String> {
    let mut dirs: Vec<String> = ["/usr/lib64", "/lib64", "/usr/lib", "/lib"]
        .iter()
        .map(|d| d.to_string())
        .collect();
    for base in ["/usr/lib", "/lib"] {
        if let Ok(entries) = ctx.read_dir(base) {
            let mut multiarch: Vec<String> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.contains("-linux-gnu"))
                .map(|n| format!("{}/{}", base, n))
                .collect();
            multiarch.sort();
            dirs.extend(multiarch);
        }
    }
    dirs.into_iter()
        .map(|d| format!("{}/libselinux.so.1", d))
        .collect()
}

/// Check that `libselinux` is installed.
pub fn check_libselinux_installed(ctx: &Ctx) -> check::CheckReturn {
    let candidates = libselinux_candidates(ctx);
    let paths: Vec<&str> = candidates.iter().map(String::as_str).collect();
    utils::pass_or_fail(utils::first_existing(ctx, &paths).is_some(), || {
        "no `libselinux.so.1` found".to_string()
    })
}

/// SELinux type of a context `user:role:type:level`.
pub fn context_type(context: &str) -> Option<&str> {
    context.trim_end_matches(['\n', '\0']).split(':').nth(2)
}

/// Check that no process runs in the `unconfined_service_t` domain: a
/// service started from a binary without a policy module.
pub fn check_no_unconfined_services(ctx: &Ctx) -> check::CheckReturn {
    let pids = match ps::pids(ctx) {
        Ok(pids) => pids,
        Err(err) => return (check::CheckState::Warning, Some(err)),
    };
    let found: Vec<String> = pids
        .iter()
        .filter(|pid| {
            ctx.read_to_string(format!("/proc/{}/attr/current", pid))
                .is_ok_and(|c| context_type(&c) == Some("unconfined_service_t"))
        })
        .map(|pid| match ps::name(ctx, pid) {
            Some(name) => format!("pid {} `{}`", pid, name),
            None => format!("pid {}", pid),
        })
        .collect();
    utils::pass_or_fail(found.is_empty(), || {
        format!("unconfined_service_t: {}", found.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_context_type() {
        assert_eq!(
            context_type("system_u:system_r:unconfined_service_t:s0\0"),
            Some("unconfined_service_t")
        );
        assert_eq!(
            context_type("system_u:system_r:sshd_t:s0-s0:c0.c1023"),
            Some("sshd_t")
        );
        assert_eq!(context_type("kernel"), None);
    }

    #[test]
    fn test_parse_shell_vars() {
        let v =
            parse_shell_vars("# c\nSELINUX=enforcing\nGRUB_CMDLINE_LINUX=\"quiet selinux=0\"\n");
        assert_eq!(v.get("SELINUX").map(String::as_str), Some("enforcing"));
        assert_eq!(
            v.get("GRUB_CMDLINE_LINUX").map(String::as_str),
            Some("quiet selinux=0")
        );
    }

    #[test]
    fn test_disabling_params() {
        assert_eq!(
            disabling_params("ro quiet selinux=0 enforcing=0"),
            vec!["selinux=0", "enforcing=0"]
        );
        assert!(disabling_params("ro selinux=1 enforcing=1").is_empty());
    }
}
