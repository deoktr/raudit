//! AppArmor.
//!
//! The loaded profiles and their mode are read from
//! `/sys/kernel/security/apparmor/profiles` (securityfs, root only), the
//! confinement of the processes from `/proc/<pid>/attr`.

use raudit_core::Ctx;
use std::path::Path;

use raudit_core::Rooted;
use raudit_core::check;
use raudit_core::check::State;

use crate::ps;
use crate::utils;

const PROFILES_PATH: &str = "/sys/kernel/security/apparmor/profiles";

/// `apparmor_parser`, from the `apparmor` package.
const PARSER_PATHS: &[&str] = &[
    "/usr/sbin/apparmor_parser",
    "/sbin/apparmor_parser",
    "/usr/bin/apparmor_parser",
];

/// `aa-enforce`, from the `apparmor-utils` package.
const UTILS_PATHS: &[&str] = &[
    "/usr/sbin/aa-enforce",
    "/sbin/aa-enforce",
    "/usr/bin/aa-enforce",
];

/// Loaded profiles: name and mode.
static PROFILES: State<Vec<(String, String)>> = State::new("AppArmor profiles");

/// Skip when AppArmor LSM is not present in the running kernel.
pub fn skip_no_apparmor(ctx: &Ctx) -> bool {
    !Path::new("/sys/module/apparmor").rooted(ctx).exists()
}

/// Ensure AppArmor is enabled.
pub fn apparmor_enabled(ctx: &Ctx) -> check::CheckReturn {
    match ctx.read_to_string("/sys/module/apparmor/parameters/enabled") {
        Ok(content) => {
            if content == "Y\n" {
                (check::CheckState::Pass, None)
            } else {
                (check::CheckState::Fail, None)
            }
        }
        Err(err) => (check::CheckState::Warning, Some(err.to_string())),
    }
}

/// Check that the `apparmor` and `apparmor-utils` packages are installed.
pub fn check_installed(ctx: &Ctx) -> check::CheckReturn {
    let mut missing = Vec::new();
    if utils::first_existing(ctx, PARSER_PATHS).is_none() {
        missing.push("`apparmor` (no `apparmor_parser`)");
    }
    if utils::first_existing(ctx, UTILS_PATHS).is_none() {
        missing.push("`apparmor-utils` (no `aa-enforce`)");
    }
    utils::pass_or_fail(missing.is_empty(), || {
        format!("not installed: {}", missing.join(", "))
    })
}

/// Profiles of the securityfs `profiles` file, one `name (mode)` per line.
pub fn parse_profiles(content: &str) -> Vec<(String, String)> {
    content
        .lines()
        .filter_map(|l| {
            let (name, mode) = l.trim().rsplit_once(" (")?;
            Some((name.to_string(), mode.strip_suffix(')')?.to_string()))
        })
        .collect()
}

/// Init the loaded profiles.
pub fn init_profiles(ctx: &Ctx) {
    PROFILES.init(ctx, || {
        ctx.read_to_string(PROFILES_PATH)
            .map(|c| parse_profiles(&c))
            .map_err(|err| format!("failed to read `{}`: {}", PROFILES_PATH, err))
    });
}

/// Loaded profiles whose mode is not in `allowed`. Profiles in `unconfined`
/// mode are ignored: they are declared `flags=(unconfined)` on purpose, to
/// grant a permission (user namespaces on Ubuntu) without confining.
pub fn profiles_not_in(profiles: &[(String, String)], allowed: &[&str]) -> Vec<String> {
    profiles
        .iter()
        .filter(|(_, mode)| mode != "unconfined" && !allowed.contains(&mode.as_str()))
        .map(|(name, mode)| format!("`{}` ({})", name, mode))
        .collect()
}

/// Check that profiles are loaded and all in one of the `allowed` modes.
pub fn check_profiles_mode(ctx: &Ctx, allowed: &[&str]) -> check::CheckReturn {
    PROFILES.with(ctx, |profiles| {
        if profiles.is_empty() {
            return (
                check::CheckState::Fail,
                Some("no profile loaded".to_string()),
            );
        }
        let bad = profiles_not_in(profiles, allowed);
        utils::pass_or_fail(bad.is_empty(), || {
            format!("{} profile(s): {}", bad.len(), bad.join(", "))
        })
    })
}

/// AppArmor label of a process, `unconfined` or `<profile> (<mode>)`.
fn process_label(ctx: &Ctx, pid: &str) -> Option<String> {
    ["attr/apparmor/current", "attr/current"]
        .iter()
        .find_map(|f| ctx.read_to_string(format!("/proc/{}/{}", pid, f)).ok())
        .map(|l| l.trim_end_matches(['\n', '\0']).to_string())
}

/// Check that no process runs unconfined while a profile is loaded for its
/// executable, the `aa-status` "unconfined but have a profile defined".
pub fn check_no_unconfined_with_profile(ctx: &Ctx) -> check::CheckReturn {
    PROFILES.with(ctx, |profiles| {
        let pids = match ps::pids(ctx) {
            Ok(pids) => pids,
            Err(err) => return (check::CheckState::Warning, Some(err)),
        };
        let found: Vec<String> = pids
            .iter()
            .filter(|pid| process_label(ctx, pid).as_deref() == Some("unconfined"))
            .filter_map(|pid| {
                let exe = ctx.read_link(format!("/proc/{}/exe", pid)).ok()?;
                let exe = exe.to_string_lossy();
                profiles
                    .iter()
                    .any(|(name, _)| *name == exe)
                    .then(|| format!("pid {} `{}`", pid, exe))
            })
            .collect();
        utils::pass_or_fail(found.is_empty(), || found.join(", "))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_profiles() {
        let p = parse_profiles(
            "/usr/sbin/cupsd (enforce)\nnvidia_modprobe//kmod (complain)\nfirefox (unconfined)\n",
        );
        assert_eq!(
            p,
            vec![
                ("/usr/sbin/cupsd".to_string(), "enforce".to_string()),
                ("nvidia_modprobe//kmod".to_string(), "complain".to_string()),
                ("firefox".to_string(), "unconfined".to_string()),
            ]
        );
        assert_eq!(
            profiles_not_in(&p, &["enforce", "complain"]),
            Vec::<String>::new()
        );
        assert_eq!(
            profiles_not_in(&p, &["enforce"]),
            vec!["`nvidia_modprobe//kmod` (complain)".to_string()]
        );
    }
}
