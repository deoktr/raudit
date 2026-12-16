use raudit_core::Ctx;
use std::path::Path;
use std::process::{self, Stdio};

use raudit_core::Rooted;
use raudit_core::check::{self, State};
use raudit_core::{log_debug, log_trace};

use crate::utils;

const CMDLINE_PATH: &str = "/proc/cmdline";
const OSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

static KERNEL_PARAMS: State<KernelParams> = State::new("kernel params");
static KERNEL_VERSION: State<KernelVersion> = State::new("kernel version");

/// Kernel params from `/proc/cmdline`.
type KernelParams = Vec<String>;

type KernelVersion = (u32, u32, u32);

/// Parse content of `/proc/cmdline`.
///
/// Arguments are split like the kernel does in `next_arg()`: whitespace outside
/// double quotes separates arguments, double quotes protect spaces and are
/// stripped from the result.
fn parse_kernel_params(cmdline: &str) -> KernelParams {
    let mut params = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut started = false;

    for c in cmdline.chars() {
        match c {
            '"' => {
                in_quote = !in_quote;
                started = true;
            }
            c if c.is_ascii_whitespace() && !in_quote => {
                if started {
                    params.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }

    if started {
        params.push(current);
    }

    params
}

/// Get kernel params by reading from `/proc/cmdline`.
fn get_kernel_params(ctx: &Ctx) -> Result<KernelParams, String> {
    let content = ctx
        .read_to_string(CMDLINE_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", CMDLINE_PATH, err))?;
    Ok(parse_kernel_params(&content))
}

/// Init kernel params by reading from `/proc/cmdline`.
pub fn init_kernel_params(ctx: &Ctx) {
    KERNEL_PARAMS.init(ctx, || get_kernel_params(ctx))
}

/// Get kernel params presence from a collected configuration.
pub fn check_kernel_params(ctx: &Ctx, variable: &str) -> check::CheckReturn {
    KERNEL_PARAMS.with(ctx, |kparams| {
        if kparams.contains(&variable.to_string()) {
            (check::CheckState::Pass, None)
        } else {
            (check::CheckState::Fail, Some("param absent".to_string()))
        }
    })
}

/// Get kernel params absence from a collected configuration.
pub fn check_kernel_params_absent(ctx: &Ctx, variable: &str) -> check::CheckReturn {
    KERNEL_PARAMS.with(ctx, |kparams| match find_kernel_param(kparams, variable) {
        None => (check::CheckState::Pass, None),
        Some(param) => (
            check::CheckState::Fail,
            Some(format!("`{}` present", param)),
        ),
    })
}

/// Find the argument matching `variable`, either the bare name or `name=value`.
fn find_kernel_param<'a>(kparams: &'a KernelParams, variable: &str) -> Option<&'a String> {
    kparams.iter().find(|param| {
        param.as_str() == variable
            || param
                .strip_prefix(variable)
                .is_some_and(|rest| rest.starts_with('='))
    })
}

/// Value carried by a kernel param, empty when it is a bare flag.
fn kernel_param_value(param: &str) -> &str {
    param.split_once('=').map(|(_, value)| value).unwrap_or("")
}

/// Ensure a kernel param is present with one of the accepted values.
///
/// For parameters where several values are hardened enough.
pub fn check_kernel_params_value_in(
    ctx: &Ctx,
    variable: &str,
    allowed: &[&str],
) -> check::CheckReturn {
    KERNEL_PARAMS.with(ctx, |kparams| match find_kernel_param(kparams, variable) {
        None => (check::CheckState::Fail, Some("param absent".to_string())),
        Some(param) if allowed.contains(&kernel_param_value(param)) => {
            (check::CheckState::Pass, None)
        }
        Some(param) => (
            check::CheckState::Fail,
            Some(format!(
                "`{param}` is not one of {}",
                allowed
                    .iter()
                    .map(|value| format!("`{variable}={value}`"))
                    .collect::<Vec<String>>()
                    .join(", ")
            )),
        ),
    })
}

/// Ensure a numeric kernel param is present with a value of at least `min`,
/// the last occurrence winning like the kernel parses them.
pub fn check_kernel_params_value_min(ctx: &Ctx, variable: &str, min: u64) -> check::CheckReturn {
    KERNEL_PARAMS.with(ctx, |kparams| {
        let param = kparams.iter().rev().find(|param| {
            param
                .strip_prefix(variable)
                .is_some_and(|rest| rest.starts_with('='))
        });
        match param {
            None => (check::CheckState::Fail, Some("param absent".to_string())),
            Some(param) => match kernel_param_value(param).parse::<u64>() {
                Ok(value) if value >= min => (check::CheckState::Pass, Some(format!("`{param}`"))),
                Ok(_) => (
                    check::CheckState::Fail,
                    Some(format!("`{param}`, expected at least {min}")),
                ),
                Err(err) => (
                    check::CheckState::Warning,
                    Some(format!("`{param}`: {err}")),
                ),
            },
        }
    })
}

/// Ensure a kernel param does not carry one of the values disabling a feature.
pub fn check_kernel_params_value_absent(
    ctx: &Ctx,
    variable: &str,
    forbidden: &[&str],
) -> check::CheckReturn {
    KERNEL_PARAMS.with(ctx, |kparams| match find_kernel_param(kparams, variable) {
        None => (check::CheckState::Pass, None),
        Some(param) if forbidden.contains(&kernel_param_value(param)) => (
            check::CheckState::Fail,
            Some(format!("param present as `{param}`")),
        ),
        Some(_) => (check::CheckState::Pass, None),
    })
}

/// Parse a kernel version string like "6.8.0-45-generic" into (major, minor,
/// patch).
fn parse_kernel_version(version: &str) -> Option<KernelVersion> {
    let numeric_part: String = version
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = numeric_part.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

/// Init kernel version by reading `/proc/sys/kernel/osrelease`.
fn get_kernel_version(ctx: &Ctx) -> Result<KernelVersion, String> {
    let content = ctx
        .read_to_string(OSRELEASE_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", OSRELEASE_PATH, err))?;
    match parse_kernel_version(content.trim()) {
        Some(v) => {
            log_trace!("found kernel version: {}.{}.{}", v.0, v.1, v.2);
            Ok(v)
        }
        None => Err(format!(
            "failed to parse kernel version from {}: `{}`",
            OSRELEASE_PATH,
            content.trim()
        )),
    }
}

/// Init kernel version by reading `/proc/sys/kernel/osrelease`.
pub fn init_kernel_version(ctx: &Ctx) {
    KERNEL_VERSION.init(ctx, || get_kernel_version(ctx));
}

/// Version of the running kernel, as `(major, minor, patch)`.
///
/// Collected on first use, so other modules can compare the running kernel with
/// the release that introduced or removed a feature without declaring a
/// dependency on [init_kernel_version].
pub fn kernel_version(ctx: &Ctx) -> Result<KernelVersion, String> {
    init_kernel_version(ctx);
    KERNEL_VERSION.try_get(ctx).copied()
}

/// Apply `skip` to the version of the running kernel.
fn skip_on_kernel_version(ctx: &Ctx, skip: impl FnOnce(KernelVersion) -> bool) -> bool {
    match kernel_version(ctx) {
        Ok(version) => skip(version),
        Err(err) => {
            log_debug!("kernel version not available, keeping the check: {err}");
            false
        }
    }
}

/// Skip a check when the running kernel is older than `version`.
pub fn skip_kernel_before(ctx: &Ctx, version: KernelVersion) -> bool {
    skip_on_kernel_version(ctx, |running| running < version)
}

/// Skip a check when the running kernel is `version` or newer.
pub fn skip_kernel_since(ctx: &Ctx, version: (u32, u32, u32)) -> bool {
    skip_on_kernel_version(ctx, |running| running >= version)
}

/// Interpret the result of `needs-restarting -r`: exit status 0 when no reboot
/// is required, 1 when one is. Any other result (ex: `dnf` without the
/// needs-restarting plugin, also status 1) is a warning.
fn parse_needs_restarting(code: Option<i32>, stdout: &str, stderr: &str) -> check::CheckReturn {
    let reboot_line = stdout
        .lines()
        .find(|line| line.contains("Reboot is required"));
    match (code, reboot_line) {
        (Some(0), _) => (check::CheckState::Pass, None),
        (Some(1), Some(line)) => (check::CheckState::Fail, Some(line.trim().to_string())),
        _ => {
            let stderr = stderr.trim();
            let detail = if stderr.is_empty() {
                stdout.trim()
            } else {
                stderr
            };
            (
                check::CheckState::Warning,
                Some(format!("`needs-restarting -r` failed: {}", detail)),
            )
        }
    }
}

/// Ask dnf/yum whether a reboot is required with `needs-restarting -r` (RHEL,
/// Fedora, ...), `None` when the tool is not installed.
fn needs_restarting(ctx: &Ctx) -> Option<check::CheckReturn> {
    if !ctx.is_live() {
        return None;
    }
    let mut cmd = if utils::which(ctx, "needs-restarting").is_some() {
        process::Command::new("needs-restarting")
    } else if utils::which(ctx, "dnf").is_some() {
        let mut cmd = process::Command::new("dnf");
        cmd.arg("needs-restarting");
        cmd
    } else {
        return None;
    };
    cmd.arg("-r").stdin(Stdio::null());

    Some(match cmd.output() {
        Ok(output) => parse_needs_restarting(
            output.status.code(),
            &String::from_utf8_lossy(&output.stdout),
            &String::from_utf8_lossy(&output.stderr),
        ),
        Err(err) => (
            check::CheckState::Warning,
            Some(format!("failed to run `needs-restarting -r`: {}", err)),
        ),
    })
}

/// Check if system needs a reboot.
///
/// Debian and Ubuntu write `/var/run/reboot-required`, RHEL and Fedora are
/// asked with `needs-restarting -r`.
pub fn check_reboot_required(ctx: &Ctx) -> check::CheckReturn {
    if Path::new("/var/run/reboot-required.pkgs")
        .rooted(ctx)
        .exists()
        || Path::new("/var/run/reboot-required").rooted(ctx).exists()
        || Path::new("/var/run/needs_restarting").rooted(ctx).exists()
    {
        return (check::CheckState::Fail, None);
    }

    needs_restarting(ctx).unwrap_or((check::CheckState::Pass, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_needs_restarting() {
        let no_reboot = "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n";
        assert_eq!(
            parse_needs_restarting(Some(0), no_reboot, ""),
            (check::CheckState::Pass, None)
        );

        let reboot = "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n";
        assert_eq!(
            parse_needs_restarting(Some(1), reboot, ""),
            (
                check::CheckState::Fail,
                Some("Reboot is required to fully utilize these updates.".to_string())
            )
        );

        // dnf without the needs-restarting plugin
        let (state, message) =
            parse_needs_restarting(Some(1), "", "No such command: needs-restarting.\n");
        assert_eq!(state, check::CheckState::Warning);
        assert_eq!(
            message.unwrap(),
            "`needs-restarting -r` failed: No such command: needs-restarting."
        );
    }

    #[test]
    fn test_parse_kernel_version() {
        assert_eq!(
            parse_kernel_version("7.1.9-hardened1-1-hardened"),
            Some((7, 1, 9))
        );
        assert_eq!(parse_kernel_version("6.8.0-45-generic"), Some((6, 8, 0)));
        assert_eq!(parse_kernel_version("5.15.0-134-generic"), Some((5, 15, 0)));
        assert_eq!(parse_kernel_version("4.14.0"), Some((4, 14, 0)));
        assert_eq!(parse_kernel_version("6.19.12"), Some((6, 19, 12)));
        assert_eq!(
            parse_kernel_version("3.10.0-1160.el7.x86_64"),
            Some((3, 10, 0))
        );
        assert_eq!(parse_kernel_version("6.1"), Some((6, 1, 0)));
        assert_eq!(parse_kernel_version(""), None);
        assert_eq!(parse_kernel_version("abc"), None);
    }

    #[test]
    fn test_parse_kernel_params() {
        assert_eq!(
            parse_kernel_params("BOOT_IMAGE=/vmlinuz ro quiet\n"),
            ["BOOT_IMAGE=/vmlinuz", "ro", "quiet"]
        );
        assert_eq!(
            parse_kernel_params(r#"mod.opt="a b c" pti=on"#),
            ["mod.opt=a b c", "pti=on"]
        );
        assert_eq!(parse_kernel_params("  a=1   \t b=2  \n"), ["a=1", "b=2"]);
        assert!(parse_kernel_params("").is_empty());
        assert!(parse_kernel_params("   \n").is_empty());
        assert_eq!(parse_kernel_params(r#""foo bar" baz"#), ["foo bar", "baz"]);
        // backslash are literals
        assert_eq!(parse_kernel_params(r#"a=b\ c"#), [r"a=b\", "c"]);
        assert_eq!(parse_kernel_params(r#"a="b c"#), ["a=b c"]);
    }

    #[test]
    fn test_find_kernel_param() {
        let params = parse_kernel_params("quiet slab_nomerge slab_merge=1 slub_debug=FZ");

        // matched by name, whatever the value carried by the argument
        assert_eq!(
            find_kernel_param(&params, "slab_merge").unwrap(),
            "slab_merge=1"
        );
        assert_eq!(
            find_kernel_param(&params, "slub_debug").unwrap(),
            "slub_debug=FZ"
        );
        assert_eq!(
            find_kernel_param(&params, "slab_nomerge").unwrap(),
            "slab_nomerge"
        );
        assert_eq!(find_kernel_param(&params, "quiet").unwrap(), "quiet");

        // a prefix of a name is not a name, and `slab_nomerge` is not `slab_merge`
        assert!(find_kernel_param(&params, "slub_merge").is_none());
        assert!(find_kernel_param(&params, "slab").is_none());
        assert!(find_kernel_param(&params, "slub_debug=FZP").is_none());
    }

    #[test]
    fn test_kernel_param_value() {
        assert_eq!(
            kernel_param_value("lockdown=confidentiality"),
            "confidentiality"
        );
        assert_eq!(kernel_param_value("mod.opt=a b c"), "a b c");
        assert_eq!(kernel_param_value("nokaslr"), "");
        assert_eq!(kernel_param_value("rodata="), "");
    }
}
