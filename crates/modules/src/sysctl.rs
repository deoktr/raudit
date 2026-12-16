use raudit_core::Ctx;
use std::collections::HashMap;
use std::path::Path;

use raudit_core::Rooted;
use raudit_core::check::{self, State};

static SYSCTL_CONFIG: State<SysctlConfig> = State::new("sysctl configuration");

/// Kernel params configuration from `/proc/sys`, keyed like `sysctl -a`.
type SysctlConfig = HashMap<String, String>;

/// Read the sysctl keys from the `proc/sys` tree under `dir`, the way
/// `sysctl -a` does: `kernel/kptr_restrict` becomes `kernel.kptr_restrict`.
///
/// Faster than running `sysctl -a`, and works with `--root` too.
fn read_proc_sys(dir: &Path) -> SysctlConfig {
    fn walk(base: &Path, dir: &Path, config: &mut SysctlConfig) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                walk(base, &path, config);
            } else if let Ok(value) = std::fs::read_to_string(&path)
                && let Ok(rel) = path.strip_prefix(base)
            {
                let key = rel.to_string_lossy().replace('/', ".");
                // multi-value keys are tab-separated in /proc, like sysctl
                config.insert(key, value.trim_end_matches('\n').to_string());
            }
        }
    }
    let mut config = SysctlConfig::new();
    walk(dir, dir, &mut config);
    config
}

/// Get sysctl configuration from the `/proc/sys` tree of the audited root.
fn get_sysctl_config(ctx: &Ctx) -> Result<SysctlConfig, String> {
    let dir = ctx.resolve("/proc/sys");
    let config = read_proc_sys(&dir);
    if config.is_empty() {
        return Err(format!("no sysctl key under `{}`", dir.display()));
    }
    Ok(config)
}

/// Init sysctl configuration from `/proc/sys`.
pub fn init_sysctl_config(ctx: &Ctx) {
    SYSCTL_CONFIG.init(ctx, || get_sysctl_config(ctx));
}

pub trait SysctlValue {
    fn check_sysctl(&self, ctx: &Ctx, key: &str) -> check::CheckReturn;
}

impl SysctlValue for &str {
    /// Get sysctl value from a collected configuration and compare it to &str.
    fn check_sysctl(&self, ctx: &Ctx, key: &str) -> check::CheckReturn {
        SYSCTL_CONFIG.with(ctx, |config| match config.get(key) {
            Some(value) if value == self => (check::CheckState::Pass, None),
            Some(value) => (
                check::CheckState::Fail,
                Some(format!("`{}` != `{}`", value, self)),
            ),
            None => (
                check::CheckState::Warning,
                Some(format!("missing key `{}`", key)),
            ),
        })
    }
}

impl SysctlValue for i32 {
    /// Get sysctl value from a collected configuration and compare it to i32.
    fn check_sysctl(&self, ctx: &Ctx, key: &str) -> check::CheckReturn {
        SYSCTL_CONFIG.with(ctx, |config| match config.get(key) {
            Some(value) => match value.parse::<i32>() {
                Ok(val) if val == *self => (check::CheckState::Pass, None),
                Ok(val) => (
                    check::CheckState::Fail,
                    Some(format!("{} != {}", val, self)),
                ),
                Err(err) => (
                    check::CheckState::Warning,
                    Some(format!("failed to convert `{}` to i32: {}", value, err)),
                ),
            },
            None => (
                check::CheckState::Warning,
                Some(format!("missing key `{}`", key)),
            ),
        })
    }
}

pub fn check_sysctl<T: SysctlValue>(ctx: &Ctx, key: &str, value: T) -> check::CheckReturn {
    value.check_sysctl(ctx, key)
}

/// Like [`check_sysctl`], but a missing key passes with `reason`: for keys whose
/// absence removes the risk (the feature is not built into the kernel) instead
/// of the protection.
pub fn check_sysctl_or_absent<T: SysctlValue>(
    ctx: &Ctx,
    key: &str,
    value: T,
    reason: &str,
) -> check::CheckReturn {
    SYSCTL_CONFIG.with(ctx, |config| match config.contains_key(key) {
        true => value.check_sysctl(ctx, key),
        false => (check::CheckState::Pass, Some(reason.to_string())),
    })
}

/// Run `check` for a key the kernel only provides since `since`. A missing key
/// on an older kernel fails with `reason` (the protection does not exist on the
/// running kernel), instead of the generic `missing key` warning.
pub fn check_sysctl_since(
    ctx: &Ctx,
    key: &str,
    since: (u32, u32, u32),
    reason: &str,
    check: impl FnOnce() -> check::CheckReturn,
) -> check::CheckReturn {
    let missing = SYSCTL_CONFIG
        .try_get(ctx)
        .is_ok_and(|config| !config.contains_key(key));
    if missing
        && let Ok(running) = crate::kernel::kernel_version(ctx)
        && running < since
    {
        return (
            check::CheckState::Fail,
            Some(format!(
                "missing key `{}`, requires kernel >= {}.{} (running {}.{}.{}): {}",
                key, since.0, since.1, running.0, running.1, running.2, reason
            )),
        );
    }
    check()
}

/// Skip a check when the running kernel does not provide the sysctl `key`
/// (ex: a knob that only comes from a distribution kernel patch), detected by
/// its file under `/proc/sys`.
pub fn skip_no_key(ctx: &Ctx, key: &str) -> bool {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    !Path::new(&path).rooted(ctx).exists()
}

pub fn get_sysctl_i32_value(ctx: &Ctx, key: &str) -> Result<i32, String> {
    let config = SYSCTL_CONFIG.try_get(ctx)?;

    match config.get(key) {
        Some(value) => match value.parse::<i32>() {
            Ok(val) => Ok(val),
            Err(err) => Err(err.to_string()),
        },
        None => Err(format!("missing key `{}`", key)),
    }
}

pub fn get_sysctl_str_value(ctx: &Ctx, key: &str) -> Result<String, String> {
    let config = SYSCTL_CONFIG.try_get(ctx)?;

    match config.get(key) {
        Some(value) => Ok(value.clone()),
        None => Err(format!("missing key `{}`", key)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_proc_sys() {
        let dir = std::env::temp_dir().join(format!("raudit-proc-sys-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("kernel")).unwrap();
        std::fs::create_dir_all(dir.join("net/ipv4/conf/all")).unwrap();
        std::fs::write(dir.join("kernel/kptr_restrict"), "2\n").unwrap();
        std::fs::write(dir.join("net/ipv4/conf/all/rp_filter"), "1\n").unwrap();
        let config = read_proc_sys(&dir);
        assert_eq!(config["kernel.kptr_restrict"], "2");
        assert_eq!(config["net.ipv4.conf.all.rp_filter"], "1");
        assert_eq!(config.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
