use flate2::read::GzDecoder;

use std::borrow::Cow;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use raudit_core::check::State;
use raudit_core::rootfs;
use raudit_core::rootfs::Rooted;
use raudit_core::{check, log_debug, log_error};

const OSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";

/// Options the registered checks query, only those are kept when parsing the
/// build config, ~150 of its ~10k options. All of them are kept when empty.
static WANTED_OPTIONS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// Declare an option a check will query, call it when registering the check:
/// the build config is parsed once, at the first check that needs it, and
/// options nobody declared are dropped.
pub fn want(option: &'static str) {
    WANTED_OPTIONS.lock().unwrap().push(option);
}

static KERNEL_BUILD_CONFIG: State<KernelBuildConfig> = State::new("kernel build config");

/// Kernel build configuration, parsed from the first available source of
/// [get_kernel_build_config_paths].
///
/// Sorted by key for binary search: a few thousand entries are kept, a hash map
/// would double their footprint with its spare capacity.
#[derive(Default)]
struct KernelBuildConfig(Vec<(Box<str>, Cow<'static, str>)>);

impl KernelBuildConfig {
    fn get(&self, key: &str) -> Option<&Cow<'static, str>> {
        let wanted = WANTED_OPTIONS.lock().unwrap();
        if !wanted.is_empty() && !wanted.contains(&key) {
            log_error!(
                "kernel build option `{key}` queried but not declared with `kconfig::want`, it was not parsed"
            );
        }
        drop(wanted);

        self.0
            .binary_search_by(|(k, _)| (**k).cmp(key))
            .ok()
            .map(|idx| &self.0[idx].1)
    }

    #[cfg(test)]
    fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.len()
    }
}

/// Value of an option the build config lists as not set.
const NOT_SET: &str = "is not set";

/// Skip a check when the running kernel's build config is not available.
pub fn skip_no_kbuild_config() -> bool {
    match get_kernel_build_config_paths() {
        Ok(paths) => !paths.iter().any(|path| path.rooted().is_file()),
        Err(_) => true,
    }
}

/// Get the running kernel release from `/proc/sys/kernel/osrelease`.
fn get_kernel_release() -> Result<String, String> {
    let content = rootfs::read_to_string(OSRELEASE_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", OSRELEASE_PATH, err))?;
    Ok(content.trim().to_string())
}

/// Get the kernel build configuration sources, in order of preference:
///
/// - `/lib/modules/$(uname -r)/build/.config`
/// - `/boot/config-$(uname -r)`
/// - `/proc/config.gz` present if the kernel had `CONFIG_IKCONFIG_PROC=y`
///
/// [view_kernel_conf](https://docs.rockylinux.org/gemstones/core/view_kernel_conf/)
fn get_kernel_build_config_paths() -> Result<Vec<PathBuf>, String> {
    let kernel_version = get_kernel_release()?;

    Ok(vec![
        PathBuf::from("/lib/modules")
            .join(&kernel_version)
            .join("build/.config"),
        PathBuf::from(format!("/boot/config-{kernel_version}")),
        PathBuf::from("/proc/config.gz"),
    ])
}

/// Read and parse a kernel build configuration file, gunzipping it when
/// needed. The file is streamed, it is never held in memory as a whole.
fn read_kernel_build_config(path: &Path) -> Result<KernelBuildConfig, String> {
    let file =
        rootfs::open(path).map_err(|err| format!("failed to open {}: {}", path.display(), err))?;

    let mut wanted = WANTED_OPTIONS.lock().unwrap().clone();
    wanted.sort_unstable();
    wanted.dedup();
    let keep = |key: &str| wanted.is_empty() || wanted.binary_search(&key).is_ok();

    let config = if path.extension().is_some_and(|ext| ext == "gz") {
        parse_kernel_build_config(BufReader::new(GzDecoder::new(file)), keep)
    } else {
        parse_kernel_build_config(BufReader::new(file), keep)
    };

    config.map_err(|err| format!("failed to read `{}`: {}", path.display(), err))
}

/// Option value, the common ones are static to avoid an allocation per option.
fn option_value(value: &str) -> Cow<'static, str> {
    match value {
        "y" => Cow::Borrowed("y"),
        "m" => Cow::Borrowed("m"),
        NOT_SET => Cow::Borrowed(NOT_SET),
        _ => Cow::Owned(value.to_string()),
    }
}

/// Parse one line of a kernel build configuration file.
fn parse_kernel_build_config_line(line: &str) -> Option<(&str, &str)> {
    // comments are useful and gives information about what flags where not
    // set, ex: `# CONFIG_EARLY_PRINTK_USB_XDBC is not set`
    if let Some(rest) = line.strip_prefix("# ") {
        let key = rest.strip_suffix(" is not set")?;
        return key.starts_with("CONFIG_").then_some((key, NOT_SET));
    }
    if line.starts_with('#') {
        return None;
    }
    line.split_once('=')
        .map(|(key, value)| (key, value.trim_start()))
}

/// Parse a kernel build configuration file, line by line, keeping only the
/// options `keep` accepts.
fn parse_kernel_build_config(
    mut reader: impl BufRead,
    keep: impl Fn(&str) -> bool,
) -> io::Result<KernelBuildConfig> {
    let mut options: Vec<(Box<str>, Cow<'static, str>)> = Vec::new();
    let mut line = String::new();

    while reader.read_line(&mut line)? != 0 {
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if let Some((key, value)) = parse_kernel_build_config_line(trimmed)
            && keep(key)
        {
            options.push((key.into(), option_value(value)));
        }
        line.clear();
    }

    // the last occurrence of an option wins, as with the kernel's own parser
    options.reverse();
    options.sort_by(|(a, _), (b, _)| a.cmp(b));
    options.dedup_by(|(a, _), (b, _)| a == b);
    options.shrink_to_fit();
    Ok(KernelBuildConfig(options))
}

/// Get kernel build configuration from the first readable source of
/// [get_kernel_build_config_paths].
fn get_kernel_build_config() -> Result<KernelBuildConfig, String> {
    let mut errors: Vec<String> = Vec::new();

    for path in get_kernel_build_config_paths()? {
        match read_kernel_build_config(&path) {
            Ok(config) => {
                log_debug!("kernel build config read from {}", path.display());
                return Ok(config);
            }
            Err(err) => errors.push(err),
        }
    }

    Err(format!(
        "no kernel build config source available: {}",
        errors.join(", ")
    ))
}

/// Init kernel build configuration from the first readable source of
/// [get_kernel_build_config_paths].
///
/// [view_kernel_conf](https://docs.rockylinux.org/gemstones/core/view_kernel_conf/)
pub fn init_kernel_build_config() {
    KERNEL_BUILD_CONFIG.init(get_kernel_build_config);
}

/// Whether a kernel build option is enabled (`y` or `m`), `None` when the
/// build config is not available or does not carry the option.
pub fn option_enabled(param: &str) -> Option<bool> {
    let config = KERNEL_BUILD_CONFIG.try_get().ok()?;
    config.get(param).map(|val| val == "y" || val == "m")
}

/// Ensure kernel build parameter is set.
///
/// Missing define the behavior on missing parameter:
/// 0 = warning
/// 1 = pass
/// 2 = fail
fn option_is_set(param: &str, missing: u8) -> check::CheckReturn {
    KERNEL_BUILD_CONFIG.with(|config| match config.get(param) {
        Some(val) => {
            if val != "is not set" {
                (check::CheckState::Pass, None)
            } else {
                (check::CheckState::Fail, Some("param not set".to_string()))
            }
        }
        None => match missing {
            1 => (check::CheckState::Pass, None),
            2 => (
                check::CheckState::Fail,
                Some("param not present".to_string()),
            ),
            _ => (
                check::CheckState::Warning,
                Some("param not present".to_string()),
            ),
        },
    })
}

/// Ensure kernel build parameter is set.
pub fn check_option_is_set(param: &str) -> check::CheckReturn {
    option_is_set(param, 0)
}

/// Ensure kernel build parameter is set fail on missing.
pub fn check_option_is_set_not_missing(param: &str) -> check::CheckReturn {
    option_is_set(param, 2)
}

/// Ensure kernel parameter is not set.
///
/// Missing define the behavior on missing parameter:
/// 0 = warning
/// 1 = pass
/// 2 = fail
fn option_is_not_set(param: &str, missing: u8) -> check::CheckReturn {
    KERNEL_BUILD_CONFIG.with(|config| match config.get(param) {
        Some(val) => {
            if val == "is not set" {
                (check::CheckState::Pass, None)
            } else {
                (check::CheckState::Fail, Some("param set".to_string()))
            }
        }
        None => match missing {
            1 => (check::CheckState::Pass, None),
            2 => (
                check::CheckState::Fail,
                Some("param not present".to_string()),
            ),
            _ => (
                check::CheckState::Warning,
                Some("param not present".to_string()),
            ),
        },
    })
}

/// Ensure kernel parameter is not set.
pub fn check_option_is_not_set(param: &str) -> check::CheckReturn {
    option_is_not_set(param, 0)
}

/// Ensure kernel parameter is not set but can be missing.
pub fn check_option_is_not_set_or_missing(param: &str) -> check::CheckReturn {
    option_is_not_set(param, 1)
}

/// Ensure a kernel build option carries an exact value.
pub fn check_option_value(param: &str, expected: &str) -> check::CheckReturn {
    KERNEL_BUILD_CONFIG.with(|config| match config.get(param) {
        None => (
            check::CheckState::Warning,
            Some("param not present".to_string()),
        ),
        Some(val) if val == expected => (check::CheckState::Pass, None),
        Some(val) if val == "is not set" => {
            (check::CheckState::Fail, Some("param not set".to_string()))
        }
        Some(val) => (
            check::CheckState::Fail,
            Some(format!("{val} != {expected}")),
        ),
    })
}

/// Ensure a kernel build option value contains at least one of `needles`.
pub fn check_option_value_contains(param: &str, needles: &[&str]) -> check::CheckReturn {
    KERNEL_BUILD_CONFIG.with(|config| option_value_contains(config, param, needles))
}

/// Look for one of `needles` in the value of an option of the build config.
fn option_value_contains(
    config: &KernelBuildConfig,
    param: &str,
    needles: &[&str],
) -> check::CheckReturn {
    match config.get(param) {
        None => (
            check::CheckState::Warning,
            Some("param not present".to_string()),
        ),
        Some(val) if val == "is not set" => {
            (check::CheckState::Fail, Some("param not set".to_string()))
        }
        Some(val) if needles.iter().any(|needle| val.contains(needle)) => {
            (check::CheckState::Pass, None)
        }
        Some(val) => (
            check::CheckState::Fail,
            Some(format!("{val} contains none of {}", needles.join(", "))),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pam_rule() {
        let r = parse_kernel_build_config(
            "#
# x86 Debugging
#
CONFIG_EARLY_PRINTK_USB=y
CONFIG_X86_VERBOSE_BOOTUP=y
CONFIG_EARLY_PRINTK=y
CONFIG_EARLY_PRINTK_DBGP=y
# CONFIG_EARLY_PRINTK_USB_XDBC is not set
# CONFIG_EFI_PGT_DUMP is not set
# CONFIG_DEBUG_TLBFLUSH is not set
CONFIG_HAVE_MMIOTRACE_SUPPORT=y
# CONFIG_X86_DECODER_SELFTEST is not set
CONFIG_IO_DELAY_0X80=y
# CONFIG_IO_DELAY_0XED is not set
# CONFIG_IO_DELAY_UDELAY is not set
# CONFIG_IO_DELAY_NONE is not set
CONFIG_DEBUG_BOOT_PARAMS=y
# CONFIG_CPA_DEBUG is not set
CONFIG_DEBUG_ENTRY=y
# CONFIG_DEBUG_NMI_SELFTEST is not set
CONFIG_X86_DEBUG_FPU=y
CONFIG_PUNIT_ATOM_DEBUG=m
CONFIG_UNWINDER_ORC=y
# CONFIG_UNWINDER_FRAME_POINTER is not set
# end of x86 Debugging
"
            .as_bytes(),
            |_| true,
        )
        .unwrap();
        assert_eq!(r.len(), 21);
        assert!(r.contains_key("CONFIG_EARLY_PRINTK_USB"));
        assert_eq!(r.get("CONFIG_EARLY_PRINTK_USB").unwrap(), "y");
        assert!(r.contains_key("CONFIG_EARLY_PRINTK_USB_XDBC"));
        assert_eq!(r.get("CONFIG_EARLY_PRINTK_USB_XDBC").unwrap(), "is not set");
        assert!(r.contains_key("CONFIG_UNWINDER_ORC"));
        assert_eq!(r.get("CONFIG_UNWINDER_ORC").unwrap(), "y");
        assert!(r.contains_key("CONFIG_UNWINDER_FRAME_POINTER"));
        assert_eq!(
            r.get("CONFIG_UNWINDER_FRAME_POINTER").unwrap(),
            "is not set"
        );
    }

    #[test]
    fn test_parse_kernel_build_config_last_wins() {
        let r = parse_kernel_build_config(
            "CONFIG_B=y\n# CONFIG_A is not set\nCONFIG_C=\"x\"\nCONFIG_A=m\n".as_bytes(),
            |_| true,
        )
        .unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(r.get("CONFIG_A").unwrap(), "m");
        assert_eq!(r.get("CONFIG_B").unwrap(), "y");
        assert_eq!(r.get("CONFIG_C").unwrap(), "\"x\"");
        assert!(r.get("CONFIG_D").is_none());
    }

    #[test]
    fn test_parse_kernel_build_config_keep() {
        let r = parse_kernel_build_config(
            "CONFIG_A=y\n# CONFIG_B is not set\nCONFIG_C=m\n".as_bytes(),
            |key| key != "CONFIG_C",
        )
        .unwrap();
        assert_eq!(r.len(), 2);
        assert!(r.get("CONFIG_C").is_none());
        assert_eq!(r.get("CONFIG_B").unwrap(), "is not set");
    }
}
