//! systemd-journald configuration.
//!
//! Reads `journald.conf` and its `journald.conf.d` drop-ins, keeping the
//! `[Journal]` section.

use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;

use crate::utils;
use crate::utils::SystemdConf;

/// Folder whose existence makes `Storage=auto` persistent.
const PERSISTENT_DIR: &str = "/var/log/journal";

static JOURNALD_CONFIG: State<SystemdConf> = State::new("systemd-journald configuration");

/// Skip when systemd-journald is not installed.
pub fn skip_no_journald() -> bool {
    ![
        "/usr/lib/systemd/systemd-journald",
        "/lib/systemd/systemd-journald",
    ]
    .iter()
    .any(|p| rootfs::metadata(p).is_ok())
}

/// Init the systemd-journald configuration.
pub fn init_journald_config() {
    JOURNALD_CONFIG.init(|| utils::read_systemd_conf("journald.conf", "Journal"));
}

/// Check that the journal is written to disk: `Storage=persistent`, or
/// `auto` (the default) with `/var/log/journal` present.
pub fn check_storage_persistent() -> check::CheckReturn {
    JOURNALD_CONFIG.with(|config| {
        let storage = config
            .get("Storage")
            .filter(|v| !v.is_empty())
            .unwrap_or("auto");
        match storage {
            "persistent" => utils::pass_or_fail(true, String::new),
            "auto" => utils::pass_or_fail(
                rootfs::metadata(PERSISTENT_DIR).is_ok_and(|m| m.is_dir()),
                || {
                    format!(
                        "`Storage=auto` and `{}` is missing, the journal is lost at reboot",
                        PERSISTENT_DIR
                    )
                },
            ),
            other => utils::pass_or_fail(false, || format!("`Storage={}`", other)),
        }
    })
}

/// Check that large journal entries are compressed (default `yes`).
pub fn check_compress() -> check::CheckReturn {
    JOURNALD_CONFIG.with(
        |config| match config.get("Compress").filter(|v| !v.is_empty()) {
            Some(value) => utils::pass_or_fail(utils::systemd_bool(value) != "no", || {
                format!("`Compress={}`", value)
            }),
            None => utils::pass_or_fail(true, String::new),
        },
    )
}

/// Check that the journal is forwarded to syslog or uploaded to a remote
/// server, so the logs survive the host compromise.
pub fn check_forwarded() -> check::CheckReturn {
    JOURNALD_CONFIG.with(|config| {
        let to_syslog = config
            .get("ForwardToSyslog")
            .is_some_and(|v| utils::systemd_bool(v) == "yes");
        let upload = utils::unit_enabled("systemd-journal-upload.service");
        utils::pass_or_fail(to_syslog || upload, || {
            "`ForwardToSyslog` is not enabled and `systemd-journal-upload` is not enabled"
                .to_string()
        })
    })
}

/// Check that `systemd-journal-remote` does not accept logs from the network:
/// neither its socket nor its service is enabled.
pub fn check_no_journal_remote() -> check::CheckReturn {
    let enabled: Vec<&str> = [
        "systemd-journal-remote.socket",
        "systemd-journal-remote.service",
    ]
    .into_iter()
    .filter(|unit| utils::unit_enabled(unit))
    .collect();
    utils::pass_or_fail(enabled.is_empty(), || {
        format!("`{}` enabled", enabled.join("`, `"))
    })
}
