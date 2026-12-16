//! systemd-journald configuration.
//!
//! Reads `journald.conf` and its `journald.conf.d` drop-ins, keeping the
//! `[Journal]` section.

use raudit_core::Ctx;
use raudit_core::check;
use raudit_core::check::State;

use crate::utils;
use crate::utils::SystemdConf;

/// Folder whose existence makes `Storage=auto` persistent.
const PERSISTENT_DIR: &str = "/var/log/journal";

static JOURNALD_CONFIG: State<SystemdConf> = State::new("systemd-journald configuration");

/// Skip when systemd-journald is not installed.
pub fn skip_no_journald(ctx: &Ctx) -> bool {
    ![
        "/usr/lib/systemd/systemd-journald",
        "/lib/systemd/systemd-journald",
    ]
    .iter()
    .any(|p| ctx.metadata(p).is_ok())
}

/// Init the systemd-journald configuration.
pub fn init_journald_config(ctx: &Ctx) {
    JOURNALD_CONFIG.init(ctx, || {
        utils::read_systemd_conf(ctx, "journald.conf", "Journal")
    });
}

/// Check that the journal is written to disk: `Storage=persistent`, or
/// `auto` (the default) with `/var/log/journal` present.
pub fn check_storage_persistent(ctx: &Ctx) -> check::CheckReturn {
    JOURNALD_CONFIG.with(ctx, |config| {
        let storage = config
            .get("Storage")
            .filter(|v| !v.is_empty())
            .unwrap_or("auto");
        match storage {
            "persistent" => utils::pass_or_fail(true, String::new),
            "auto" => utils::pass_or_fail(
                ctx.metadata(PERSISTENT_DIR).is_ok_and(|m| m.is_dir()),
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
pub fn check_compress(ctx: &Ctx) -> check::CheckReturn {
    JOURNALD_CONFIG.with(ctx, |config| {
        match config.get("Compress").filter(|v| !v.is_empty()) {
            Some(value) => utils::pass_or_fail(utils::systemd_bool(value) != "no", || {
                format!("`Compress={}`", value)
            }),
            None => utils::pass_or_fail(true, String::new),
        }
    })
}

/// Check that the journal is forwarded to syslog or uploaded to a remote
/// server, so the logs survive the host compromise.
pub fn check_forwarded(ctx: &Ctx) -> check::CheckReturn {
    JOURNALD_CONFIG.with(ctx, |config| {
        let to_syslog = config
            .get("ForwardToSyslog")
            .is_some_and(|v| utils::systemd_bool(v) == "yes");
        let upload = utils::unit_enabled(ctx, "systemd-journal-upload.service");
        utils::pass_or_fail(to_syslog || upload, || {
            "`ForwardToSyslog` is not enabled and `systemd-journal-upload` is not enabled"
                .to_string()
        })
    })
}

/// Check that `systemd-journal-remote` does not accept logs from the network:
/// neither its socket nor its service is enabled.
pub fn check_no_journal_remote(ctx: &Ctx) -> check::CheckReturn {
    let enabled: Vec<&str> = [
        "systemd-journal-remote.socket",
        "systemd-journal-remote.service",
    ]
    .into_iter()
    .filter(|unit| utils::unit_enabled(ctx, unit))
    .collect();
    utils::pass_or_fail(enabled.is_empty(), || {
        format!("`{}` enabled", enabled.join("`, `"))
    })
}
