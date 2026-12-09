/*
 * rAudit, a Linux security auditing toolkit
 * Copyright (C) 2024 - 2025  deoktr
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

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
