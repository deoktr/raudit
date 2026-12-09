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

//! systemd-coredump configuration.
//!
//! Reads `coredump.conf` and its `coredump.conf.d` drop-ins, keeping the
//! `[Coredump]` section.

use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;

use crate::utils;
use crate::utils::SystemdConf;

static COREDUMP_CONFIG: State<SystemdConf> = State::new("systemd-coredump configuration");

/// Skip when systemd-coredump is not installed.
pub fn skip_no_coredump() -> bool {
    ![
        "/usr/lib/systemd/systemd-coredump",
        "/lib/systemd/systemd-coredump",
    ]
    .iter()
    .any(|p| rootfs::metadata(p).is_ok())
}

/// Init the systemd-coredump configuration.
pub fn init_coredump_config() {
    COREDUMP_CONFIG.init(|| utils::read_systemd_conf("coredump.conf", "Coredump"));
}

/// Check that core dumps are not stored: `Storage=none` (default
/// `external`).
pub fn check_storage_none() -> check::CheckReturn {
    COREDUMP_CONFIG.with(
        |config| match config.get("Storage").filter(|v| !v.is_empty()) {
            Some(value) => utils::pass_or_fail(value == "none", || format!("`Storage={}`", value)),
            None => utils::pass_or_fail(false, || {
                "`Storage` is not set, core dumps are stored in `/var/lib/systemd/coredump`"
                    .to_string()
            }),
        },
    )
}

/// Check that core dumps are not processed: `ProcessSizeMax=0` (default
/// 1G or 32G).
pub fn check_process_size_max() -> check::CheckReturn {
    COREDUMP_CONFIG.with(
        |config| match config.get("ProcessSizeMax").filter(|v| !v.is_empty()) {
            Some(value) => {
                utils::pass_or_fail(value == "0", || format!("`ProcessSizeMax={}`", value))
            }
            None => utils::pass_or_fail(false, || "`ProcessSizeMax` is not set".to_string()),
        },
    )
}
