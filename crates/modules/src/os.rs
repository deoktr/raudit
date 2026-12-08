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
use raudit_core::rootfs;
use std::collections::HashMap;

use raudit_core::{check::State, log_error};

const KOSTYPE_PATH: &str = "/proc/sys/kernel/ostype";
#[allow(dead_code)]
const KOSRELEASE_PATH: &str = "/proc/sys/kernel/osrelease";
const OS_RELEASE_PATH: &str = "/etc/os-release";

static OS_RELEASE: State<OSRelease> = State::new("osrelease");

/// OS.
#[allow(dead_code)]
struct OS {
    os: String,
    name: String,
    version: String,
    full_name: String,
}

/// OS release.
type OSRelease = HashMap<String, String>;

/// Init system OS type by reading `/proc/sys/kernel/ostype`.
#[allow(dead_code)]
pub fn init_kernel_os_type() -> Result<String, String> {
    let content = rootfs::read_to_string(KOSTYPE_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", KOSTYPE_PATH, err))?;
    Ok(content.trim_end().to_string())
}

/// Init system OS release by reading `/proc/sys/kernel/osrelease`.
#[allow(dead_code)]
pub fn init_kernel_os_release() -> Result<String, String> {
    let content = rootfs::read_to_string(KOSRELEASE_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", KOSRELEASE_PATH, err))?;
    Ok(content.trim_end().to_string())
}

/// Parse content of `/etc/os-release`.
fn parse_os_release(content: String) -> OSRelease {
    content
        .lines()
        .filter_map(|line| {
            line.split_once("=").map(|(key, value)| {
                (
                    key.to_string(),
                    // parse the value, can be inside quotes single or double
                    value.to_string().replace("'", "").replace("\"", ""),
                )
            })
        })
        .collect()
}

/// Get OS release info from `/etc/os-release`.
fn get_os_release() -> Result<OSRelease, String> {
    let content = rootfs::read_to_string(OS_RELEASE_PATH)
        .map_err(|err| format!("failed to read `{}`: {}", OS_RELEASE_PATH, err))?;
    Ok(parse_os_release(content))
}

/// Init OS release info from `/etc/os-release`.
pub fn init_os_release() {
    OS_RELEASE.init(get_os_release);
}

/// Linux distribution family, from the `ID` and `ID_LIKE` of `/etc/os-release`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Debian and derivatives (Ubuntu, Mint, ...).
    Debian,
    /// Red Hat and derivatives (RHEL, Fedora, CentOS, AlmaLinux, Rocky, ...).
    Rhel,
    /// Any other distribution, or `/etc/os-release` could not be read.
    Other,
}

/// Find the distribution family from parsed `/etc/os-release`.
fn family_from_os_release(os_release: &OSRelease) -> Family {
    let ids: Vec<&str> = os_release
        .get("ID")
        .into_iter()
        .chain(os_release.get("ID_LIKE"))
        .flat_map(|v| v.split_whitespace())
        .collect();

    if ids.contains(&"debian") {
        Family::Debian
    } else if ids
        .iter()
        .any(|id| matches!(*id, "rhel" | "fedora" | "centos"))
    {
        Family::Rhel
    } else {
        Family::Other
    }
}

/// Get the current distribution family.
///
/// Requires `init_os_release`.
pub fn family() -> Family {
    match OS_RELEASE.try_get() {
        Ok(os_release) => family_from_os_release(os_release),
        Err(err) => {
            log_error!("{}", err);
            Family::Other
        }
    }
}

/// Helper to check if current distro is Debian.
pub fn is_debian() -> bool {
    family() == Family::Debian
}

#[cfg(test)]
mod tests {
    use super::*;

    fn family_of(content: &str) -> Family {
        family_from_os_release(&parse_os_release(content.to_string()))
    }

    #[test]
    fn test_family() {
        assert_eq!(family_of("ID=debian\n"), Family::Debian);
        assert_eq!(family_of("ID=ubuntu\nID_LIKE=debian\n"), Family::Debian);
        assert_eq!(family_of("ID=fedora\n"), Family::Rhel);
        assert_eq!(
            family_of("ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n"),
            Family::Rhel
        );
        assert_eq!(family_of("ID=\"rhel\"\nID_LIKE=\"fedora\"\n"), Family::Rhel);
        assert_eq!(family_of("ID=alpine\n"), Family::Other);
        assert_eq!(family_of(""), Family::Other);
    }
}
