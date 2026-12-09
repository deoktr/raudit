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

//! systemd-resolved configuration.
//!
//! Reads `resolved.conf` and its `resolved.conf.d` drop-ins in the order
//! systemd applies them, keeping the `[Resolve]` section.

use std::net::IpAddr;

use crate::utils;
use crate::utils::SystemdConf;
use raudit_core::check;
use raudit_core::check::State;
use raudit_core::rootfs;

static RESOLVED_CONFIG: State<SystemdConf> = State::new("systemd-resolved configuration");

/// Skip if the systemd-resolved service is not enabled.
pub fn skip_no_resolved() -> bool {
    !utils::service_enabled("systemd-resolved")
}

fn read_config() -> Result<SystemdConf, String> {
    utils::read_systemd_conf("resolved.conf", "Resolve")
}

/// Init the systemd-resolved configuration.
pub fn init_resolved_config() {
    RESOLVED_CONFIG.init(read_config);
}

use utils::pass_or_fail as result;
use utils::systemd_bool as normalize;

/// Check that a setting is set to one of `good` values. The compiled-in
/// default varies between distributions, an unset key fails.
fn check_setting(key: &str, good: &[&str]) -> check::CheckReturn {
    RESOLVED_CONFIG.with(|config| match config.get(key).filter(|v| !v.is_empty()) {
        Some(value) => result(good.contains(&normalize(value).as_str()), || {
            format!("`{}={}`", key, value)
        }),
        None => result(false, || {
            format!("`{}` is not set, the compiled-in default is used", key)
        }),
    })
}

/// Check that DNSSEC validation is enforced.
pub fn check_dnssec() -> check::CheckReturn {
    check_setting("DNSSEC", &["yes"])
}

/// Check that DNS over TLS is enforced.
///
/// systemd-resolved 255 and 256 open their DNS over TLS connections with TCP
/// Fast Open: with the client side disabled (`net.ipv4.tcp_fastopen` without
/// bit 1, the hardened `0`) every query fails, so the check warns instead of
/// passing.
pub fn check_dns_over_tls() -> check::CheckReturn {
    let ret = check_setting("DNSOverTLS", &["yes"]);
    if ret.0 != check::CheckState::Pass {
        return ret;
    }
    match (
        systemd_version(),
        crate::sysctl::get_sysctl_i32_value("net.ipv4.tcp_fastopen"),
    ) {
        (Some(version), Ok(tfo)) if tfo_breaks_dot(version, tfo) => (
            check::CheckState::Warning,
            Some(format!(
                "systemd-resolved {} needs TCP Fast Open for DNS over TLS but `net.ipv4.tcp_fastopen = {}` disables it, DNS resolution fails",
                version, tfo
            )),
        ),
        _ => ret,
    }
}

/// Whether DNS over TLS fails with systemd `version` and the
/// `net.ipv4.tcp_fastopen` value `tfo` (bit 1 enables client TFO).
pub fn tfo_breaks_dot(version: u32, tfo: i32) -> bool {
    (255..257).contains(&version) && tfo & 1 == 0
}

/// systemd version, from the name of its shared library
/// (`libsystemd-shared-255.4-1ubuntu8.so`, `libsystemd-shared-257.so`).
pub fn systemd_version() -> Option<u32> {
    let mut dirs = vec![
        std::path::PathBuf::from("/usr/lib/systemd"),
        std::path::PathBuf::from("/usr/lib64/systemd"),
    ];
    if let Ok(entries) = rootfs::read_dir("/usr/lib") {
        dirs.extend(
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().contains("-linux-"))
                .map(|e| e.path().join("systemd")),
        );
    }
    dirs.iter().find_map(|dir| {
        rootfs::read_dir(dir)
            .ok()?
            .filter_map(Result::ok)
            .find_map(|e| parse_shared_lib_version(&e.file_name().to_string_lossy()))
    })
}

fn parse_shared_lib_version(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("libsystemd-shared-")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Check that LLMNR is disabled.
pub fn check_llmnr_disabled() -> check::CheckReturn {
    check_setting("LLMNR", &["no"])
}

/// Check that Multicast DNS is disabled.
pub fn check_mdns_disabled() -> check::CheckReturn {
    check_setting("MulticastDNS", &["no"])
}

/// Check that the compiled-in fallback DNS servers are not used.
pub fn check_fallback_dns() -> check::CheckReturn {
    RESOLVED_CONFIG.with(|config| {
        result(config.get("FallbackDNS").is_some(), || {
            "`FallbackDNS` is not set, the compiled-in public servers are used".to_string()
        })
    })
}

/// Address of a `DNSStubListenerExtra` value: `[udp:|tcp:]ADDR[:PORT]`, an
/// IPv6 address with a port is in brackets.
fn stub_address(value: &str) -> Option<IpAddr> {
    let value = value
        .strip_prefix("udp:")
        .or_else(|| value.strip_prefix("tcp:"))
        .unwrap_or(value);
    let addr = if let Some(rest) = value.strip_prefix('[') {
        rest.split(']').next()?
    } else if value.matches(':').count() == 1 {
        value.split(':').next()?
    } else {
        value
    };
    // drop an `%interface` suffix
    addr.split('%').next()?.parse().ok()
}

/// Check that the stub resolver only listens on loopback addresses.
pub fn check_stub_listener_local() -> check::CheckReturn {
    RESOLVED_CONFIG.with(|config| {
        let exposed: Vec<String> = config
            .list("DNSStubListenerExtra")
            .into_iter()
            .filter(|v| !stub_address(v).is_some_and(|a| a.is_loopback()))
            .map(|v| format!("`{}`", v))
            .collect();
        result(exposed.is_empty(), || {
            format!(
                "`DNSStubListenerExtra` not on loopback: {}",
                exposed.join(", ")
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_config() {
        let entries = utils::parse_systemd_section(
            "# comment\n[Resolve]\nDNSSEC = yes\nDNS=1.1.1.1\n[Other]\nLLMNR=yes\n[Resolve]\nDNS=\n",
            "Resolve",
        );
        let config = SystemdConf { entries };
        assert_eq!(config.get("DNSSEC"), Some("yes"));
        assert_eq!(config.get("LLMNR"), None);
        assert!(config.list("DNS").is_empty());
    }

    #[test]
    fn test_list() {
        let config = SystemdConf {
            entries: vec![
                ("DNSStubListenerExtra".into(), "10.0.0.1".into()),
                ("DNSStubListenerExtra".into(), "".into()),
                ("DNSStubListenerExtra".into(), "127.0.0.2 ::1".into()),
            ],
        };
        assert_eq!(
            config.list("DNSStubListenerExtra"),
            vec!["127.0.0.2", "::1"]
        );
    }

    #[test]
    fn test_normalize() {
        assert_eq!(normalize("True"), "yes");
        assert_eq!(normalize("off"), "no");
        assert_eq!(normalize("allow-downgrade"), "allow-downgrade");
    }

    #[test]
    fn test_shared_lib_version() {
        assert_eq!(
            parse_shared_lib_version("libsystemd-shared-255.4-1ubuntu8.so"),
            Some(255)
        );
        assert_eq!(
            parse_shared_lib_version("libsystemd-shared-257.so"),
            Some(257)
        );
        assert_eq!(parse_shared_lib_version("libsystemd-core-257.so"), None);
    }

    #[test]
    fn test_tfo_breaks_dot() {
        assert!(tfo_breaks_dot(255, 0));
        assert!(tfo_breaks_dot(255, 2));
        assert!(!tfo_breaks_dot(255, 1));
        assert!(!tfo_breaks_dot(257, 0));
        assert!(!tfo_breaks_dot(252, 0));
    }

    #[test]
    fn test_stub_address() {
        let ip = |s: &str| s.parse::<IpAddr>().ok();
        assert_eq!(stub_address("192.168.1.1"), ip("192.168.1.1"));
        assert_eq!(stub_address("udp:127.0.0.1:9953"), ip("127.0.0.1"));
        assert_eq!(stub_address("tcp:[::1]:53"), ip("::1"));
        assert_eq!(stub_address("[fe80::1%eth0]:53"), ip("fe80::1"));
        assert_eq!(stub_address("::"), ip("::"));
        assert_eq!(stub_address("bogus"), None);
    }
}
