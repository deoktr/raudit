//! System files and state.
//!
//! Checks the ownership and permissions of system identity files and whether a
//! reboot is pending to apply updates.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_core::utils;
use raudit_modules::{base, kernel, ntp};

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "SYT_001",
        "No pending reboot is required",
        Severity::Informational,
        vec!["system", "server", "workstation"],
        kernel::check_reboot_required,
        vec![],
    )
    .with_description("A pending reboot indicates that security updates have been installed but are not yet active, leaving the system potentially vulnerable.")
    .with_fix("Reboot host.")
    .register(r);

    check::Check::new(
        "SYT_002",
        "/etc/hostname is owned by root",
        Severity::Medium,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/hostname", 0, 0),
        vec![],
    )
    .with_description("The hostname file should be owned by root to prevent unauthorized modification of the system hostname, which could affect network identification and log attribution.")
    .with_fix("`chown root:root /etc/hostname`")
    .register(r);

    check::Check::new(
        "SYT_003",
        "/etc/hostname has permissions 644",
        Severity::Low,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_permission(ctx, "/etc/hostname", 0o644),
        vec![],
    )
    .with_description("The hostname file should have appropriate permissions to prevent unauthorized modification.")
    .with_fix("`chmod 644 /etc/hostname`")
    .register(r);

    check::Check::new(
        "SYT_004",
        "/etc/machine-id is owned by root",
        Severity::Medium,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/machine-id", 0, 0),
        vec![],
    )
    .with_description("The machine-id file should be owned by root. Tampering with machine-id can break logging, licensing, and other system identification mechanisms.")
    .with_fix("`chown root:root /etc/machine-id`")
    .register(r);

    check::Check::new(
        "SYT_005",
        "/etc/machine-id has permissions 444",
        Severity::Low,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_permission_ignore_missing(ctx, "/etc/machine-id", 0o444),
        vec![],
    )
    .with_description("The machine-id should be read-only to prevent unauthorized changes. Some systems may not have this file.")
    .with_fix("`chmod 444 /etc/machine-id`")
    .register(r);

    check::Check::new(
        "SYT_006",
        "/etc/hosts file is owned by root",
        Severity::High,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/hosts", 0, 0),
        vec![],
    )
    .with_description("The `/etc/hosts` file controls hostname resolution. Non-root ownership could allow an attacker to redirect traffic by modifying DNS entries, enabling man-in-the-middle attacks.")
    .with_fix("`chown root:root /etc/hosts`")
    .register(r);

    check::Check::new(
        "SYT_007",
        "/etc/hosts file has permissions 644",
        Severity::High,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_permission(ctx, "/etc/hosts", 0o644),
        vec![],
    )
    .with_description("The `/etc/hosts` file should have restrictive permissions to prevent unauthorized modification of hostname resolution, which could redirect traffic to malicious servers.")
    .with_fix("`chmod 644 /etc/hosts`")
    .register(r);

    check::Check::new(
        "SYT_008",
        "/etc/resolv.conf is owned by root or systemd-resolve",
        Severity::High,
        vec!["system", "server", "workstation"],
        |ctx| {
            let result = base::check_file_owner_id(ctx, "/etc/resolv.conf", 0, 0);
            if result.0 == check::CheckState::Pass {
                return result;
            }
            if let (Some(uid), Some(gid)) = (
                utils::uid_from_name(ctx, "systemd-resolve"),
                utils::gid_from_name(ctx, "systemd-resolve"),
            ) {
                let result = base::check_file_owner_id(ctx, "/etc/resolv.conf", uid, gid);
                if result.0 == check::CheckState::Pass {
                    return result;
                }
            }
            result
        },
        vec![],
    )
    .with_description("The `resolv.conf` file controls DNS resolution. Non-root ownership could allow an attacker to redirect DNS queries to malicious servers. When systemd-resolved manages DNS, ownership by `systemd-resolve:systemd-resolve` is also acceptable.")
    .with_fix("`chown root:root /etc/resolv.conf` (or leave as `systemd-resolve:systemd-resolve` if using `systemd-resolved`)")
    .register(r);

    check::Check::new(
        "SYT_009",
        "/etc/resolv.conf has permissions 644",
        Severity::Medium,
        vec!["system", "server", "workstation"],
        |ctx| base::check_file_permission(ctx, "/etc/resolv.conf", 0o644),
        vec![],
    )
    .with_description("The `resolv.conf` file should have restrictive permissions to prevent unauthorized modification of DNS configuration.")
    .with_fix("`chmod 644 /etc/resolv.conf`")
    .register(r);

    check::Check::new(
        "SYT_010",
        "System clock is synchronized with NTP",
        Severity::Medium,
        vec!["system", "ntp", "server", "workstation"],
        ntp::check_clock_synchronized,
        vec![ntp::init_clock_sync],
    )
    .with_description("An accurate clock is required to correlate logs across hosts, validate TLS certificates and their expiration, and for time-based authentication such as Kerberos or TOTP. The kernel only reports the clock as synchronized while an NTP client (chrony, ntpd, systemd-timesyncd...) actively disciplines it, so this detects a missing, stopped or unreachable client, whatever its configuration.")
    .with_fix("Install and enable an NTP client, for example: `systemctl enable --now systemd-timesyncd` (or chrony), then verify with: `timedatectl show -p NTPSynchronized`")
    .register(r);
}
