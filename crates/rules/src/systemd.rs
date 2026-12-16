//! systemd init system.
//!
//! Checks the systemd configuration and the permissions of its unit files.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{base, systemd};

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "SYD_001",
        "systemd is configured with `CtrlAltDelBurstAction=none`",
        Severity::Low,
        vec!["systemd", "server", "workstation"],
        |ctx| systemd::get_systemd_config_value(ctx, "CtrlAltDelBurstAction", "none"),
        vec![systemd::init_systemd_config],
    )
    .skip_when(systemd::skip_no_systemd)
    .with_description("Disables the ability to rapidly trigger system reboots, protecting against accidental or malicious reboot attempts.")
    .with_fix("In `/etc/systemd/system.conf` under `[Manager]` add: `CtrlAltDelBurstAction=none`")
    .register(r);

    // NOTE: Nix installs a system service for a user
    check::Check::new(
        "SYD_002",
        "/etc/systemd/system/ files are owned by root",
        Severity::High,
        vec!["systemd", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id(ctx, "/etc/systemd/system", 0, 0),
        vec![],
    )
    .skip_when(systemd::skip_no_systemd)
    .with_description(
        "A unprotected systemd system service file could lead to privilege escalation.",
    )
    .with_fix("`chown -R root:root /etc/systemd/system/*`")
    .register(r);
}
