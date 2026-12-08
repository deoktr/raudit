//! AppArmor mandatory access control.
//!
//! Checks that the AppArmor Linux Security Module is enabled, to confine
//! programs to a limited set of resources.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::apparmor;

// TODO: have "generic" LSM rule to either have AppArmor or SELinux installed.

pub fn add_checks() {
    check::Check::new(
        "AAR_001",
        "AppArmor is enabled",
        Severity::High,
        vec!["apparmor", "server", "workstation"],
        apparmor::apparmor_enabled,
        vec![],
    )
    .skip_when(apparmor::skip_no_apparmor)
    .with_description("Linux security module (LSM) that provides mandatory access control (MAC) for applications. Strongly increases security by restricting applications to the bare minimum, follows the least privilege principle. Poorly written or missing AppArmor profiles can break applications that require access to files, network sockets, or devices not covered by the default profile.")
    .with_fix("Install AppArmor and enable in bootloader with `apparmor=1 security=apparmor`, reboot, then slowly enforce profiles ensuring it does not break anything.")
    .register();
}
