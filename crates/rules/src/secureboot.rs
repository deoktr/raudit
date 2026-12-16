//! UEFI Secure Boot.
//!
//! Checks that Secure Boot is enabled, so that only signed bootloaders and
//! kernels are run.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::secureboot;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "SCB_001",
        "Secure Boot is enabled",
        Severity::High,
        vec!["secureboot", "server", "workstation"],
        secureboot::is_secureboot_enabled,
        vec![],
    )
    .with_description("Secure Boot verifies that only trusted code runs during startup, preventing malware from loading before your OS starts and gaining deep system control.")
    .with_fix("Follow your distribution documentation to setup Secure Boot.")
    .register(r);
}
