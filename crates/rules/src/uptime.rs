//! System uptime.
//!
//! Checks that the system has been rebooted recently, a long uptime meaning
//! that kernel updates have likely not been applied.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::uptime;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "UPT_001",
        "System uptime is less than 3 months",
        Severity::Informational,
        vec!["uptime", "server", "workstation"],
        |ctx| uptime::uptime_bellow(ctx, 7776000),
        vec![uptime::init_uptime],
    )
    .with_description("Long-running systems may be missing critical kernel and security patches that require a reboot to take effect.")
    .with_fix("Reboot host.")
    .register(r);
}
