//! Executables with special permissions.
//!
//! Checks that SUID and SGID executables, which run with elevated privileges,
//! are limited to a known allowlist.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::bin;

pub fn add_checks() {
    // TODO: add a way to give an allow list to avoid having this always as fail
    check::Check::new(
        "BIN_001",
        "All SUID/SGID executables are allowlisted",
        Severity::High,
        vec!["bin", "slow", "server", "workstation"],
        // TODO: ideally should check the entire fs, but could be extremely slow
        || bin::check_sid_bin("/usr/bin/"),
        vec![],
    )
    .with_description("Set UID binaries could be exploited for privilege escalation.")
    .with_fix("For each SUID/SGID binary, verify legitimate use, and either strip the SUID/SGID bit (`chmod u-s`/`g-s`) or remove the binary.")
    .register();
}
