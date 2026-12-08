//! GRUB bootloader.
//!
//! Checks that the bootloader is protected by a password, so that kernel
//! parameters cannot be changed at boot to bypass security.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::grub;

pub fn add_checks() {
    check::Check::new(
        "GRB_001",
        "GRUB bootloader password is set",
        Severity::High,
        vec!["grub", "server", "workstation"],
        grub::password_is_set,
        vec![grub::init_grub_cfg],
    )
    .skip_when(grub::skip_no_grub)
    .with_description("Setting a GRUB bootloader password prevents an attacker with physical access from editing kernel boot parameters (e.g., adding init=`/bin/bash`) to bypass authentication and gain root access. Even if the root fs is encrypted, an attacker could boot in recovery mode, and tamper with EFI or `/boot` partition, potentially enabling passphrase theft. Forgetting the GRUB password requires physical access with a live CD/USB to reset, potentially locking out legitimate administrators.")
    .with_fix("On Debian: run `grub-mkpasswd-pbkdf2` and add the resulting hash to `/etc/grub.d/40_custom` with `set superusers` and `password_pbkdf2` directives, then run `update-grub`.\nOn RHEL: run `grub2-setpassword`.")
    .register();
}
