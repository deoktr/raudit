//! GRUB bootloader.
//!
//! Checks that the bootloader is protected by a password, so that kernel
//! parameters cannot be changed at boot to bypass security.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::grub;

pub fn add_checks(r: &mut Registry) {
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
    .register(r);

    check::Check::new(
        "GRB_002",
        "GRUB configuration files have permissions 600 or stricter",
        Severity::Medium,
        vec!["grub", "CIS", "server", "workstation"],
        grub::check_files_permission,
        vec![],
    )
    .skip_when(grub::skip_no_grub)
    .with_description("`grub.cfg` lists the boot entries and the kernel command line, and with `user.cfg` (RHEL `grub2-setpassword`) the password hash of the bootloader, which can be cracked offline when users can read it. On RHEL `grubenv` holds the boot entry and, on RHEL 8, the kernel command line too. Readable by every user, they reveal the security parameters of the kernel and the password hash. The files of `/boot/grub/` (Debian, Ubuntu) or `/boot/grub2/` (RHEL) are checked, a missing `user.cfg` or `grubenv` passes. `update-grub` and `grub2-mkconfig` may write `grub.cfg` back with mode 444, run the fix again after them.")
    .with_fix("On Debian: `chmod 600 /boot/grub/grub.cfg`.\nOn RHEL: `chmod 600 /boot/grub2/grub.cfg /boot/grub2/grubenv /boot/grub2/user.cfg`.")
    .register(r);

    check::Check::new(
        "GRB_003",
        "GRUB configuration files are owned by root",
        Severity::High,
        vec!["grub", "CIS", "server", "workstation"],
        grub::check_files_owner,
        vec![],
    )
    .skip_when(grub::skip_no_grub)
    .with_description("The owner of `grub.cfg`, `user.cfg` or `grubenv` can change the kernel command line (disable SELinux, AppArmor, the audit or the lockdown, boot into a root shell with `init=/bin/bash`) or remove the bootloader password, and take over the host at the next boot. The files of `/boot/grub/` (Debian, Ubuntu) or `/boot/grub2/` (RHEL) are checked.")
    .with_fix("On Debian: `chown root:root /boot/grub/grub.cfg`.\nOn RHEL: `chown root:root /boot/grub2/grub.cfg /boot/grub2/grubenv /boot/grub2/user.cfg`.")
    .register(r);
}
