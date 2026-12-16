//! AppArmor mandatory access control.
//!
//! Checks that the AppArmor Linux Security Module is enabled and installed,
//! and that its profiles confine the programs to a limited set of resources.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::apparmor;

// TODO: have "generic" LSM rule to either have AppArmor or SELinux installed.

pub fn add_checks(r: &mut Registry) {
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
    .register(r);

    check::Check::new(
        "AAR_002",
        "AppArmor userspace tools are installed",
        Severity::Medium,
        vec!["apparmor", "CIS", "server", "workstation"],
        apparmor::check_installed,
        vec![],
    )
    .skip_when(apparmor::skip_no_apparmor)
    .with_description("Without `apparmor_parser` (`apparmor` package) no profile is loaded at boot, and without `apparmor-utils` the profiles cannot be switched to enforce or complain mode with `aa-enforce` and `aa-complain`.")
    .with_fix("Install the packages: `apt install apparmor apparmor-utils`.")
    .register(r);

    check::Check::new(
        "AAR_003",
        "AppArmor profiles are loaded in enforce or complain mode",
        Severity::Medium,
        vec!["apparmor", "CIS", "server", "workstation"],
        |ctx| apparmor::check_profiles_mode(ctx, &["enforce", "complain", "kill"]),
        vec![apparmor::init_profiles],
    )
    .skip_when(apparmor::skip_no_apparmor)
    .with_description("AppArmor only confines the programs it has a loaded profile for. Profiles declared `flags=(unconfined)` (the Ubuntu user namespaces profiles) grant permissions without confining on purpose and are ignored.")
    .with_fix("Load the profiles with `apparmor_parser -r /etc/apparmor.d/*` or `systemctl reload apparmor`, and set them to enforce mode with `aa-enforce /etc/apparmor.d/<profile>` or to complain mode with `aa-complain /etc/apparmor.d/<profile>`.")
    .with_link("https://gitlab.com/apparmor/apparmor/-/wikis/AppArmor_Core_Policy_Reference")
    .register(r);

    check::Check::new(
        "AAR_004",
        "AppArmor profiles are all in enforce mode",
        Severity::Medium,
        vec!["apparmor", "CIS", "server", "workstation"],
        |ctx| apparmor::check_profiles_mode(ctx, &["enforce", "kill"]),
        vec![apparmor::init_profiles],
    )
    .skip_when(apparmor::skip_no_apparmor)
    .with_description("A profile in complain mode only logs the access it would deny: the program is not confined. Profiles declared `flags=(unconfined)` are ignored.")
    .with_fix("Review the denials logged in complain mode (`aa-logprof`), then `aa-enforce /etc/apparmor.d/<profile>`.")
    .register(r);

    check::Check::new(
        "AAR_005",
        "No process is unconfined while it has an AppArmor profile",
        Severity::Medium,
        vec!["apparmor", "CIS", "server", "workstation"],
        apparmor::check_no_unconfined_with_profile,
        vec![apparmor::init_profiles],
    )
    .skip_when(apparmor::skip_no_apparmor)
    .with_description("A profile only applies to the processes started after it is loaded: a service started before, or never restarted since, runs unconfined. Only profiles named after the executable path are matched, like `aa-status` does.")
    .with_fix("Restart the listed processes (`systemctl restart <service>`), so that the loaded profile attaches to them.")
    .register(r);
}
