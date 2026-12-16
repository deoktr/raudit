//! USBGuard.
//!
//! Checks that USBGuard is installed and enabled, blocks unknown USB devices,
//! and that its rules and IPC interface are protected.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::usbguard;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "USB_001",
        "USBGuard is installed",
        Severity::Low,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_installed,
        vec![],
    )
    .with_description("USBGuard authorizes USB devices against an allow list. Without it the kernel authorizes every device plugged in, a rogue keyboard (BadUSB) can type commands and a storage device can carry malware or take data away.")
    .with_fix("Install via the distro package manager (`apt install usbguard`, `dnf install usbguard`), generate an initial policy with `usbguard generate-policy > /etc/usbguard/rules.conf` and enable the service.")
    .with_link("https://usbguard.github.io/")
    .register(r);

    check::Check::new(
        "USB_002",
        "USBGuard service is enabled",
        Severity::Medium,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_service_enabled,
        vec![],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description(
        "The policy is only enforced while the `usbguard` daemon runs, it must start at boot.",
    )
    .with_fix("`systemctl enable --now usbguard`, or `rc-update add usbguard` on OpenRC.")
    .register(r);

    check::Check::new(
        "USB_003",
        "USBGuard blocks devices matching no rule",
        Severity::High,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_implicit_policy,
        vec![usbguard::init_usbguard_config],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description("`ImplicitPolicyTarget` is applied to devices no rule matches. Set to `allow`, any unknown device is authorized and the rules are useless.")
    .with_fix("Set `ImplicitPolicyTarget=block` in `/etc/usbguard/usbguard-daemon.conf`.")
    .with_link("https://usbguard.github.io/documentation/configuration.html")
    .register(r);

    check::Check::new(
        "USB_004",
        "USBGuard applies the policy to devices present at startup",
        Severity::Medium,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_present_device_policy,
        vec![usbguard::init_usbguard_config],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description("`PresentDevicePolicy` is applied to the devices connected when the daemon starts. With `allow` or `keep` a device plugged in before boot, or while the daemon is stopped, stays authorized.")
    .with_fix("Set `PresentDevicePolicy=apply-policy` in `/etc/usbguard/usbguard-daemon.conf`.")
    .register(r);

    check::Check::new(
        "USB_005",
        "USBGuard does not authorize all present controllers",
        Severity::Low,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_present_controller_policy,
        vec![usbguard::init_usbguard_config],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description("`PresentControllerPolicy=allow` authorizes every USB controller and hub present at startup, including ones not in the rules.")
    .with_fix("Set `PresentControllerPolicy=keep` or `apply-policy` in `/etc/usbguard/usbguard-daemon.conf`.")
    .register(r);

    check::Check::new(
        "USB_006",
        "USBGuard rules do not allow every device",
        Severity::High,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_no_allow_all_rule,
        vec![usbguard::init_usbguard_config],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description("A rule `allow` with no attribute, or `allow id *:*`, matches any device and disables USBGuard. Rules should match devices by `id`, `serial`, `hash` or `via-port`.")
    .with_fix("Replace the rule with rules matching the known devices, `usbguard generate-policy` lists the connected ones.")
    .with_link("https://usbguard.github.io/documentation/rule-language.html")
    .register(r);

    check::Check::new(
        "USB_007",
        "USBGuard IPC access is restricted",
        Severity::Medium,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_ipc_restricted,
        vec![usbguard::init_usbguard_config],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description("Users allowed on the IPC interface can authorize devices and change the rules. With no `IPCAllowedUsers`, `IPCAllowedGroups` or `IPCAccessControlFolder` entry, any local user has this access.")
    .with_fix("Set `IPCAllowedUsers=root` and `IPCAllowedGroups=` to the admin group (`wheel`) in `/etc/usbguard/usbguard-daemon.conf`.")
    .register(r);

    check::Check::new(
        "USB_008",
        "USBGuard configuration files permissions are restricted",
        Severity::Medium,
        vec!["usbguard", "usb", "workstation"],
        usbguard::check_permissions,
        vec![usbguard::init_usbguard_config],
    )
    .skip_when(usbguard::skip_no_usbguard)
    .with_description("The daemon configuration and rule files define which devices are authorized. They must be owned by root and accessible only by it.")
    .with_fix("`chown root:root /etc/usbguard/usbguard-daemon.conf /etc/usbguard/rules.conf && chmod 600 /etc/usbguard/usbguard-daemon.conf /etc/usbguard/rules.conf`, and the same on files in `rules.d`.")
    .register(r);
}
