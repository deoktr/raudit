//! SELinux.
//!
//! Checks that SELinux enforces a confining policy and cannot be disabled
//! from the boot loader configuration.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::selinux;

pub fn add_checks() {
    check::Check::new(
        "SEL_001",
        "SELinux is enforcing",
        Severity::High,
        vec!["selinux", "rhel", "server", "workstation"],
        selinux::check_enforcing,
        vec![selinux::init_selinux_config],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("In `permissive` mode SELinux only logs the denials, and `disabled` turns it off: a compromised service is no longer confined to its domain and can reach every file and port its Unix user can.")
    .with_fix("Set `SELINUX=enforcing` in `/etc/selinux/config`, relabel with `touch /.autorelabel` if it was disabled, and reboot. `setenforce 1` applies it until the reboot.")
    .with_link("https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/changing-selinux-states-and-modes_using-selinux")
    .register();

    check::Check::new(
        "SEL_002",
        "SELinux policy is `targeted` or `mls`",
        Severity::Medium,
        vec!["selinux", "rhel", "server", "workstation"],
        selinux::check_policy_type,
        vec![selinux::init_selinux_config],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("The `targeted` policy confines the network services, `mls` adds multi-level security. The `minimum` policy confines almost nothing.")
    .with_fix("Set `SELINUXTYPE=targeted` in `/etc/selinux/config`, install the `selinux-policy-targeted` package, relabel with `touch /.autorelabel` and reboot.")
    .register();

    check::Check::new(
        "SEL_003",
        "SELinux is not disabled on the kernel command line",
        Severity::High,
        vec!["selinux", "rhel", "server", "workstation"],
        selinux::check_not_disabled_at_boot,
        vec![],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("`selinux=0` disables SELinux and `enforcing=0` starts it permissive, whatever `/etc/selinux/config` says.")
    .with_fix("`grubby --update-kernel ALL --remove-args 'selinux enforcing'`, and remove them from `GRUB_CMDLINE_LINUX` in `/etc/default/grub`.")
    .register();
}
