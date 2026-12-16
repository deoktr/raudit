//! SELinux.
//!
//! Checks that SELinux enforces a confining policy, cannot be disabled from
//! the boot loader configuration, confines every service, and that the
//! packages weakening it are not installed.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::selinux;

pub fn add_checks(r: &mut Registry) {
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
    .register(r);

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
    .register(r);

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
    .register(r);

    check::Check::new(
        "SEL_004",
        "No service runs in the `unconfined_service_t` domain",
        Severity::Medium,
        vec!["selinux", "CIS", "rhel", "server", "workstation"],
        selinux::check_no_unconfined_services,
        vec![],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("A service started by systemd from a binary without a policy module (`bin_t`, `usr_t`, a binary under `/opt`) runs in `unconfined_service_t`: SELinux does not restrict it.")
    .with_fix("List them with `ps -eZ | grep unconfined_service_t`, then write a policy module for each (`sepolicy generate`), label the binary with a type that has one (`semanage fcontext`, `restorecon`), or remove the service.")
    .with_link("https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/writing-a-custom-selinux-policy_using-selinux")
    .register(r);

    check::Check::new(
        "SEL_005",
        "`setroubleshoot` is not installed",
        Severity::Low,
        vec!["selinux", "CIS", "rhel", "server"],
        |ctx| selinux::check_not_installed(ctx, "setroubleshoot", selinux::SETROUBLESHOOT_PATHS),
        vec![],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("The `setroubleshootd` daemon analyzes the SELinux denials and notifies the desktop users: an unneeded service on a server, which also exposes the denials details to them.")
    .with_fix("`dnf remove setroubleshoot setroubleshoot-server`.")
    .register(r);

    check::Check::new(
        "SEL_006",
        "`mcstrans` is not installed",
        Severity::Low,
        vec!["selinux", "CIS", "rhel", "server", "workstation"],
        |ctx| selinux::check_not_installed(ctx, "mcstrans", selinux::MCSTRANS_PATHS),
        vec![],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("The `mcstransd` daemon translates the MCS/MLS levels of the security contexts into readable labels: unneeded with the `targeted` policy, it is one more privileged service to attack.")
    .with_fix("`dnf remove mcstrans`.")
    .register(r);

    check::Check::new(
        "SEL_007",
        "`libselinux` is installed",
        Severity::High,
        vec!["selinux", "CIS", "rhel", "server", "workstation"],
        selinux::check_libselinux_installed,
        vec![],
    )
    .skip_when(selinux::skip_no_selinux)
    .with_description("`libselinux` is the userspace interface to SELinux: without it, the programs cannot label files, transition domains nor load the policy, and SELinux cannot be used.")
    .with_fix("`dnf install libselinux`.")
    .register(r);
}
