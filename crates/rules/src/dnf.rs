//! DNF and YUM package managers.
//!
//! Checks that packages and repository metadata are authenticated.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::dnf;

pub fn add_checks() {
    check::Check::new(
        "DNF_001",
        "DNF is configured with `gpgcheck=1`",
        Severity::High,
        vec!["dnf", "rhel", "server", "workstation"],
        || dnf::check_main_true("gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("Without signature verification, a compromised mirror or an on-path attacker can serve modified packages that are installed and run as root.")
    .with_fix("In the `[main]` section of `/etc/dnf/dnf.conf` (or `/etc/yum.conf`) set: `gpgcheck=1`")
    .with_link("https://dnf.readthedocs.io/en/latest/conf_ref.html")
    .register();

    check::Check::new(
        "DNF_002",
        "DNF repositories do not disable `gpgcheck`",
        Severity::High,
        vec!["dnf", "rhel", "server", "workstation"],
        || dnf::check_repos_not_false("gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("A repository setting overrides `[main]`: packages of an enabled repository with `gpgcheck=0` are installed without signature verification.")
    .with_fix("Set `gpgcheck=1` and `gpgkey=` to the repository signing key in each enabled repository of `/etc/yum.repos.d/*.repo`, or disable the repository with `enabled=0`.")
    .register();

    check::Check::new(
        "DNF_003",
        "DNF does not disable TLS certificate verification",
        Severity::Medium,
        vec!["dnf", "rhel", "server", "workstation"],
        || dnf::check_not_false("sslverify"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("With `sslverify=0`, any server can impersonate an HTTPS repository: an on-path attacker can serve stale metadata to withhold security updates, and modified packages when `gpgcheck` is disabled too.")
    .with_fix("Remove `sslverify=0` from `/etc/dnf/dnf.conf` (or `/etc/yum.conf`) and `/etc/yum.repos.d/*.repo`, the default is `1`.")
    .register();

    check::Check::new(
        "DNF_004",
        "DNF is configured with `localpkg_gpgcheck=1`",
        Severity::Low,
        vec!["dnf", "rhel", "server", "workstation"],
        || dnf::check_main_true("localpkg_gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("Packages installed from a local file (`dnf install ./package.rpm`) skip the signature verification by default, a downloaded package tampered with is installed as is.")
    .with_fix("In the `[main]` section of `/etc/dnf/dnf.conf` set: `localpkg_gpgcheck=1`")
    .register();
}
