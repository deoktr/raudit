//! DNF and YUM package managers.
//!
//! Checks that packages and repository metadata are authenticated.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::dnf;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "DNF_001",
        "DNF is configured with `gpgcheck=1`",
        Severity::High,
        vec!["dnf", "rhel", "server", "workstation"],
        |ctx| dnf::check_main_true(ctx, "gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("Without signature verification, a compromised mirror or an on-path attacker can serve modified packages that are installed and run as root.")
    .with_fix("In the `[main]` section of `/etc/dnf/dnf.conf` (or `/etc/yum.conf`) set: `gpgcheck=1`")
    .with_link("https://dnf.readthedocs.io/en/latest/conf_ref.html")
    .register(r);

    check::Check::new(
        "DNF_002",
        "DNF repositories do not disable `gpgcheck`",
        Severity::High,
        vec!["dnf", "rhel", "server", "workstation"],
        |ctx| dnf::check_repos_not_false(ctx, "gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("A repository setting overrides `[main]`: packages of an enabled repository with `gpgcheck=0` are installed without signature verification.")
    .with_fix("Set `gpgcheck=1` and `gpgkey=` to the repository signing key in each enabled repository of `/etc/yum.repos.d/*.repo`, or disable the repository with `enabled=0`.")
    .register(r);

    check::Check::new(
        "DNF_003",
        "DNF does not disable TLS certificate verification",
        Severity::Medium,
        vec!["dnf", "rhel", "server", "workstation"],
        |ctx| dnf::check_not_false(ctx, "sslverify"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("With `sslverify=0`, any server can impersonate an HTTPS repository: an on-path attacker can serve stale metadata to withhold security updates, and modified packages when `gpgcheck` is disabled too.")
    .with_fix("Remove `sslverify=0` from `/etc/dnf/dnf.conf` (or `/etc/yum.conf`) and `/etc/yum.repos.d/*.repo`, the default is `1`.")
    .register(r);

    check::Check::new(
        "DNF_004",
        "DNF is configured with `localpkg_gpgcheck=1`",
        Severity::Low,
        vec!["dnf", "rhel", "server", "workstation"],
        |ctx| dnf::check_main_true(ctx, "localpkg_gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("Packages installed from a local file (`dnf install ./package.rpm`) skip the signature verification by default, a downloaded package tampered with is installed as is.")
    .with_fix("In the `[main]` section of `/etc/dnf/dnf.conf` set: `localpkg_gpgcheck=1`")
    .register(r);

    check::Check::new(
        "DNF_005",
        "DNF repositories have a GPG key configured",
        Severity::Medium,
        vec!["dnf", "CIS", "rhel", "server", "workstation"],
        dnf::check_repos_gpgkey,
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("`gpgkey` lists the keys DNF imports to verify the packages of a repository. Without it, the packages are verified against every key already in the RPM database, so a repository can ship packages signed by the key of another one, and the first install from a new repository fails or prompts to trust an unknown key. A local `file://` key that does not exist makes the verification fail. Every enabled repository of `/etc/yum.repos.d/*.repo` is checked, keys with a DNF variable (`$releasever`) are not resolved.")
    .with_fix("Set `gpgkey=` to the signing key of the repository (for example `gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release`) in each enabled repository of `/etc/yum.repos.d/*.repo`, after verifying the key fingerprint with the vendor, or disable the repository with `enabled=0`.")
    .with_link("https://dnf.readthedocs.io/en/latest/conf_ref.html")
    .register(r);

    check::Check::new(
        "DNF_006",
        "DNF repositories are configured with `repo_gpgcheck=1`",
        Severity::Low,
        vec!["dnf", "CIS", "rhel", "server", "workstation"],
        |ctx| dnf::check_repos_effective_true(ctx, "repo_gpgcheck"),
        vec![dnf::init_dnf_config],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("`gpgcheck` only verifies the packages, `repo_gpgcheck` also verifies the signature of the repository metadata (`repomd.xml`). Without it a mirror or an on-path attacker can serve old metadata, holding back security updates, or list packages the repository never published. The value of each enabled repository is checked, the `[main]` one applies to the repositories that do not set it. Some repositories do not sign their metadata, enabling it there breaks their updates.")
    .with_fix("In the `[main]` section of `/etc/dnf/dnf.conf` set `repo_gpgcheck=1`, and remove `repo_gpgcheck=0` from the repositories of `/etc/yum.repos.d/*.repo` that sign their metadata.")
    .with_link("https://dnf.readthedocs.io/en/latest/conf_ref.html")
    .register(r);

    check::Check::new(
        "DNF_007",
        "No DNF security update is pending",
        Severity::High,
        vec!["dnf", "CIS", "rhel", "server", "workstation"],
        dnf::check_security_updates,
        vec![],
    )
    .skip_when(dnf::skip_no_dnf_live)
    .with_description("Security updates fix vulnerabilities that are public, often with an exploit available. `dnf check-update --security` lists the installed packages with a security advisory fix available, it refreshes the repository metadata when expired, so the repositories must be reachable. Only the running host is checked, the check is skipped with `--root`.")
    .with_fix("`dnf upgrade --security`, or `dnf upgrade` to install every update, then reboot if the kernel or a core library was updated.")
    .register(r);

    check::Check::new(
        "DNF_008",
        "DNF installs updates automatically",
        Severity::Medium,
        vec!["dnf", "CIS", "rhel", "server", "workstation"],
        dnf::check_automatic_updates,
        vec![],
    )
    .skip_when(dnf::skip_no_dnf)
    .with_description("Without automatic updates, security fixes are only installed when an administrator thinks of it, the window of exposure to published vulnerabilities grows with every forgotten host. `dnf-automatic` installs the updates on a timer: `dnf-automatic-install.timer`, or `dnf-automatic.timer` (`dnf5-automatic.timer` with dnf 5) with `apply_updates = yes` in `/etc/dnf/automatic.conf`, the default only downloads them. Updates can restart services, `upgrade_type = security` limits them to security fixes.")
    .with_fix("`dnf install dnf-automatic`, set `apply_updates = yes` (and `upgrade_type = security` to only install security fixes) in the `[commands]` section of `/etc/dnf/automatic.conf`, then `systemctl enable --now dnf-automatic.timer`.")
    .with_link("https://dnf.readthedocs.io/en/latest/automatic.html")
    .register(r);
}
