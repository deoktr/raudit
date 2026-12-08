//! APT package manager configuration.
//!
//! Checks the APT settings that keep package downloads authenticated and the
//! installed package set minimal.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::{apt, base};

// TODO: add checks on /etc/apt/keyrings directory allowing for missing
// TODO: add checks about 'Check-Date', 'Max-FutureTime', 'Check-Valid-Until',
// 'AllowTLS' and others?

pub fn add_checks() {
    check::Check::new(
        "APT_001",
        "APT is configured with `Acquire::http::AllowRedirect` = `false`",
        Severity::Medium,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("Acquire::http::AllowRedirect", false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Disabling HTTP redirects prevents man-in-the-middle attacks that could redirect package downloads to malicious servers.")
    .with_fix("In `/etc/apt/apt.conf` add: `Acquire::http::AllowRedirect \"false\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_002",
        "APT is configured with `APT::Get::AllowUnauthenticated` = `false`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("APT::Get::AllowUnauthenticated", false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Blocks installation of packages without proper authentication.")
    .with_fix("In `/etc/apt/apt.conf` add: `APT::Get::AllowUnauthenticated \"false\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_003",
        "APT is configured with `APT::Periodic::AutocleanInterval` = `7`",
        Severity::Low,
        vec!["apt", "server", "workstation"],
        || apt::check_apt("APT::Periodic::AutocleanInterval", "7"),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Automatically cleans package cache every 7 days, reducing disk space usage and potential stale package vulnerabilities.")
    .with_fix("In `/etc/apt/apt.conf` add: `APT::Periodic::AutocleanInterval \"7\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_004",
        "APT is configured with `APT::Get::AutomaticRemove` = `true`",
        Severity::Low,
        vec!["apt", "workstation"],
        || apt::check_apt_bool("APT::Get::AutomaticRemove", true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Automatically removes orphaned packages that are no longer needed, reducing the number of installed packages and the attack surface.")
    .with_fix("In `/etc/apt/apt.conf` add: `APT::Get::AutomaticRemove \"true\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_005",
        "APT is configured with `APT::Install-Recommends` = `false`",
        Severity::Medium,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("APT::Install-Recommends", false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(
        "Prevents automatic installation of recommended packages, minimizing attack surface.",
    )
    .with_fix("In `/etc/apt/apt.conf` add: `APT::Install-Recommends \"false\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_006",
        "APT is configured with `APT::Install-Suggests` = `false`",
        Severity::Medium,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("APT::Install-Suggests", false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(
        "Prevents automatic installation of suggested packages, minimizing attack surface.",
    )
    .with_fix("In `/etc/apt/apt.conf` add: `APT::Install-Suggests \"false\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_007",
        "APT is configured with `Acquire::AllowInsecureRepositories` = `false`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("Acquire::AllowInsecureRepositories", false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Blocks use of repositories without valid cryptographic signatures, preventing installation of tampered packages.")
    .with_fix("In `/etc/apt/apt.conf` add: `Acquire::AllowInsecureRepositories \"false\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_008",
        "APT is configured with `Acquire::AllowDowngradeToInsecureRepositories` = `false`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("Acquire::AllowDowngradeToInsecureRepositories", false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents downgrading a previously authenticated repository to an insecure one, blocking a potential supply chain attack vector.")
    .with_fix(
        "In `/etc/apt/apt.conf` add: `Acquire::AllowDowngradeToInsecureRepositories \"false\";`",
    )
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_009",
        "APT is configured with `APT::Sandbox::Seccomp` = `true`",
        Severity::Medium,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool("APT::Sandbox::Seccomp", true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Enables Seccomp sandboxing for package management, providing additional process isolation.")
    .with_fix("In `/etc/apt/apt.conf` add: `APT::Sandbox::Seccomp \"true\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    // unattended-upgrade
    check::Check::new(
        "APT_010",
        "APT is configured with `Unattended-Upgrade::Remove-Unused-Dependencies` = `true`",
        Severity::Medium,
        vec!["apt", "workstation", "unattended-upgrade"],
        || apt::check_apt_bool("Unattended-Upgrade::Remove-Unused-Dependencies", true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Automatically removes unused dependencies, minimizing attack surface.")
    .with_fix("Install apt unattended-upgrade. In `/etc/apt/apt.conf` add: `Unattended-Upgrade::Remove-Unused-Dependencies \"true\";`")
    .with_link("https://wiki.debian.org/PeriodicUpdates")
    .register();

    check::Check::new(
        "APT_011",
        "APT is configured with `Unattended-Upgrade::Remove-Unused-Kernel-Packages` = `true`",
        Severity::Medium,
        vec!["apt", "workstation", "unattended-upgrade"],
        || apt::check_apt_bool("Unattended-Upgrade::Remove-Unused-Kernel-Packages", true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Automatically removes unused kernel packages, minimizing attack surface.")
    .with_fix("Install apt unattended-upgrade. In `/etc/apt/apt.conf` add: `Unattended-Upgrade::Remove-Unused-Kernel-Packages \"true\";`")
    .with_link("https://wiki.debian.org/PeriodicUpdates")
    .register();

    // fs
    check::Check::new(
        "APT_100",
        "/etc/apt/sources.list file has permissions 644",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_permission("/etc/apt/sources.list", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents unauthorized modification of package repositories. Could be exploited to download packages from attacker controlled servers.")
    .with_fix("chmod 644 /etc/apt/sources.list")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_101",
        "/etc/apt/sources.list is owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_owner_id("/etc/apt/sources.list", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents unauthorized modification of package repositories. Could be exploited to download packages from attacker controlled servers.")
    .with_fix("chown root:root /etc/apt/sources.list")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_102",
        "All /etc/apt/sources.list.d/ files have permissions 644",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_permission("/etc/apt/sources.list.d/", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents unauthorized modification of package repositories. Could be exploited to download packages from attacker controlled servers.")
    .with_fix("chmod -R 644 /etc/apt/sources.list.d/*")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_103",
        "All /etc/apt/sources.list.d/ files are owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_owner_id("/etc/apt/sources.list.d/", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents unauthorized modification of package repositories. Could be exploited to download packages from attacker controlled servers.")
    .with_fix("chown -R root:root /etc/apt/sources.list.d/*")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_104",
        "/etc/apt/apt.conf file has permissions 644",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_permission_ignore_missing("/etc/apt/apt.conf", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Could be exploited to modify package installation behavior, and could lead to a wide range of impacts.")
    .with_fix("chmod 644 /etc/apt/apt.conf")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_105",
        "/etc/apt/apt.conf is owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_owner_id_ignore_missing("/etc/apt/apt.conf", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Could be exploited to modify package installation behavior, and could lead to a wide range of impacts.")
    .with_fix("chown root:root /etc/apt/apt.conf")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_106",
        "All /etc/apt/apt.conf.d/ files have permissions 644",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_permission("/etc/apt/apt.conf.d/", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Could be exploited to modify package installation behavior, and could lead to a wide range of impacts.")
    .with_fix("chmod -R 644 /etc/apt/apt.conf.d/*")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_107",
        "All /etc/apt/apt.conf.d/ files are owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_owner_id("/etc/apt/apt.conf.d/", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Could be exploited to modify package installation behavior, and could lead to a wide range of impacts.")
    .with_fix("chown -R root:root /etc/apt/apt.conf.d/*")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();
}
