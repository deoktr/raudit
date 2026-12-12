//! APT package manager configuration.
//!
//! Checks the APT settings that keep package downloads authenticated and the
//! installed package set minimal.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::{apt, base};

const KEYRING_DESC: &str = "Could be exploited to replace a repository signing key, allowing malicious packages to be installed as trusted.";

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

    check::Check::new(
        "APT_012",
        "APT is configured with `Acquire::Check-Valid-Until` = `true`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool_or_default("Acquire::Check-Valid-Until", true, true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Rejects repository metadata past its `Valid-Until` date, preventing replay and freeze attacks that serve stale signed metadata to hide security updates. Secure by default, a missing key passes.")
    .with_fix("In `/etc/apt/apt.conf` remove the key or set: `Acquire::Check-Valid-Until \"true\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_013",
        "APT is configured with `Acquire::Check-Date` = `true`",
        Severity::Medium,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool_or_default("Acquire::Check-Date", true, true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Rejects repository metadata dated in the future, protecting the `Valid-Until` freshness checks from clock manipulation. Secure by default, a missing key passes.")
    .with_fix("In `/etc/apt/apt.conf` remove the key or set: `Acquire::Check-Date \"true\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_014",
        "APT is configured with `Acquire::AllowWeakRepositories` = `false`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool_or_default("Acquire::AllowWeakRepositories", false, false),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Rejects repositories signed only with weak algorithms (like SHA1), which could be forged. Secure by default, a missing key passes.")
    .with_fix("In `/etc/apt/apt.conf` remove the key or set: `Acquire::AllowWeakRepositories \"false\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_015",
        "APT is configured with `Acquire::https::Verify-Peer` = `true`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool_or_default("Acquire::https::Verify-Peer", true, true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Verifies the TLS certificate of HTTPS repositories, preventing man-in-the-middle attacks. Secure by default, a missing key passes.")
    .with_fix("In `/etc/apt/apt.conf` remove the key or set: `Acquire::https::Verify-Peer \"true\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_016",
        "APT is configured with `Acquire::https::Verify-Host` = `true`",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || apt::check_apt_bool_or_default("Acquire::https::Verify-Host", true, true),
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Verifies the hostname in the TLS certificate of HTTPS repositories, preventing man-in-the-middle attacks. Secure by default, a missing key passes.")
    .with_fix("In `/etc/apt/apt.conf` remove the key or set: `Acquire::https::Verify-Host \"true\";`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_017",
        "No APT source disables authentication or freshness checks",
        Severity::High,
        vec!["apt", "server", "workstation"],
        apt::check_sources_insecure_options,
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Source options like `trusted=yes`, `allow-insecure=yes`, `allow-weak=yes` or `check-valid-until=no` bypass signature or freshness checks for that repository, allowing tampered packages to be installed.")
    .with_fix("Remove `trusted`, `allow-insecure`, `allow-weak`, `allow-downgrade-to-insecure`, `check-valid-until` and `check-date` options from `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*`, and use `signed-by` with the repository key instead.")
    .with_link("https://manpages.debian.org/trixie/apt/sources.list.5.en.html")
    .register();

    // unattended-upgrade
    check::Check::new(
        "APT_018",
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
        "APT_019",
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

    check::Check::new(
        "APT_020",
        "APT sources are restricted to their signing keys with `signed-by`",
        Severity::Medium,
        vec!["apt", "CIS", "server", "workstation"],
        apt::check_sources_signed_by,
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Without `signed-by`, a repository is verified against every key of the global keyrings (`/etc/apt/trusted.gpg` and `/etc/apt/trusted.gpg.d/`): the key of any third-party repository can sign packages that replace the ones of the distribution. `signed-by` limits each repository to its own keyring, or key fingerprints, and a keyring file that does not exist makes the repository fail its verification. Every enabled source of `/etc/apt/sources.list` and `/etc/apt/sources.list.d/*.{list,sources}` is checked, an inline key in a deb822 `Signed-By` field passes.")
    .with_fix("Store each repository key in its own keyring under `/etc/apt/keyrings/` (or `/usr/share/keyrings/` for the distribution packages), then add `[signed-by=/etc/apt/keyrings/<name>.gpg]` to the one-line entries, or `Signed-By: /etc/apt/keyrings/<name>.gpg` to the deb822 stanzas. Move the third-party keys out of `/etc/apt/trusted.gpg.d/`.")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_021",
        "No APT security update is pending",
        Severity::High,
        vec!["apt", "CIS", "server", "workstation"],
        apt::check_security_updates,
        vec![],
    )
    .skip_when(apt::skip_no_apt_live)
    .with_description("Security updates fix vulnerabilities that are public, often with an exploit available. `apt-get --simulate dist-upgrade` lists the upgrades, those coming from a security archive (`*-security`) are reported. The result depends on the package lists of the last `apt update`, which apt-daily refreshes. Only the running host is checked, the check is skipped with `--root`.")
    .with_fix("`apt update && apt upgrade`, then reboot if the kernel or a core library was updated.")
    .with_link("https://wiki.debian.org/DebianSecurity")
    .register();

    check::Check::new(
        "APT_022",
        "Unattended upgrades are enabled",
        Severity::Medium,
        vec!["apt", "CIS", "server", "workstation", "unattended-upgrade"],
        apt::check_unattended_upgrades,
        vec![apt::init_apt_config],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Without automatic updates, security fixes are only installed when an administrator thinks of it, the window of exposure to published vulnerabilities grows with every forgotten host. `unattended-upgrades` installs the updates of the security archive every day: it must be installed, `APT::Periodic::Update-Package-Lists` and `APT::Periodic::Unattended-Upgrade` set to a value above 0, and `apt-daily-upgrade.timer` enabled (or `/etc/cron.daily/apt-compat` on systems without systemd). Updates can restart services.")
    .with_fix("`apt install unattended-upgrades`, then `dpkg-reconfigure -plow unattended-upgrades`, which writes `APT::Periodic::Update-Package-Lists \"1\";` and `APT::Periodic::Unattended-Upgrade \"1\";` to `/etc/apt/apt.conf.d/20auto-upgrades`, and `systemctl enable --now apt-daily.timer apt-daily-upgrade.timer`.")
    .with_link("https://wiki.debian.org/PeriodicUpdates")
    .register();

    // fs
    check::Check::new(
        "APT_100",
        "/etc/apt/sources.list file has permissions 644",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_permission_ignore_missing("/etc/apt/sources.list", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents unauthorized modification of package repositories. Could be exploited to download packages from attacker controlled servers.")
    .with_fix("`chmod 644 /etc/apt/sources.list`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_101",
        "/etc/apt/sources.list is owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_owner_id_ignore_missing("/etc/apt/sources.list", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description("Prevents unauthorized modification of package repositories. Could be exploited to download packages from attacker controlled servers.")
    .with_fix("`chown root:root /etc/apt/sources.list`")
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
    .with_fix("`chmod -R 644 /etc/apt/sources.list.d/*`")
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
    .with_fix("`chown -R root:root /etc/apt/sources.list.d/*`")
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
    .with_fix("`chmod 644 /etc/apt/apt.conf`")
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
    .with_fix("`chown root:root /etc/apt/apt.conf`")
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
    .with_fix("`chmod -R 644 /etc/apt/apt.conf.d/*`")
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
    .with_fix("`chown -R root:root /etc/apt/apt.conf.d/*`")
    .with_link("https://wiki.debian.org/SecureApt")
    .register();

    check::Check::new(
        "APT_108",
        "/etc/apt/keyrings/ directory has permissions 755 or stricter",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_permission_or_stricter_ignore_missing("/etc/apt/keyrings", 0o755),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chmod 755 /etc/apt/keyrings`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_109",
        "/etc/apt/keyrings/ directory is owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_owner_id_ignore_missing("/etc/apt/keyrings", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chown root:root /etc/apt/keyrings`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_110",
        "All /etc/apt/keyrings/ files have permissions 644 or stricter",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_permission_or_stricter_ignore_missing("/etc/apt/keyrings/", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chmod 644 /etc/apt/keyrings/*`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_111",
        "All /etc/apt/keyrings/ files are owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_owner_id_ignore_missing("/etc/apt/keyrings/", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chown root:root /etc/apt/keyrings/*`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_112",
        "/etc/apt/trusted.gpg.d/ directory has permissions 755 or stricter",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_permission_or_stricter_ignore_missing("/etc/apt/trusted.gpg.d", 0o755),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chmod 755 /etc/apt/trusted.gpg.d`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_113",
        "/etc/apt/trusted.gpg.d/ directory is owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_owner_id_ignore_missing("/etc/apt/trusted.gpg.d", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chown root:root /etc/apt/trusted.gpg.d`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_114",
        "All /etc/apt/trusted.gpg.d/ files have permissions 644 or stricter",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || {
            base::check_dir_files_permission_or_stricter_ignore_missing(
                "/etc/apt/trusted.gpg.d/",
                0o644,
            )
        },
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chmod 644 /etc/apt/trusted.gpg.d/*`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_115",
        "All /etc/apt/trusted.gpg.d/ files are owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_dir_files_owner_id_ignore_missing("/etc/apt/trusted.gpg.d/", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chown root:root /etc/apt/trusted.gpg.d/*`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_116",
        "/etc/apt/trusted.gpg file has permissions 644 or stricter",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_permission_or_stricter_ignore_missing("/etc/apt/trusted.gpg", 0o644),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chmod 644 /etc/apt/trusted.gpg`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();

    check::Check::new(
        "APT_117",
        "/etc/apt/trusted.gpg is owned by root",
        Severity::High,
        vec!["apt", "server", "workstation"],
        || base::check_file_owner_id_ignore_missing("/etc/apt/trusted.gpg", 0, 0),
        vec![],
    )
    .skip_when(apt::skip_no_apt)
    .with_description(KEYRING_DESC)
    .with_fix("`chown root:root /etc/apt/trusted.gpg`")
    .with_link("https://wiki.debian.org/DebianRepository/UseThirdParty")
    .register();
}
