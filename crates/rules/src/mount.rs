//! Filesystem mount points.
//!
//! Checks that sensitive directories are on their own partition, mounted with
//! restrictive options such as `nodev`, `nosuid` and `noexec`.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::mount;

/// Fix of the checks expecting `path` on its own filesystem.
fn fix_partition(path: &str) -> String {
    format!(
        "Create a dedicated partition or logical volume for `{}` and add it to `/etc/fstab`, then migrate the existing data and reboot.",
        path
    )
}

/// Fix of the checks expecting the mount option `option` on `path`.
fn fix_option(path: &str, option: &str) -> String {
    format!(
        "Add `{}` to the options of the `{}` entry in `/etc/fstab`, then `mount -o remount {}`.",
        option, path, path
    )
}

pub fn add_checks() {
    check::Check::new(
        "MNT_001",
        "Mount point `/boot` exists",
        Severity::Medium,
        vec!["mount", "server", "workstation"],
        || mount::check_mount_present("/boot"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/boot` partition allows it to be mounted read-only after boot, preventing attackers from modifying kernel or bootloader files.")
    .with_fix(&fix_partition("/boot"))
    .register();

    check::Check::new(
        "MNT_002",
        "Mount point `/tmp` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/tmp"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/tmp` filesystem prevents temporary file abuse from filling the root partition, protecting from potential DOS, and allows restrictive mount options like noexec.")
    .with_fix("Add a dedicated `/tmp` entry in `/etc/fstab` (a `tmpfs` is fine), or enable `systemctl enable tmp.mount`, then reboot.")
    .register();

    check::Check::new(
        "MNT_003",
        "Mount point `/home` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/home"),
        vec![mount::init_mounts],
    )
    .with_description(
        "A separate `/home` partition allows filesystem-specific security options like noexec.",
    )
    .with_fix(&fix_partition("/home"))
    .register();

    check::Check::new(
        "MNT_004",
        "Mount point `/var` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/var"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var` partition prevents variable data from filling the root filesystem and allows restrictive mount options like noexec.")
    .with_fix(&fix_partition("/var"))
    .register();

    check::Check::new(
        "MNT_005",
        "Mount point `/var/log` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/var/log"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var/log` partition ensures audit logs survive a full root filesystem and allows restrictive mount options.")
    .with_fix(&fix_partition("/var/log"))
    .register();

    check::Check::new(
        "MNT_006",
        "Mount point `/var/log/audit` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/var/log/audit"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var/log/audit` partition ensures audit logs survive disk exhaustion attacks and allows restrictive mount options.")
    .with_fix(&fix_partition("/var/log/audit"))
    .register();

    check::Check::new(
        "MNT_007",
        "Mount point `/var/tmp` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/var/tmp"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var/tmp` partition isolates large temporary files from `/tmp` and allows restrictive mount options.")
    .with_fix(&fix_partition("/var/tmp"))
    .register();

    check::Check::new(
        "MNT_008",
        "Mount point `/dev/shm` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        || mount::check_mount_present("/dev/shm"),
        vec![mount::init_mounts],
    )
    .with_description(
        "A separate `/dev/shm` mount allows restrictive options to prevent shared-memory abuse.",
    )
    .with_fix("Add `tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0` to `/etc/fstab`, then `mount -o remount /dev/shm`.")
    .register();

    check::Check::new(
        "MNT_020",
        "Mount option `nodev` is set for `/dev/shm`",
        Severity::High,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/dev/shm", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/dev/shm`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/dev/shm", "nodev"))
    .register();

    check::Check::new(
        "MNT_024",
        "Mount option `nodev` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/boot", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/boot`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/boot", "nodev"))
    .register();

    check::Check::new(
        "MNT_025",
        "Mount option `nosuid` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/boot", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/boot`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/boot", "nosuid"))
    .register();

    check::Check::new(
        "MNT_026",
        "Mount option `noexec` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/boot", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/boot`, blocking attackers from running malicious code placed in the boot partition.")
    .with_fix(&fix_option("/boot", "noexec"))
    .register();

    // TODO: optional
    check::Check::new(
        "MNT_027",
        "Mount option `noauto` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/boot", "noauto"),
        vec![mount::init_mounts],
    )
    .with_description("Require explicit mounting of `/boot`, reducing the window during which attackers can modify boot files. `/boot` is only needed during kernel updates.")
    .with_fix("Add `noauto` to the options of the `/boot` entry in `/etc/fstab`, and mount it only when updating the kernel or bootloader.")
    .register();

    check::Check::new(
        "MNT_028",
        "Mount option `nodev` is set for `/home`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/home", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/home`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/home", "nodev"))
    .register();

    check::Check::new(
        "MNT_029",
        "Mount option `nosuid` is set for `/home`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/home", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/home`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/home", "nosuid"))
    .register();

    // TODO: optional
    check::Check::new(
        "MNT_030",
        "Mount option `noexec` is set for `/home`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/home", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/home`, blocking attackers from running malicious code in user home directories. This may break some application that install directly in user's home directory, like development tools.")
    .with_fix(&fix_option("/home", "noexec"))
    .register();

    check::Check::new(
        "MNT_031",
        "Mount option `nodev` is set for `/tmp`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/tmp", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/tmp`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/tmp", "nodev"))
    .register();

    check::Check::new(
        "MNT_032",
        "Mount option `nosuid` is set for `/tmp`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/tmp", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/tmp`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/tmp", "nosuid"))
    .register();

    check::Check::new(
        "MNT_033",
        "Mount option `noexec` is set for `/tmp`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/tmp", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/tmp`, blocking attackers from downloading and running exploits in world-writable `/tmp`.")
    .with_fix(&fix_option("/tmp", "noexec"))
    .register();

    check::Check::new(
        "MNT_034",
        "Mount option `nodev` is set for `/var`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/var", "nodev"))
    .register();

    check::Check::new(
        "MNT_035",
        "Mount option `nosuid` is set for `/var`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/var", "nosuid"))
    .register();

    // TODO: optional
    check::Check::new(
        "MNT_036",
        "Mount option `noexec` is set for `/var`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/var", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/var`, blocking attackers from running malicious code in writable system directories.")
    .with_fix(&fix_option("/var", "noexec"))
    .register();

    check::Check::new(
        "MNT_037",
        "Mount option `nodev` is set for `/var/log`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/log", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var/log`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/var/log", "nodev"))
    .register();

    check::Check::new(
        "MNT_038",
        "Mount option `nosuid` is set for `/var/log`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/log", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var/log`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/var/log", "nosuid"))
    .register();

    check::Check::new(
        "MNT_039",
        "Mount option `noexec` is set for `/var/log`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/log", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/var/log`, blocking attackers from running malicious code disguised as log files.")
    .with_fix(&fix_option("/var/log", "noexec"))
    .register();

    check::Check::new(
        "MNT_040",
        "Mount option `nodev` is set for `/var/log/audit`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/log/audit", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var/log/audit`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/var/log/audit", "nodev"))
    .register();

    check::Check::new(
        "MNT_041",
        "Mount option `nosuid` is set for `/var/log/audit`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/log/audit", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var/log/audit`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/var/log/audit", "nosuid"))
    .register();

    check::Check::new(
        "MNT_042",
        "Mount option `noexec` is set for `/var/log/audit`",
        Severity::Medium,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/log/audit", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on the audit log partition, blocking attackers from running code in audit storage.")
    .with_fix(&fix_option("/var/log/audit", "noexec"))
    .register();

    check::Check::new(
        "MNT_043",
        "Mount option `nodev` is set for `/var/tmp`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/tmp", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var/tmp`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/var/tmp", "nodev"))
    .register();

    check::Check::new(
        "MNT_044",
        "Mount option `nosuid` is set for `/var/tmp`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/tmp", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var/tmp`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/var/tmp", "nosuid"))
    .register();

    check::Check::new(
        "MNT_045",
        "Mount option `noexec` is set for `/var/tmp`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/var/tmp", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/var/tmp`, blocking attackers from running exploits in world-writable `/var/tmp`.")
    .with_fix(&fix_option("/var/tmp", "noexec"))
    .register();

    check::Check::new(
        "MNT_046",
        "Mount option `nodev` is set for `/proc`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/proc", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/proc`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(&fix_option("/proc", "nodev"))
    .register();

    check::Check::new(
        "MNT_047",
        "Mount option `nosuid` is set for `/proc`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/proc", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/proc`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/proc", "nosuid"))
    .register();

    check::Check::new(
        "MNT_048",
        "Mount option `noexec` is set for `/proc`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/proc", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent execution on `/proc`, reinforcing the virtual filesystem against code execution attacks.")
    .with_fix(&fix_option("/proc", "noexec"))
    .register();

    // `hidepid=2` is not supported by systemd, breaks polkit, GDM, etc.
    // https://wiki.archlinux.org/title/Security#hidepid
    // https://github.com/systemd/systemd/issues/12955#issuecomment-508490893
    // https://github.com/systemd/systemd/issues/20848#issuecomment-930185888
    // check::Check::new(
    //     "MNT_049",
    //     "Mount option `hidepid=invisible` is set for `/proc`",
    //     vec![
    //         "mount",
    //         "fs",
    //         "mount_option",
    //         "paranoid",
    //         "server",
    //         "workstation",
    //     ],
    //     || mount::check_mount_option("/proc", "hidepid=invisible"),
    //     vec![mount::init_mounts],
    // )
    // .register();

    check::Check::new(
        "MNT_050",
        "Mount option `nosuid` is set for `/dev`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/dev", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/dev`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/dev", "nosuid"))
    .register();

    check::Check::new(
        "MNT_051",
        "Mount option `noexec` is set for `/dev`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        || mount::check_mount_option("/dev", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent execution of binaries on `/dev`, blocking attackers from running malicious code via device nodes.")
    .with_fix(&fix_option("/dev", "noexec"))
    .register();

    check::Check::new(
        "MNT_053",
        "Mount option `nosuid` is set for `/dev/shm`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/dev/shm", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/dev/shm`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(&fix_option("/dev/shm", "nosuid"))
    .register();

    check::Check::new(
        "MNT_054",
        "Mount option `noexec` is set for `/dev/shm`",
        Severity::High,
        vec![
            "mount",
            "fs",
            "mount_option",
            "CIS",
            "server",
            "workstation",
        ],
        || mount::check_mount_option("/dev/shm", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent execution of binaries on `/dev/shm`, blocking attackers from running exploits from shared memory. This could be used to bypass AV and EDR that scan files created on disk but may ignore files created in shared memory.")
    .with_fix(&fix_option("/dev/shm", "noexec"))
    .register();

    check::Check::new(
        "MNT_100",
        "`/` partition is encrypted with LUKS",
        Severity::Critical,
        vec![
            "mount",
            "fs",
            "encryption",
            "server",
            "workstation",
        ],
        || mount::check_luks_mount("/"),
        vec![mount::init_mounts],
    )
    .with_description("LUKS full disk encryption protects data at rest against physical access, theft, or improper disposal of storage media. Without it, an attacker with physical access to the disk can read sensitive data directly, bypassing all filesystem permissions and access controls. This is acceptable to leave unencrypted under specific context, for example a VM running on an hypervisor with an encrypted host disk is not an issue, an host with no sensitive data, or a diskless setup.")
    .with_fix("Re-encrypting an existing partition usually requires a backup and a reinstall, follow your distribution documentation to setup LUKS.")
    .register();
}
