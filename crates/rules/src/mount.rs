//! Filesystem mount points.
//!
//! Checks that sensitive directories are on their own partition, mounted with
//! restrictive options such as `nodev`, `nosuid` and `noexec`.

use raudit_core::check;
use raudit_core::check::Registry;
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

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "MNT_001",
        "Mount point `/boot` exists",
        Severity::Medium,
        vec!["mount", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/boot"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/boot` partition allows it to be mounted read-only after boot, preventing attackers from modifying kernel or bootloader files.")
    .with_fix(fix_partition("/boot"))
    .register(r);

    check::Check::new(
        "MNT_002",
        "Mount point `/tmp` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/tmp"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/tmp` filesystem prevents temporary file abuse from filling the root partition, protecting from potential DOS, and allows restrictive mount options like noexec.")
    .with_fix("Add a dedicated `/tmp` entry in `/etc/fstab` (a `tmpfs` is fine), or enable `systemctl enable tmp.mount`, then reboot.")
    .register(r);

    check::Check::new(
        "MNT_003",
        "Mount point `/home` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/home"),
        vec![mount::init_mounts],
    )
    .with_description(
        "A separate `/home` partition allows filesystem-specific security options like noexec.",
    )
    .with_fix(fix_partition("/home"))
    .register(r);

    check::Check::new(
        "MNT_004",
        "Mount point `/var` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/var"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var` partition prevents variable data from filling the root filesystem and allows restrictive mount options like noexec.")
    .with_fix(fix_partition("/var"))
    .register(r);

    check::Check::new(
        "MNT_005",
        "Mount point `/var/log` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/var/log"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var/log` partition ensures audit logs survive a full root filesystem and allows restrictive mount options.")
    .with_fix(fix_partition("/var/log"))
    .register(r);

    check::Check::new(
        "MNT_006",
        "Mount point `/var/log/audit` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/var/log/audit"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var/log/audit` partition ensures audit logs survive disk exhaustion attacks and allows restrictive mount options.")
    .with_fix(fix_partition("/var/log/audit"))
    .register(r);

    check::Check::new(
        "MNT_007",
        "Mount point `/var/tmp` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/var/tmp"),
        vec![mount::init_mounts],
    )
    .with_description("A separate `/var/tmp` partition isolates large temporary files from `/tmp` and allows restrictive mount options.")
    .with_fix(fix_partition("/var/tmp"))
    .register(r);

    check::Check::new(
        "MNT_008",
        "Mount point `/dev/shm` exists",
        Severity::Medium,
        vec!["mount", "fs", "CIS", "server", "workstation"],
        |ctx| mount::check_mount_present(ctx, "/dev/shm"),
        vec![mount::init_mounts],
    )
    .with_description(
        "A separate `/dev/shm` mount allows restrictive options to prevent shared-memory abuse.",
    )
    .with_fix("Add `tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0` to `/etc/fstab`, then `mount -o remount /dev/shm`.")
    .register(r);

    check::Check::new(
        "MNT_020",
        "Mount option `nodev` is set for `/dev/shm`",
        Severity::High,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/dev/shm", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/dev/shm`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/dev/shm", "nodev"))
    .register(r);

    check::Check::new(
        "MNT_024",
        "Mount option `nodev` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/boot", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/boot`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/boot", "nodev"))
    .register(r);

    check::Check::new(
        "MNT_025",
        "Mount option `nosuid` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/boot", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/boot`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/boot", "nosuid"))
    .register(r);

    check::Check::new(
        "MNT_026",
        "Mount option `noexec` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/boot", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/boot`, blocking attackers from running malicious code placed in the boot partition.")
    .with_fix(fix_option("/boot", "noexec"))
    .register(r);

    // TODO: optional
    check::Check::new(
        "MNT_027",
        "Mount option `noauto` is set for `/boot`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/boot", "noauto"),
        vec![mount::init_mounts],
    )
    .with_description("Require explicit mounting of `/boot`, reducing the window during which attackers can modify boot files. `/boot` is only needed during kernel updates.")
    .with_fix("Add `noauto` to the options of the `/boot` entry in `/etc/fstab`, and mount it only when updating the kernel or bootloader.")
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/home", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/home`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/home", "nodev"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/home", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/home`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/home", "nosuid"))
    .register(r);

    // TODO: optional
    check::Check::new(
        "MNT_030",
        "Mount option `noexec` is set for `/home`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/home", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/home`, blocking attackers from running malicious code in user home directories. This may break some application that install directly in user's home directory, like development tools.")
    .with_fix(fix_option("/home", "noexec"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/tmp", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/tmp`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/tmp", "nodev"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/tmp", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/tmp`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/tmp", "nosuid"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/tmp", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/tmp`, blocking attackers from downloading and running exploits in world-writable `/tmp`.")
    .with_fix(fix_option("/tmp", "noexec"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/var", "nodev"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/var", "nosuid"))
    .register(r);

    // TODO: optional
    check::Check::new(
        "MNT_036",
        "Mount option `noexec` is set for `/var`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/var", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/var`, blocking attackers from running malicious code in writable system directories.")
    .with_fix(fix_option("/var", "noexec"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/log", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var/log`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/var/log", "nodev"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/log", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var/log`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/var/log", "nosuid"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/log", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/var/log`, blocking attackers from running malicious code disguised as log files.")
    .with_fix(fix_option("/var/log", "noexec"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/log/audit", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var/log/audit`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/var/log/audit", "nodev"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/log/audit", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var/log/audit`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/var/log/audit", "nosuid"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/log/audit", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on the audit log partition, blocking attackers from running code in audit storage.")
    .with_fix(fix_option("/var/log/audit", "noexec"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/tmp", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/var/tmp`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/var/tmp", "nodev"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/tmp", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/var/tmp`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/var/tmp", "nosuid"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/var/tmp", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent direct execution of binaries on `/var/tmp`, blocking attackers from running exploits in world-writable `/var/tmp`.")
    .with_fix(fix_option("/var/tmp", "noexec"))
    .register(r);

    check::Check::new(
        "MNT_046",
        "Mount option `nodev` is set for `/proc`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/proc", "nodev"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent device node creation on `/proc`, blocking attackers from creating block devices to bypass filesystem access controls.")
    .with_fix(fix_option("/proc", "nodev"))
    .register(r);

    check::Check::new(
        "MNT_047",
        "Mount option `nosuid` is set for `/proc`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/proc", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/proc`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/proc", "nosuid"))
    .register(r);

    check::Check::new(
        "MNT_048",
        "Mount option `noexec` is set for `/proc`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/proc", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent execution on `/proc`, reinforcing the virtual filesystem against code execution attacks.")
    .with_fix(fix_option("/proc", "noexec"))
    .register(r);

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
    // .register(r);

    check::Check::new(
        "MNT_050",
        "Mount option `nosuid` is set for `/dev`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/dev", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/dev`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/dev", "nosuid"))
    .register(r);

    check::Check::new(
        "MNT_051",
        "Mount option `noexec` is set for `/dev`",
        Severity::Medium,
        vec!["mount", "fs", "mount_option", "server", "workstation"],
        |ctx| mount::check_mount_option(ctx, "/dev", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent execution of binaries on `/dev`, blocking attackers from running malicious code via device nodes.")
    .with_fix(fix_option("/dev", "noexec"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/dev/shm", "nosuid"),
        vec![mount::init_mounts],
    )
    .with_description(
        "Ignore SUID bits on `/dev/shm`, preventing attackers from exploiting setuid binaries.",
    )
    .with_fix(fix_option("/dev/shm", "nosuid"))
    .register(r);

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
        |ctx| mount::check_mount_option(ctx, "/dev/shm", "noexec"),
        vec![mount::init_mounts],
    )
    .with_description("Prevent execution of binaries on `/dev/shm`, blocking attackers from running exploits from shared memory. This could be used to bypass AV and EDR that scan files created on disk but may ignore files created in shared memory.")
    .with_fix(fix_option("/dev/shm", "noexec"))
    .register(r);
}
