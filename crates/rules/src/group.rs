//! Groups (`/etc/group` and `/etc/gshadow`).
//!
//! Checks the group database for passwords, duplicates and privileged
//! memberships, and the permissions of its files.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{base, group, users};

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "GRP_001",
        "`/etc/gshadow` has no usable group password",
        Severity::High,
        vec!["group", "server", "workstation"],
        group::no_usable_gshadow_passwords,
        vec![],
    )
    .with_description("A group password stored in `/etc/gshadow` lets any holder switch into the group via `newgrp`, expanding lateral movement. Every entry must have its password field locked (`!`/`*`, what `gpasswd -r` produces) or empty, the file may also be absent, so this attack vector does not exist.")
    .with_fix("Lock every group password via `gpasswd -r <group>`, or remove `/etc/gshadow`.")
    .register(r);

    check::Check::new(
        "GRP_002",
        "No group has a password set",
        Severity::High,
        vec!["group", "server", "workstation"],
        group::no_password_in_group,
        vec![group::init_group],
    )
    .with_description("A password in `/etc/group` lets any user with that password assume the group's privileges via `newgrp`, bypassing the membership list, turning the group hash into a shared lateral-movement credential as soon as it leaks.")
    .with_fix("Remove passwords from groups via `gpasswd -r <group>`.")
    .register(r);

    check::Check::new(
        "GRP_003",
        "Only root has GID 0",
        Severity::High,
        vec!["group", "server", "workstation"],
        group::one_gid_zero,
        vec![group::init_group],
    )
    .with_description("A second group with GID 0 is privilege-equivalent to `root` for filesystem and IPC ACLs. An attacker who creates one or who pivots into membership gains root-level group access without ever being root.")
    .with_fix("Remove or renumber any non-`root` group with GID 0 via `groupmod -g <new-gid> <name>`, investigate how it was created.")
    .register(r);

    check::Check::new(
        "GRP_004",
        "No duplicate GIDs exist",
        Severity::Medium,
        vec!["group", "server", "workstation"],
        group::no_dup_gid,
        vec![group::init_group],
    )
    .with_description("Two group names sharing one GID makes audit logs and ACL decisions ambiguous: a file owned by GID X cannot be reliably attributed to one group, hiding privilege relationships and complicating forensics.")
    .with_fix("Renumber duplicates via `groupmod -g <new-gid> <name>`.")
    .register(r);

    check::Check::new(
        "GRP_005",
        "No duplicate group names exist",
        Severity::Medium,
        vec!["group", "server", "workstation"],
        group::no_dup_name,
        vec![group::init_group],
    )
    .with_description(
        "Duplicate group names indicate manual editing of `/etc/group` or a corrupt name service.",
    )
    .with_fix("Edit `/etc/group` (with `vigr`) to remove or rename the duplicate.")
    .register(r);

    check::Check::new(
        "GRP_006",
        "`shadow` group is empty",
        Severity::Medium,
        vec!["group", "CIS", "STIG", "server", "workstation"],
        |ctx| group::no_members(ctx, "shadow"),
        vec![group::init_group],
    )
    .with_description("Members of the `shadow` group can read `/etc/shadow` and crack account's password hash. Membership should be empty so no non-root account holds that capability.")
    .with_fix("Remove all members from the `shadow` group via `gpasswd -d <user> shadow`.")
    .register(r);

    check::Check::new(
        "GRP_100",
        "`/etc/group` file owner is `root:root`",
        Severity::High,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/group", 0, 0),
        vec![],
    )
    .with_description("If `/etc/group` is owned by a non-root user, that user can edit group membership and silently grant themselves any group's privileges, including `wheel`, `sudo`, or `docker`, each of which leads to root.")
    .with_fix("`chown root:root /etc/group`")
    .register(r);

    check::Check::new(
        "GRP_101",
        "`/etc/group` file has permissions `644`",
        Severity::High,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| base::check_file_permission(ctx, "/etc/group", 0o644),
        vec![],
    )
    .with_description("Permissions wider than 0644 let unprivileged users modify group membership. Tighter than 0644 breaks userland tools that expect to read group names. 0644 is the only safe value.")
    .with_fix("`chmod 644 /etc/group`")
    .register(r);

    check::Check::new(
        "GRP_102",
        "`/etc/gshadow` file owner is correct or file is missing",
        Severity::Medium,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| {
            base::check_file_owner_id_ignore_missing(ctx,
                "/etc/gshadow",
                0,
                users::shadow_files_gid(ctx),
            )
        },
        vec![],
    )
    .with_description("Wrong ownershoip of `/etc/gshadow` leaks group password hashes (when present) for offline cracking and exposes sensitive group elevation policy.")
    .with_fix("With a `shadow` group (Debian, Alpine, ...): `chown root:shadow /etc/gshadow`\nWithout: `chown root:root /etc/gshadow`")
    .register(r);

    check::Check::new(
        "GRP_103",
        "`/etc/gshadow` file permissions are correct or file is missing",
        Severity::High,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| {
            base::check_file_permission_or_stricter_ignore_missing(ctx,
                "/etc/gshadow",
                users::shadow_files_mode(ctx),
            )
        },
        vec![],
    )
    .with_description("World- or group-readable `/etc/gshadow` leaks group password hashes (when present) for offline cracking and exposes sensitive group elevation policy.")
    .with_fix("With a `shadow` group (Debian, Alpine, ...): `chmod 640 /etc/gshadow`\nWithout: `chmod 600 /etc/gshadow` (or `000`)")
    .register(r);

    check::Check::new(
        "GRP_104",
        "`/etc/gshadow-` file owner is correct or file is missing",
        Severity::Medium,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| {
            base::check_file_owner_id_ignore_missing(ctx,
                "/etc/gshadow-",
                0,
                users::shadow_files_gid(ctx),
            )
        },
        vec![],
    )
    .with_description("`/etc/gshadow-` is the previous-generation backup of gshadow, if its ownership is wrong, an attacker can recover group hashes and policy from the backup that the live file no longer reveals.")
    .with_fix("With a `shadow` group (Debian, Alpine, ...): `chown root:shadow /etc/gshadow-`\nWithout: `chown root:root /etc/gshadow-`")
    .register(r);

    check::Check::new(
        "GRP_105",
        "`/etc/gshadow-` file permissions are correct or file is missing",
        Severity::High,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| {
            base::check_file_permission_or_stricter_ignore_missing(ctx,
                "/etc/gshadow-",
                users::shadow_files_mode(ctx),
            )
        },
        vec![],
    )
    .with_description("`/etc/gshadow-` is the previous-generation backup of gshadow, if its permissions are wrong, an attacker can recover group hashes and policy from the backup that the live file no longer reveals.")
    .with_fix("With a `shadow` group (Debian, Alpine, ...): `chmod 640 /etc/gshadow-`\nWithout: `chmod 600 /etc/gshadow-` (or `000`)")
    .register(r);

    check::Check::new(
        "GRP_106",
        "`/etc/group-` file has permissions `644` or stricter, or file is missing",
        Severity::Medium,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| base::check_file_permission_or_stricter_ignore_missing(ctx, "/etc/group-", 0o644),
        vec![],
    )
    .with_description("`/etc/group-` is the backup `shadow-utils` writes before each change of `/etc/group`, a user able to write it could get a group membership restored by an administrator rolling back.")
    .with_fix("`chmod 644 /etc/group-`")
    .register(r);

    check::Check::new(
        "GRP_107",
        "`/etc/group-` file owner is `root:root` or file is missing",
        Severity::Medium,
        vec!["group", "CIS", "server", "workstation"],
        |ctx| base::check_file_owner_id_ignore_missing(ctx, "/etc/group-", 0, 0),
        vec![],
    )
    .with_description("`/etc/group-` is the backup `shadow-utils` writes before each change of `/etc/group`, its owner can change it and get a group membership restored by an administrator rolling back.")
    .with_fix("`chown root:root /etc/group-`")
    .register(r);
}
