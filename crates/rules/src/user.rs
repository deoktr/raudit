//! Users (`/etc/passwd` and `/etc/shadow`).
//!
//! Checks the user database for duplicates, privileged accounts, password
//! hashing and system account logins, and the permissions of its files.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::{base, os, users};

// TODO: to be consistent with login_defs rules, check 'last_change', 'max_age',
// 'warn_period'

pub fn add_checks() {
    check::Check::new(
        "USR_001",
        "Root is the only user with UID 0",
        Severity::Critical,
        vec!["user", "passwd", "server", "workstation"],
        users::no_uid_zero,
        vec![users::init_passwd],
    )
    .with_description("Multiple accounts with UID 0 are root-equivalent for filesystem and process semantics. An attacker who creates one bypasses every name-based audit and detection that watches the literal `root` user.")
    .with_fix("Identify the offending account in `/etc/passwd` and either delete it or assign it a fresh non-zero UID. Investigate how it was created.")
    .register();

    check::Check::new(
        "USR_002",
        "No duplicate user names exist",
        Severity::Medium,
        vec!["user", "passwd", "server", "workstation"],
        users::no_dup_username,
        vec![users::init_passwd],
    )
    .with_description("Duplicate user names indicate hand-edited passwd or merged user databases. Tools may resolve only the first match, masking permissions and audit attribution on the shadowed entry.")
    .with_fix("Edit `/etc/passwd` to remove or rename the duplicate. Investigate the source.")
    .register();

    check::Check::new(
        "USR_003",
        "No duplicate UIDs exist",
        Severity::Medium,
        vec!["user", "passwd", "server", "workstation"],
        users::no_dup_uid,
        vec![users::init_passwd],
    )
    .with_description("Two user names sharing one UID makes ownership and audit logs ambiguous: a file owned by UID X cannot be reliably attributed to one principal, undermining accountability and forensics.")
    .with_fix("Renumber duplicates via `usermod -u <new-uid> <name>` and `chown -R` their files. Investigate the duplicate's origin.")
    .register();

    check::Check::new(
        "USR_004",
        "`/etc/securetty` is empty",
        Severity::High,
        vec!["user", "server", "workstation"],
        users::empty_securetty,
        vec![],
    )
    .with_description("An empty (or missing) `/etc/securetty` disables direct root login on every console, physical and virtual, forcing administrators to log in as themselves and sudo to root, which preserves audit attribution.")
    .with_fix("Truncate the file or remove it.")
    .register();

    check::Check::new(
        "USR_005",
        "Login is disabled for system accounts",
        Severity::High,
        vec!["user", "passwd", "server", "workstation"],
        users::no_login_sys_users,
        vec![users::init_passwd],
    )
    .with_description("System accounts (UID < 1000) own daemons, not humans, granting them an interactive shell turns each one into a possible login target.")
    .with_fix("For each offending system account: `usermod -s /usr/sbin/nologin <name>`.")
    .register();

    check::Check::new(
        "USR_006",
        "All passwords are hashed with yescrypt",
        Severity::High,
        vec!["user", "shadow", "server", "workstation"],
        users::yescrypt_hashes,
        vec![users::init_shadow],
    )
    .with_description("Hashes from older algorithms (DES, MD5, SHA-256/512 crypt) are far cheaper to crack on modern GPUs than yescrypt (which also requires RAM to crack/calculate). When shadow-utils is built without yescrypt (e.g. RHEL 8 and 9), SHA512 hashes are reported as a warning.")
    .with_fix("Edit PAM passwd to use yescrypt when changing password, and force users to change passwords `passwd --expire <user>`. On musl-based systems (Alpine), `crypt(3)` has no yescrypt and `mkpasswd -m yescrypt` silently falls back to MD5.")
    .register();

    check::Check::new(
        "USR_007",
        "No user account is expired",
        Severity::Low,
        vec!["user", "shadow", "server", "workstation"],
        users::no_expired_account,
        vec![users::init_passwd, users::init_shadow],
    )
    .with_description("User accounts (UID >= 1000) past their expiration date are disabled but still clutter the user database and risk being re-enabled accidentally. If an account is no longer needed, deletion is cleaner than indefinite expiration. System accounts are ignored, expiration is a common way to park them.")
    .with_fix("After confirming the account is not needed: `userdel -r <name>`. Investigate any expired account whose home dir still contains active data before deleting.")
    .register();

    check::Check::new(
        "USR_008",
        "All home directories exist",
        Severity::Low,
        vec!["user", "passwd", "server", "workstation"],
        users::no_missing_home,
        vec![users::init_passwd],
    )
    .with_description("A missing home directory referenced from `/etc/passwd` could be created by an attacker, and could include configurations that could lead to privilege escalation or persistence.")
    .with_fix("Either re-create the missing directory with the right ownership and 0700 permissions, or remove the user with `userdel`.")
    .register();

    check::Check::new(
        "USR_009",
        "`/etc/shadow` password fields are not empty",
        Severity::Critical,
        vec!["user", "shadow", "server", "workstation"],
        users::no_empty_shadow_password,
        vec![users::init_shadow],
    )
    .with_description("An empty password field in `/etc/shadow` lets that account log in with no password at all, on any service that consults shadow (login, ssh `PasswordAuthentication`, etc.).")
    .with_fix("Lock the account immediately: `passwd -l <name>`; then either set a real password `passwd <name>` or delete the account.")
    .register();

    check::Check::new(
        "USR_010",
        "`/etc/passwd` password fields are not empty",
        Severity::Critical,
        vec!["user", "passwd", "server", "workstation"],
        users::no_empty_passwd_password,
        vec![users::init_passwd],
    )
    .with_description("An empty password field, instead of `x` in `/etc/passwd`, means the system reads the password directly from passwd and treats absence as no password required.")
    .with_fix("Run `pwconv` to migrate password fields to `/etc/shadow`, investigate any user with an empty field.")
    .register();

    check::Check::new(
        "USR_011",
        "Accounts in `/etc/passwd` use shadowed passwords",
        Severity::High,
        vec!["user", "passwd", "server", "workstation"],
        users::no_password_in_passwd,
        vec![users::init_passwd],
    )
    .with_description("Password hashes in `/etc/passwd` are world-readable, exposing every account's hash to any local user for cracking.")
    .with_fix("Run `pwconv` to migrate hashes to `/etc/shadow`, verify all password fields in `/etc/passwd` are `x`.")
    .register();

    check::Check::new(
        "USR_106",
        "`/etc/passwd` file has permissions `644`",
        Severity::High,
        vec!["user", "CIS", "server", "workstation"],
        || base::check_file_permission("/etc/passwd", 0o644),
        vec![],
    )
    .with_description("Looser permissions on `/etc/passwd` let unprivileged users edit account metadata (UID, shell, home dir) and grant themselves access, tighter than 0644 breaks userland tools that need to resolve user names.")
    .with_fix("`chmod 644 /etc/passwd`")
    .register();

    check::Check::new(
        "USR_107",
        "`/etc/passwd` file owner is `root:root` or file is missing",
        Severity::High,
        vec!["user", "CIS", "server", "workstation"],
        || base::check_file_owner_id_ignore_missing("/etc/passwd", 0, 0),
        vec![],
    )
    .with_description("If `/etc/passwd` is owned by a non-root user, that user can edit account UIDs and shells, granting themselves UID 0 or pointing root's shell at malicious code.")
    .with_fix("`chown root:root /etc/passwd`")
    .register();

    check::Check::new(
        "USR_100",
        "`/etc/shadow` file owner is correct",
        Severity::High,
        vec!["user", "CIS", "server", "workstation"],
        || {
            base::check_file_owner_id(
                "/etc/shadow",
                0,
                users::shadow_files_gid(),
            )
        },
        vec![os::init_os_release],
    )
    .with_description("Wrong ownership on `/etc/shadow` lets a non-root principal read every account's password hash for offline cracking, or rewrite hashes to take over arbitrary accounts.")
    .with_fix("On Debian: `chown root:shadow /etc/shadow`\nOn RHEL and other distros: `chown root:root /etc/shadow`")
    .register();

    check::Check::new(
        "USR_101",
        "`/etc/shadow` file permissions are correct",
        Severity::High,
        vec!["user", "CIS", "server", "workstation"],
        || base::check_file_permission_or_stricter("/etc/shadow", users::shadow_files_mode()),
        vec![os::init_os_release],
    )
    .with_description("Loose permissions on `/etc/shadow` expose every account's password hash to non-root users, who can then crack them.")
    .with_fix("On Debian: `chmod 640 /etc/shadow`\nOn RHEL: `chmod 000 /etc/shadow`\nOn other distros: `chmod 600 /etc/shadow`")
    .register();

    check::Check::new(
        "USR_102",
        "`/etc/shadow-` file owner is correct or file is missing",
        Severity::Medium,
        vec!["user", "CIS", "server", "workstation"],
        || {
            base::check_file_owner_id_ignore_missing(
                "/etc/shadow-",
                0,
                users::shadow_files_gid(),
            )
        },
        vec![os::init_os_release],
    )
    .with_description("`/etc/shadow-` is the previous-generation backup of shadow, if its ownership is wrong, an attacker can recover password hashes from the backup that the live file's tighter ownership would have blocked.")
    .with_fix("On Debian: `chown root:shadow /etc/shadow-`\nOn RHEL and other distros: `chown root:root /etc/shadow-`")
    .register();

    check::Check::new(
        "USR_103",
        "`/etc/shadow-` file permissions are correct or file is missing",
        Severity::Medium,
        vec!["user", "CIS", "server", "workstation"],
        || {
            base::check_file_permission_or_stricter_ignore_missing(
                "/etc/shadow-",
                users::shadow_files_mode(),
            )
        },
        vec![os::init_os_release],
    )
    .with_description("Loose permissions on the shadow backup file leak the same password hashes as the live file.")
    .with_fix("On Debian: `chmod 640 /etc/shadow-`\nOn RHEL: `chmod 000 /etc/shadow-`\nOn other distros: `chmod 600 /etc/shadow-`")
    .register();

    check::Check::new(
        "USR_104",
        "`/etc/security/opasswd` file owner is `root:root` or file is missing",
        Severity::Medium,
        vec!["user", "server", "workstation"],
        || base::check_file_owner_id_ignore_missing("/etc/security/opasswd", 0, 0),
        vec![],
    )
    .with_description("`/etc/security/opasswd` stores previously-used password hashes for `pam_pwhistory` reuse prevention. Wrong ownership exposes those historical hashes to non-root users for cracking, leaking old password that could indicate patterns or be reused elsewhere.")
    .with_fix("`chown root:root /etc/security/opasswd`")
    .register();

    check::Check::new(
        "USR_105",
        "`/etc/security/opasswd` file has permissions `600` or file is missing",
        Severity::Medium,
        vec!["user", "server", "workstation"],
        || base::check_file_permission_ignore_missing("/etc/security/opasswd", 0o600),
        vec![],
    )
    .with_description("`/etc/security/opasswd` stores previously-used password hashes for `pam_pwhistory` reuse prevention. Wrong permissions exposes those historical hashes to non-root users for cracking, leaking old password that could indicate patterns or be reused elsewhere.")
    .with_fix("`chmod 600 /etc/security/opasswd`")
    .register();

    check::Check::new(
        "USR_012",
        "No users have `.rhosts` or `.shosts` files",
        Severity::High,
        vec!["user", "server", "workstation"],
        users::no_rhosts_files,
        vec![users::init_passwd],
    )
    .with_description("Legacy .rhosts files enable trust-based authentication without passwords, a major security risk. If an attacker compromises any trusted host, they can log in as any user on this system without credentials.")
    .with_fix("Remove all .rhosts, .shosts files from user home directories: `find /home -name '.rhosts' -delete`")
    .register();

    check::Check::new(
        "USR_013",
        "All users' home directories are owned by their respective user",
        Severity::Medium,
        vec!["user", "passwd", "server", "workstation"],
        users::home_dirs_correct_ownership,
        vec![users::init_passwd],
    )
    .with_description("Home directories owned by other users could allow unauthorized access to files. An attacker could read private keys, configuration files, or plant malicious files.")
    .with_fix("`chown <username>:<username> /home/<username>`")
    .register();

    check::Check::new(
        "USR_014",
        "All users' home directories have permissions 750 or stricter",
        Severity::Medium,
        vec!["user", "passwd", "server", "workstation"],
        users::home_dirs_permissions,
        vec![users::init_passwd],
    )
    .with_description("World-writable or world-readable home directories expose private user data to other users on the system. Permissions should be 750 or stricter to prevent unauthorized access.")
    .with_fix("`chmod 750 /home/<username>`")
    .register();

    check::Check::new(
        "USR_015",
        "No users have world-writable files in their home directory",
        Severity::Medium,
        vec!["user", "server", "workstation", "slow"],
        users::no_world_writable_in_homes,
        vec![users::init_passwd],
    )
    .with_description("World-writable files in user home directories can be modified by any user on the system, enabling data tampering and potential privilege escalation via .bashrc, .profile, or crontab modification.")
    .with_fix("Find and fix: `find /home -type f -perm -0002 -exec chmod o-w {} \\;`")
    .register();

    check::Check::new(
        "USR_016",
        "Root account is disabled",
        Severity::Critical,
        vec!["user", "passwd", "shadow", "server", "workstation"],
        users::root_account_disabled,
        vec![users::init_passwd, users::init_shadow],
    )
    .with_description("An enabled root account with a valid password and an interactive shell is the single highest-value target for brute-force and credential-theft attacks. Disabling it forces administrators to log in as themselves and use `sudo`, which preserves non-repudiable audit trails. Ensure you have valid admin accounts.")
    .with_fix("Lock the password: `passwd -l root` and set the shell to nologin: `usermod -s /usr/sbin/nologin root`.")
    .register();

    check::Check::new(
        "USR_017",
        "Accounts are disabled once their password expires",
        Severity::High,
        vec!["user", "useradd", "server"],
        users::inactivity_is_set,
        vec![users::init_passwd, users::init_shadow],
    )
    .with_description("Set the number of days after a password expires until the account is permanently disabled to instantly. Password expiry could mean that the account should rotate it's password, or that the password was compromised, in either case the account should be locked to prevent it from being used until the password is changed. Only user accounts (UID >= 1000) are checked, system accounts don't login with a password. Especially useful when doing mandatory password rotation, but be careful to always keep a valid access to the host.")
    .with_fix("Set a user `inactivity_period` to 0: `chage -I 0 <username>`.")
    .register();

    check::Check::new(
        "USR_018",
        "New accounts are disabled by default once their password expires",
        Severity::High,
        vec!["user", "useradd", "server"],
        users::useradd_inactive,
        vec![],
    )
    .with_description("Set the number of days after a password expires until the account is permanently disabled to instantly. Password expiry could mean that the account should rotate it's password, or that the password was compromised, in either case the account should be locked to prevent it from being used until the password is changed. Especially useful when doing mandatory password rotation, but be careful to always keep a valid access to the host.")
    .with_fix("Edit useradd configuration in: `/etc/default/useradd` and set: `INACTIVE=0`.")
    .register();
}
