//! sudo privilege escalation.
//!
//! Checks the sudo defaults and the permissions of its configuration files, to
//! limit what can be done with elevated privileges and keep track of it.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{audit, base, sudo};

pub fn add_checks(r: &mut Registry) {
    // FIXME: breaks 'sudo apt update'
    check::Check::new(
        "SUD_001",
        "sudo default `noexec` is set",
        Severity::High,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "noexec"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Prevent commands run via sudo from spawning further processes (blocks shell escapes from editors/pagers that link against the preloaded dummy exec(3) wrappers). Breaks legitimate commands that need to spawn subprocesses (e.g. running a shell, executing scripts that fork, some CI/CD tooling).")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults noexec`")
    .register(r);

    // requiretty is not supported on sudo-rs, the default sudo implementation
    // on Ubuntu, looks like they won't implement it:
    // <https://github.com/trifectatechfoundation/sudo-rs/issues/1245>
    check::Check::new(
        "SUD_002",
        "sudo default `requiretty` is set",
        Severity::Low,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "requiretty"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .skip_when(sudo::skip_sudo_rs)
    .with_description("Refuse to run unless sudo is invoked from a real tty, blocking exploitation paths via cron jobs or web shells. This slows down attacks but does not completely prevent them, just makes it a bit harder. May break remote management tools, can be ignored for a remote management user with: `Defaults:user !noexec`.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults requiretty`")
    .register(r);

    check::Check::new(
        "SUD_003",
        "sudo default `use_pty` is set",
        Severity::Medium,
        vec!["sudo", "CIS", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "use_pty"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Run the target command in a new pseudo-terminal so a compromised child cannot inject input into the parent tty.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults use_pty`")
    .register(r);

    check::Check::new(
        "SUD_004",
        "sudo default `umask=0027` is set",
        Severity::High,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "umask=0027"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Force a restrictive umask on files created by sudo'd commands. Files created with sudo will have restrictive permissions (no access for others); may break scripts or workflows that expect world-readable files.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults umask=0027`")
    .register(r);

    check::Check::new(
        "SUD_005",
        "sudo default `ignore_dot` is set",
        Severity::High,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "ignore_dot"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Skip `.` when searching PATH for the target binary. Without it, an attacker who drops a malicious binary into a sudo'd user's CWD can have it executed as root simply because PATH started with `.`.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults ignore_dot`")
    .register(r);

    check::Check::new(
        "SUD_006",
        "sudo default `passwd_timeout=1` is set",
        Severity::Informational,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "passwd_timeout=1"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Abort the password prompt after 1 minute idle.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults passwd_timeout=1`")
    .register(r);

    check::Check::new(
        "SUD_007",
        "sudo default `env_reset` is set",
        Severity::High,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "env_reset"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Start the command with a minimal, sanitized environment (only variables on `env_keep` survive), blocks `LD_PRELOAD`-style attacks. Breaks scripts and applications that depend on user environment variables (e.g. PATH customizations, application-specific env vars) unless explicitly added to `env_keep`.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults env_reset`")
    .register(r);

    check::Check::new(
        "SUD_008",
        "sudo default `timestamp_timeout=0` is set",
        Severity::High,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "timestamp_timeout=0"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Never cache credentials, every sudo invocation re-prompts for the password.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults timestamp_timeout=0`")
    .register(r);

    check::Check::new(
        "SUD_010",
        "sudo default `mail_badpass` is set",
        Severity::Medium,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "mail_badpass"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Send mail to the sudo mailto address whenever a user enters an incorrect password at the sudo prompt.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults mail_badpass`")
    .register(r);

    // sudo-rs does not support logfile, it sends all it's logs to syslog
    check::Check::new(
        "SUD_011",
        "sudo default `logfile=\"/var/log/sudo.log\"` is set",
        Severity::Medium,
        vec!["sudo", "CIS", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "logfile=\"/var/log/sudo.log\""),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .skip_when(sudo::skip_sudo_rs)
    .with_description("Append a record of every sudo command (success and failure) to this file in addition to syslog.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults logfile=\"/var/log/sudo.log\"`")
    .register(r);

    check::Check::new(
        "SUD_012",
        "sudo default `secure_path` is set",
        Severity::High,
        vec!["sudo", "CIS", "server", "workstation"],
        sudo::check_secure_path_set,
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Without `secure_path` sudo inherits the caller's PATH, a user-writable directory earlier in it substitutes the command the rule meant to grant. `ignore_dot` only neutralises the `.` entry, not a planted `/home/foo/bin/systemctl`.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults secure_path=\\\"/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin\\\"`")
    .register(r);

    check::Check::new(
        "SUD_013",
        "sudo default `lecture=\"always\"` is set",
        Severity::Informational,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "lecture=\"always\""),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("The sudo lecture warns users about the responsibilities and risks of elevated privileges before every invocation. Always-on mode ensures the warning is never silently skipped.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults lecture=\"always\"`")
    .register(r);

    check::Check::new(
        "SUD_014",
        "sudo default `lecture_file=\"/usr/share/doc/sudo_lecture.txt\"` is set",
        Severity::Informational,
        vec!["sudo", "server", "workstation"],
        // TODO: should also check the content of the file
        |ctx| sudo::check_sudo_defaults(ctx, "lecture_file=\"/usr/share/doc/sudo_lecture.txt\""),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Point the sudo lecture at an organization-specific text so every sudo invocation reminds users of local policy instead of the default generic warning.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults lecture_file=\"/usr/share/doc/sudo_lecture.txt\"` and provide that file with the org's warning text.")
    .register(r);

    check::Check::new(
        "SUD_015",
        "sudoers config does not contain `NOPASSWD`",
        Severity::Critical,
        vec!["sudo", "CIS", "server", "workstation"],
        sudo::check_has_no_nopaswd,
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("`NOPASSWD` lets a sudo-able account escalate to root with no password prompt at all. An attacker who steals only the user's session token (no password) immediately becomes root. Defeats the whole point of sudo's auth gate.")
    .with_fix(
        "In `/etc/sudoers` and `/etc/sudoers.d/*` remove all instances with `NOPASSWD`",
    )
    .register(r);

    check::Check::new(
        "SUD_016",
        "sudoers does not disable re-authentication",
        Severity::Critical,
        vec!["sudo", "server", "workstation"],
        sudo::check_re_authentication_not_disabled,
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("`Defaults !authenticate` (globally or scoped like `Defaults:user !authenticate`) disables the password prompt entirely for matching rules, the same effect as `NOPASSWD`, often missed by NOPASSWD-only audits. Classic sudo only accepts it as a `Defaults` flag, not as a rule tag. Removes the auth gate that protects every sudo invocation.")
    .with_fix("In `/etc/sudoers` and `/etc/sudoers.d/*` remove all instances with `!authenticate`")
    .register(r);

    check::Check::new(
        "SUD_017",
        "sudo default `!pwfeedback` is not set",
        Severity::Low,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_no_defaults(ctx, "!pwfeedback"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .skip_when(sudo::skip_sudo_rs)
    .with_description("Prevent sudo from giving visual feedback when typing the password when the user presses a key, the default for sudo. Prevent an onlooker from being able to determine the length of the password being used. The pwfeedback was a requirements for a buffer overflow CVE-2019-18634.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` remove: `Defaults !pwfeedback`")
    .register(r);

    check::Check::new(
        "SUD_018",
        "sudo default `pwfeedback` is set",
        Severity::Low,
        vec!["sudo", "server", "workstation"],
        |ctx| sudo::check_sudo_defaults(ctx, "pwfeedback"),
        vec![sudo::init_sudo],
    )
    .skip_when(sudo::skip_no_sudo)
    .skip_when(sudo::skip_no_sudo_rs)
    .with_description("Prevent sudo from giving visual feedback when typing the password when the user presses a key, the default for sudo but not for sudo-rs. Prevent an onlooker from being able to determine the length of the password being used.")
    .with_fix("In `/etc/sudoers` or `/etc/sudoers.d/*` add: `Defaults pwfeedback`")
    .register(r);

    check::Check::new(
        "SUD_200",
        "sudoers config file has permissions 440 or stricter",
        Severity::High,
        vec!["sudo", "fs", "server", "workstation"],
        |ctx| base::check_file_permission_or_stricter(ctx, "/etc/sudoers", 0o440),
        vec![],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Sudo will intentionally not use configurations that are world-writable or -readable, otherwise this could lead to privilege escalation. A stricter mode (0400 for example) is accepted, sudo reads the file as root.")
    .with_fix("`chmod 440 /etc/sudoers`")
    .register(r);

    check::Check::new(
        "SUD_201",
        "/etc/sudoers config file is owned by root",
        Severity::High,
        vec!["sudo", "fs", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/sudoers", 0, 0),
        vec![],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Sudo will intentionally not use configurations that are world-writable or -readable, otherwise this could lead to privilege escalation.")
    .with_fix("`chown root:root /etc/sudoers`")
    .register(r);

    check::Check::new(
        "SUD_202",
        "/etc/sudoers.d/ files have permissions 440 or stricter",
        Severity::High,
        vec!["sudo", "fs", "server", "workstation"],
        sudo::check_sudoers_d_files_permission,
        vec![],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Sudo will intentionally not use configurations that are world-writable or -readable, otherwise this could lead to privilege escalation. Only the files sudo reads are audited, the same filter as sudo applies: dot files, `~` backups and the distro `README` are ignored.")
    .with_fix("`chmod -R 440 /etc/sudoers.d/*`")
    .register(r);

    check::Check::new(
        "SUD_203",
        "/etc/sudoers.d/ files are owned by root",
        Severity::High,
        vec!["sudo", "fs", "server", "workstation"],
        sudo::check_sudoers_d_files_owner,
        vec![],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Sudo will intentionally not use configurations that are world-writable or -readable, otherwise this could lead to privilege escalation. Only the files sudo reads are audited, the same filter as sudo applies: dot files, `~` backups and the distro `README` are ignored.")
    .with_fix("`chown -R root:root /etc/sudoers.d/*`")
    .register(r);

    check::Check::new(
        "SUD_204",
        "/etc/sudoers.d directory is owned by root",
        Severity::Critical,
        vec!["sudo", "fs", "server", "workstation"],
        |ctx| base::check_dir_owner_id(ctx, "/etc/sudoers.d", 0, 0),
        vec![],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Sudo will intentionally not use configurations that are world-writable or -readable, otherwise this could lead to privilege escalation.")
    .with_fix("`chown root:root /etc/sudoers.d`")
    .register(r);

    check::Check::new(
        "SUD_205",
        "/etc/sudoers.d directory has permissions 750 or stricter",
        Severity::Critical,
        vec!["sudo", "fs", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter(ctx, "/etc/sudoers.d", 0o750),
        vec![],
    )
    .skip_when(sudo::skip_no_sudo)
    .with_description("Sudo will intentionally not use configurations that are world-writable or -readable, otherwise this could lead to privilege escalation.")
    .with_fix("`chmod 0750 /etc/sudoers.d`")
    .register(r);

    check::Check::new(
        "SUD_900",
        "Audit rule for sudo log file is present",
        Severity::Medium,
        vec!["sudo", "audit", "server"],
        |ctx| audit::check_audit_rule(ctx, "-w /var/log/sudo.log -p wa -k log_file"),
        vec![audit::init_audit_rules],
    )
    .with_description("Monitoring the sudo log file for writes and attribute changes detects attempts to tamper with privilege escalation records.")
    .with_fix("Add `-w /var/log/sudo.log -p wa -k log_file` to a file under `/etc/audit/rules.d/` and `augenrules --load`.")
    .register(r);
}
