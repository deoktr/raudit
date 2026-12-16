//! Linux audit framework (`auditd`).
//!
//! Checks that the audit daemon is running, that its rules cannot be altered at
//! runtime, and that its configuration files are protected.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{audit, base, ps};

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "AUD_001",
        "Audit is running",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| ps::check_is_running(ctx, "auditd"),
        vec![ps::init_proc],
    )
    .with_description("Kernel-level subsystem that provides detailed logging and monitoring of system activities. Allows detection of attacks. Without auditd running, kernel-emitted security events go unrecorded. Audit logging adds disk I/O and CPU overhead; on busy systems, audit logs can grow rapidly and consume significant disk space, make sure to have a dedicated partition.")
    .with_fix("Install and enable: `systemctl enable --now auditd`. Verify with `systemctl status auditd`.")
    .register(r);

    check::Check::new(
        "AUD_010",
        "Audit is configured with `disk_full_action = HALT`",
        Severity::Medium,
        vec!["audit", "paranoid"],
        |ctx| audit::check_audit_config(ctx, "disk_full_action", "HALT"),
        vec![audit::init_audit_config],
    )
    .skip_when(audit::skip_no_auditd)
    .with_description("Halting the system when audit disk is full prevents an attacker from evading detection by filling up audit storage. Only apply in security critical environments, where it is more important than availability.")
    .with_fix("Set `disk_full_action = HALT` in `/etc/audit/auditd.conf` and `systemctl restart auditd`.")
    .register(r);

    // FIXME: see audit module FIXME
    check::Check::new(
        "AUD_100",
        "Audit rules are immutable",
        Severity::High,
        vec!["audit", "STIG", "server", "workstation"],
        |ctx| audit::check_audit_rule(ctx, "-e 2"),
        vec![audit::init_audit_rules],
    )
    .with_description("Immutable audit rules prevent attackers from disabling or modifying audit logging to cover their tracks. Once set, audit rules cannot be changed without a system reboot, which may block legitimate rule updates during system maintenance or testing.")
    .with_fix("Add `-e 2` as the last line of the audit rules in `/etc/audit/rules.d/99-finalize.rules`, then `augenrules --load` and reboot.")
    .register(r);

    check::Check::new(
        "AUD_101",
        "/etc/audit/auditd.conf is owned by root",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/audit/auditd.conf", 0, 0),
        vec![],
    )
    .with_description("The auditd configuration file controls audit logging behavior. Non-root ownership could allow an attacker to modify logging settings to evade detection.")
    .with_fix("`chown root:root /etc/audit/auditd.conf`")
    .register(r);

    check::Check::new(
        "AUD_102",
        "/etc/audit/auditd.conf has permissions 640",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_file_permission(ctx, "/etc/audit/auditd.conf", 0o640),
        vec![],
    )
    .with_description("The auditd configuration should have restrictive permissions to prevent unauthorized modification of audit logging settings.")
    .with_fix("`chmod 640 /etc/audit/auditd.conf`")
    .register(r);

    check::Check::new(
        "AUD_103",
        "/etc/audit/audit.rules is owned by root",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_file_owner_id(ctx, "/etc/audit/audit.rules", 0, 0),
        vec![],
    )
    .with_description("The audit rules file defines what events are logged. Non-root ownership could allow an attacker to disable audit rules to cover their tracks.")
    .with_fix("`chown root:root /etc/audit/audit.rules`")
    .register(r);

    check::Check::new(
        "AUD_104",
        "/etc/audit/audit.rules has permissions 640",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_file_permission(ctx, "/etc/audit/audit.rules", 0o640),
        vec![],
    )
    .with_description("The audit rules file should have restrictive permissions to prevent unauthorized modification of audit rules.")
    .with_fix("`chmod 640 /etc/audit/audit.rules`")
    .register(r);

    check::Check::new(
        "AUD_105",
        "Audit log directory is owned by root",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_dir_owner_id(ctx, "/var/log/audit", 0, 0),
        vec![],
    )
    .with_description("The audit log directory contains security-critical logs. Non-root ownership could allow an attacker to delete or modify audit logs to cover their tracks.")
    .with_fix("`chown root:root /var/log/audit`")
    .register(r);

    check::Check::new(
        "AUD_106",
        "Audit log directory has permissions 700",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_dir_permission(ctx, "/var/log/audit", 0o700),
        vec![],
    )
    .with_description("The audit log directory should have restrictive permissions to prevent unauthorized access to security logs that may contain sensitive information.")
    .with_fix("`chmod 700 /var/log/audit`")
    .register(r);

    check::Check::new(
        "AUD_107",
        "Audit log files are owned by root",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id(ctx, "/var/log/audit", 0, 0),
        vec![],
    )
    .with_description("Audit log files should be owned by root to prevent unauthorized modification or deletion of security-critical logs.")
    .with_fix("`chown root:root /var/log/audit/*`")
    .register(r);

    check::Check::new(
        "AUD_108",
        "Audit log files have permissions 600",
        Severity::High,
        vec!["audit", "server", "workstation"],
        |ctx| base::check_dir_files_permission(ctx, "/var/log/audit", 0o600),
        vec![],
    )
    .with_description("Audit log files should have restrictive permissions to prevent unauthorized users from reading or modifying security logs.")
    .with_fix("`chmod 600 /var/log/audit/*`")
    .register(r);

    check::Check::new(
        "AUD_011",
        "Audit is configured with `max_log_file_action = keep_logs`",
        Severity::Medium,
        vec!["audit", "CIS", "server"],
        |ctx| audit::check_audit_config_in(ctx, "max_log_file_action", &["keep_logs"], "ROTATE"),
        vec![audit::init_audit_config],
    )
    .skip_when(audit::skip_no_auditd)
    .with_description("With the default `ROTATE`, auditd deletes the oldest log file once `num_logs` files exist, so an attacker generating events can push the traces of an intrusion out of the logs. `keep_logs` rotates without deleting. Impact: the logs grow until the partition is full, they must be archived or removed by another process, and `space_left_action` should alert before the disk fills.")
    .with_fix("Set `max_log_file_action = keep_logs` in `/etc/audit/auditd.conf` and `systemctl restart auditd` (or `service auditd restart` on RHEL).")
    .register(r);

    check::Check::new(
        "AUD_012",
        "Audit is configured with `space_left_action` set to `email`, `exec`, `single` or `halt`",
        Severity::Medium,
        vec!["audit", "CIS", "server"],
        |ctx| audit::check_audit_config_in(ctx, "space_left_action", &["email", "exec", "single", "halt"], "SYSLOG"),
        vec![audit::init_audit_config],
    )
    .skip_when(audit::skip_no_auditd)
    .with_description("`space_left_action` runs when the free space of the log partition drops under `space_left`. The default `SYSLOG` only writes a message that nobody may read, the disk then fills and audit events are lost. `email` warns the `action_mail_acct` account (requires a working MTA), `exec` runs a script, `single` and `halt` stop the system.")
    .with_fix("Set `space_left_action = email` (with `action_mail_acct = root` and an MTA) in `/etc/audit/auditd.conf` and restart auditd.")
    .register(r);

    check::Check::new(
        "AUD_013",
        "Audit is configured with `admin_space_left_action` set to `single` or `halt`",
        Severity::Medium,
        vec!["audit", "CIS", "server", "paranoid"],
        |ctx| audit::check_audit_config_in(ctx, "admin_space_left_action", &["single", "halt"], "SUSPEND"),
        vec![audit::init_audit_config],
    )
    .skip_when(audit::skip_no_auditd)
    .with_description("`admin_space_left_action` is the last resort before the log partition is full. With the default `SUSPEND` auditd stops writing events while the system keeps running, an attacker filling the disk then acts unrecorded. `single` switches to single user mode, `halt` stops the system. Only apply where the audit trail matters more than availability.")
    .with_fix("Set `admin_space_left_action = single` in `/etc/audit/auditd.conf` and restart auditd.")
    .register(r);

    check::Check::new(
        "AUD_014",
        "Audit is configured with `action_mail_acct = root`",
        Severity::Low,
        vec!["audit", "CIS", "server"],
        |ctx| audit::check_audit_config_in(ctx, "action_mail_acct", &["root"], "root"),
        vec![audit::init_audit_config],
    )
    .skip_when(audit::skip_no_auditd)
    .with_description("`action_mail_acct` receives the `email` actions of auditd, such as the low disk space warning. Pointing it to another account can send the warnings where no administrator reads them. The default is `root`, forward root mail to the administrators.")
    .with_fix("Set `action_mail_acct = root` in `/etc/audit/auditd.conf` (or remove the line) and restart auditd.")
    .register(r);

    check::Check::new(
        "AUD_015",
        "Audit is configured with `disk_error_action` set to `syslog`, `single` or `halt`",
        Severity::Medium,
        vec!["audit", "CIS", "server"],
        |ctx| audit::check_audit_config_in(ctx, "disk_error_action", &["syslog", "single", "halt"], "SYSLOG"),
        vec![audit::init_audit_config],
    )
    .skip_when(audit::skip_no_auditd)
    .with_description("`disk_error_action` runs when auditd fails to write a log. `ignore`, `suspend` and `exec` hide the failure or stop recording silently, `syslog` at least reports it, `single` and `halt` stop the system. The default is `SYSLOG`.")
    .with_fix("Set `disk_error_action = syslog` (or `single`, `halt`) in `/etc/audit/auditd.conf` and restart auditd.")
    .register(r);
}
