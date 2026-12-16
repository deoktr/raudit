//! Cron job scheduler.
//!
//! Checks the ownership and permissions of the cron service, directories and
//! job files, so that unprivileged users cannot schedule commands as root.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{base, cron, systemd};

const CRON_DESCRIPTION: &str = "The cron service file must be configured to prevent unauthorized users from modifying scheduled task execution, which could lead to privilege escalation.";

const ANACRON_DESCRIPTION: &str = "The anacron service file must be configured to prevent unauthorized users from modifying scheduled task execution, which could lead to privilege escalation.";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "CRN_001",
        "Cron service file is owned by root",
        Severity::Medium,
        vec!["cron", "systemd", "server", "workstation"],
        |ctx| match cron::get_cron_service_file(ctx) {
            Some(path) => base::check_file_owner_id(ctx, &path, 0, 0),
            None => (
                check::CheckState::Warning,
                Some("systemd cron service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .skip_when(systemd::skip_no_systemd)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/systemd/system/cron.service`, `crond.service` on RHEL")
    .register(r);

    check::Check::new(
        "CRN_002",
        "Cron service file has permissions 644",
        Severity::Medium,
        vec!["cron", "systemd", "server", "workstation"],
        |ctx| match cron::get_cron_service_file(ctx) {
            Some(path) => base::check_file_permission(ctx, &path, 0o644),
            None => (
                check::CheckState::Warning,
                Some("systemd cron service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .skip_when(systemd::skip_no_systemd)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 644 /etc/systemd/system/cron.service`, `crond.service` on RHEL")
    .register(r);

    check::Check::new(
        "CRN_003",
        "`/etc/cron.d` directory is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/cron.d", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/cron.d/`")
    .register(r);

    check::Check::new(
        "CRN_004",
        "`/etc/cron.d` directory has permissions 755 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/cron.d", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 755 /etc/cron.d`")
    .register(r);

    check::Check::new(
        "CRN_005",
        "All `/etc/cron.d/` files have permissions 644 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| {
            base::check_dir_files_permission_or_stricter_ignore_missing(ctx, "/etc/cron.d", 0o644)
        },
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 644 /etc/cron.d/*`")
    .register(r);

    check::Check::new(
        "CRN_006",
        "All `/etc/cron.d/` files are owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id_ignore_missing(ctx, "/etc/cron.d/", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown -R root:root /etc/cron.d/*`")
    .register(r);

    check::Check::new(
        "CRN_007",
        "`/etc/cron.hourly` directory is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/cron.hourly", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/cron.hourly/`")
    .register(r);

    check::Check::new(
        "CRN_008",
        "`/etc/cron.hourly` directory has permissions 755 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/cron.hourly", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 755 /etc/cron.hourly`")
    .register(r);

    check::Check::new(
        "CRN_009",
        "All `/etc/cron.hourly/` files are not group or world writable",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_permission_or_stricter_ignore_missing(ctx, "/etc/cron.hourly/", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod go-w /etc/cron.hourly/*`, keep the scripts executable since `run-parts` skips the others")
    .register(r);

    check::Check::new(
        "CRN_010",
        "All `/etc/cron.hourly/` files are owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id_ignore_missing(ctx, "/etc/cron.hourly/", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown -R root:root /etc/cron.hourly/*`")
    .register(r);

    check::Check::new(
        "CRN_011",
        "`/etc/cron.daily` directory is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/cron.daily", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/cron.daily/`")
    .register(r);

    check::Check::new(
        "CRN_012",
        "`/etc/cron.daily` directory has permissions 755 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/cron.daily", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 755 /etc/cron.daily`")
    .register(r);

    check::Check::new(
        "CRN_013",
        "All `/etc/cron.daily/` files are not group or world writable",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_permission_or_stricter_ignore_missing(ctx, "/etc/cron.daily/", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod go-w /etc/cron.daily/*`, keep the scripts executable since `run-parts` skips the others")
    .register(r);

    check::Check::new(
        "CRN_014",
        "All `/etc/cron.daily/` files are owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id_ignore_missing(ctx, "/etc/cron.daily/", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown -R root:root /etc/cron.daily/*`")
    .register(r);

    check::Check::new(
        "CRN_015",
        "`/etc/cron.weekly` directory is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/cron.weekly", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/cron.weekly/`")
    .register(r);

    check::Check::new(
        "CRN_016",
        "`/etc/cron.weekly` directory has permissions 755 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/cron.weekly", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 755 /etc/cron.weekly`")
    .register(r);

    check::Check::new(
        "CRN_017",
        "All `/etc/cron.weekly/` files are not group or world writable",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_permission_or_stricter_ignore_missing(ctx, "/etc/cron.weekly/", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod go-w /etc/cron.weekly/*`, keep the scripts executable since `run-parts` skips the others")
    .register(r);

    check::Check::new(
        "CRN_018",
        "All `/etc/cron.weekly/` files are owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id_ignore_missing(ctx, "/etc/cron.weekly/", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown -R root:root /etc/cron.monthly/*`")
    .register(r);

    check::Check::new(
        "CRN_019",
        "`/etc/cron.monthly` directory is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/cron.monthly", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/cron.monthly`")
    .register(r);

    check::Check::new(
        "CRN_020",
        "`/etc/cron.monthly` directory has permissions 755 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| {
            base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/cron.monthly", 0o755)
        },
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 755 /etc/cron.monthly`")
    .register(r);

    check::Check::new(
        "CRN_021",
        "All `/etc/cron.monthly/` files are not group or world writable",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_permission_or_stricter_ignore_missing(ctx, "/etc/cron.monthly/", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod go-w /etc/cron.monthly/*`, keep the scripts executable since `run-parts` skips the others")
    .register(r);

    check::Check::new(
        "CRN_022",
        "All `/etc/cron.monthly/` files are owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id_ignore_missing(ctx, "/etc/cron.monthly/", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown -R root:root /etc/cron.monthly/*`")
    .register(r);

    check::Check::new(
        "CRN_023",
        "`/etc/cron.yearly` directory is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_owner_id_ignore_missing(ctx, "/etc/cron.yearly", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/cron.yearly`")
    .register(r);

    check::Check::new(
        "CRN_024",
        "`/etc/cron.yearly` directory has permissions 755 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_permission_or_stricter_ignore_missing(ctx, "/etc/cron.yearly", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 755 /etc/cron.yearly`")
    .register(r);

    check::Check::new(
        "CRN_025",
        "All `/etc/cron.yearly/` files are not group or world writable",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_permission_or_stricter_ignore_missing(ctx, "/etc/cron.yearly/", 0o755),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod go-w /etc/cron.yearly/*`, keep the scripts executable since `run-parts` skips the others")
    .register(r);

    check::Check::new(
        "CRN_026",
        "All `/etc/cron.yearly/` files are owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_dir_files_owner_id_ignore_missing(ctx, "/etc/cron.yearly/", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown -R root:root /etc/cron.yearly/*`")
    .register(r);

    check::Check::new(
        "CRN_027",
        "`/etc/crontab` is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_file_owner_id_ignore_missing(ctx, "/etc/crontab", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/crontab`")
    .register(r);

    check::Check::new(
        "CRN_028",
        "`/etc/crontab` has permissions 644 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_file_permission_or_stricter_ignore_missing(ctx, "/etc/crontab", 0o644),
        vec![],
    )
    .skip_when(cron::skip_no_cron)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 644 /etc/crontab`")
    .register(r);

    check::Check::new(
        "CRN_200",
        "Anacron service file is owned by root",
        Severity::Medium,
        vec!["cron", "systemd", "server", "workstation"],
        |ctx| match systemd::get_service_file(ctx, "anacron") {
            Some(path) => base::check_file_owner_id(ctx, &path, 0, 0),
            None => (
                check::CheckState::Warning,
                Some("systemd anacron service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(cron::skip_no_anacron)
    .skip_when(cron::skip_no_anacron_service)
    .skip_when(systemd::skip_no_systemd)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/systemd/system/anacron.service`")
    .register(r);

    check::Check::new(
        "CRN_201",
        "Anacron service file has permissions 644",
        Severity::Medium,
        vec!["cron", "systemd", "server", "workstation"],
        |ctx| match systemd::get_service_file(ctx, "anacron") {
            Some(path) => base::check_file_permission(ctx, &path, 0o644),
            None => (
                check::CheckState::Warning,
                Some("systemd anacron service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(cron::skip_no_anacron)
    .skip_when(cron::skip_no_anacron_service)
    .skip_when(systemd::skip_no_systemd)
    .with_description(CRON_DESCRIPTION)
    .with_fix("`chmod 644 /etc/systemd/system/anacron.service`")
    .register(r);

    check::Check::new(
        "CRN_202",
        "/etc/anacrontab is owned by root",
        Severity::Medium,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_file_owner_id_ignore_missing(ctx, "/etc/anacrontab", 0, 0),
        vec![],
    )
    .skip_when(cron::skip_no_anacron)
    .with_description(ANACRON_DESCRIPTION)
    .with_fix("`chown root:root /etc/anacrontab`")
    .register(r);

    check::Check::new(
        "CRN_203",
        "/etc/anacrontab has permissions 644 or stricter",
        Severity::High,
        vec!["cron", "server", "workstation"],
        |ctx| base::check_file_permission_or_stricter_ignore_missing(ctx, "/etc/anacrontab", 0o644),
        vec![],
    )
    .skip_when(cron::skip_no_anacron)
    .with_description(ANACRON_DESCRIPTION)
    .with_fix("`chmod 644 /etc/anacrontab`")
    .register(r);
}
