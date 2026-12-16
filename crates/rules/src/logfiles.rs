//! Log files.
//!
//! Checks that the log files are private and rotated.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::logfiles;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "LOG_001",
        "/var/log files are not readable by other users",
        Severity::Medium,
        vec!["logging", "server", "workstation"],
        logfiles::check_log_files_permissions,
        vec![],
    )
    .with_description("Log files hold authentication messages, mistyped passwords entered as user names, IP addresses and application secrets. They must not be readable by other users nor writable by the group, so entries cannot be read or forged. The login records (`wtmp`, `lastlog`, `faillog`) may be group writable and world-readable, `btmp` only group writable.")
    .with_fix("`find /var/log -type f -perm /g+wx,o+rwx ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' ! -name 'faillog*' -exec chmod g-wx,o-rwx {} +`, and set the `create` mode of the logrotate configuration to `0640` or stricter so rotated files keep it.")
    .register(r);

    check::Check::new(
        "LOG_002",
        "logrotate is configured",
        Severity::Low,
        vec!["logging", "server", "workstation"],
        logfiles::check_logrotate_configured,
        vec![],
    )
    .with_description("Without rotation, log files grow until the disk is full: the system stops logging, and services writing to the same file system fail.")
    .with_fix("Install logrotate via the distro package manager (`apt install logrotate`, `dnf install logrotate`), it ships `/etc/logrotate.conf` and a daily timer.")
    .register(r);
}
