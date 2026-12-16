//! systemd-journald.
//!
//! Checks that the journal is kept across reboots, compressed, and sent off
//! the host.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::journald;

const CONF: &str = "`/etc/systemd/journald.conf` (or a drop-in in `/etc/systemd/journald.conf.d/`)";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "JRN_001",
        "systemd-journald stores the journal on disk",
        Severity::Medium,
        vec!["journald", "logging", "systemd", "server", "workstation"],
        journald::check_storage_persistent,
        vec![journald::init_journald_config],
    )
    .skip_when(journald::skip_no_journald)
    .with_description("With `Storage=volatile` or `none`, or `auto` without `/var/log/journal`, the journal is kept in memory only and lost at reboot, along with the traces of an intrusion or a crash.")
    .with_fix(format!("Set `Storage=persistent` in the `[Journal]` section of {}, then `systemctl restart systemd-journald`.", CONF))
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html")
    .register(r);

    check::Check::new(
        "JRN_002",
        "systemd-journald compresses large entries",
        Severity::Low,
        vec!["journald", "logging", "systemd", "server", "workstation"],
        journald::check_compress,
        vec![journald::init_journald_config],
    )
    .skip_when(journald::skip_no_journald)
    .with_description("Uncompressed entries fill the journal disk space faster, so the oldest entries are rotated away sooner and a flood of messages can push the relevant ones out.")
    .with_fix(format!("Remove `Compress=no` from {}, or set `Compress=yes`.", CONF))
    .register(r);

    check::Check::new(
        "JRN_003",
        "systemd-journald logs are sent to syslog or a remote server",
        Severity::Medium,
        vec!["journald", "logging", "systemd", "server"],
        journald::check_forwarded,
        vec![journald::init_journald_config],
    )
    .skip_when(journald::skip_no_journald)
    .with_description("Logs kept only on the host can be erased by an attacker who gets root. Forwarding to a syslog daemon that ships them to a log server, or uploading them with `systemd-journal-upload`, keeps a copy out of reach.")
    .with_fix(format!("Set `ForwardToSyslog=yes` in {} with a syslog daemon forwarding to a log server, or configure and enable `systemd-journal-upload`.", CONF))
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/systemd-journal-upload.service.html")
    .register(r);

    check::Check::new(
        "JRN_004",
        "systemd-journal-remote does not accept remote logs",
        Severity::Low,
        vec!["journald", "logging", "systemd", "CIS", "server"],
        journald::check_no_journal_remote,
        vec![],
    )
    .skip_when(journald::skip_no_journald)
    .with_description("`systemd-journal-remote` listens on the network for journal entries sent by other hosts. Unless the host is the log server, it is an exposed service, and anyone reaching it can fill the disk or forge log entries.")
    .with_fix("`systemctl disable --now systemd-journal-remote.socket systemd-journal-remote.service` (or `systemctl mask`), on hosts that are not a log server.")
    .register(r);
}
