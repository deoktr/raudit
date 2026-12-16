//! rsyslog.
//!
//! Checks that rsyslog runs, creates private log files, sends the logs to a
//! log server and does not receive logs from the network.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::rsyslog;

const CONF: &str = "`/etc/rsyslog.conf` (or a file in `/etc/rsyslog.d/`)";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "RSL_001",
        "rsyslog service is enabled",
        Severity::Medium,
        vec!["rsyslog", "logging", "server", "workstation"],
        rsyslog::check_enabled,
        vec![],
    )
    .skip_when(rsyslog::skip_no_rsyslog)
    .with_description("rsyslog is installed but does not start at boot, the logs it should write and forward are lost.")
    .with_fix("`systemctl enable --now rsyslog`, or `rc-update add rsyslog` on OpenRC.")
    .register(r);

    check::Check::new(
        "RSL_002",
        "rsyslog creates log files with mode 0640 or stricter",
        Severity::Medium,
        vec!["rsyslog", "logging", "server", "workstation"],
        rsyslog::check_file_create_mode,
        vec![rsyslog::init_rsyslog_config],
    )
    .skip_when(rsyslog::skip_no_rsyslog)
    .with_description("rsyslog creates log files with mode 0644 by default: any local user can read them, including authentication messages, mistyped passwords entered as user names, and application secrets.")
    .with_fix(format!("Add `$FileCreateMode 0640` at the top of {}, then `systemctl restart rsyslog`.", CONF))
    .with_link("https://www.rsyslog.com/doc/configuration/modules/omfile.html")
    .register(r);

    check::Check::new(
        "RSL_003",
        "rsyslog sends logs to a remote server",
        Severity::Medium,
        vec!["rsyslog", "logging", "server"],
        rsyslog::check_remote_forwarding,
        vec![rsyslog::init_rsyslog_config],
    )
    .skip_when(rsyslog::skip_no_rsyslog)
    .with_description("Logs kept only on the host can be erased by an attacker who gets root. A copy on a log server keeps the traces of the intrusion and allows correlating events across hosts.")
    .with_fix(format!("Add `*.* action(type=\"omfwd\" target=\"loghost\" port=\"514\" protocol=\"tcp\" action.resumeRetryCount=\"100\" queue.type=\"LinkedList\" queue.size=\"1000\")` to {}.", CONF))
    .with_link("https://www.rsyslog.com/doc/configuration/modules/omfwd.html")
    .register(r);

    check::Check::new(
        "RSL_004",
        "rsyslog does not accept logs from the network",
        Severity::Low,
        vec!["rsyslog", "logging", "server"],
        rsyslog::check_no_network_input,
        vec![rsyslog::init_rsyslog_config],
    )
    .skip_when(rsyslog::skip_no_rsyslog)
    .with_description("A host that is not a log server should not listen for syslog messages: any host can send forged entries and fill the disk. Ignore this check on the log servers.")
    .with_fix(format!("Remove the `imtcp`, `imudp` and `imrelp` inputs (`input(type=\"imtcp\" ...)`, `$InputTCPServerRun`, `$UDPServerRun`) from {}.", CONF))
    .register(r);
}
