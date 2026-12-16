//! chrony.
//!
//! Checks that chrony synchronizes the clock from authenticated sources, is
//! not exposed on the network and runs without root privileges.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::chrony;

const CONF: &str = "`/etc/chrony.conf` (`/etc/chrony/chrony.conf` on Debian)";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "CHR_001",
        "chrony has a time source",
        Severity::Medium,
        vec!["chrony", "ntp", "time"],
        chrony::check_sources,
        vec![chrony::init_chrony_config],
    )
    .skip_when(chrony::skip_no_chrony)
    .with_description("Without a `server`, `pool`, `peer` or `refclock` directive, chronyd never synchronizes the clock. An accurate clock is required to correlate logs, validate certificates and for time-based authentication. Sources from `sourcedir` files (`/etc/chrony/sources.d`, DHCP) are counted.")
    .with_fix(format!("Add a source in {}, for example `pool 2.pool.ntp.org iburst`.", CONF))
    .with_link("https://chrony-project.org/doc/latest/chrony.conf.html")
    .register(r);

    check::Check::new(
        "CHR_002",
        "chrony network time sources are authenticated",
        Severity::Low,
        vec!["chrony", "ntp", "time"],
        chrony::check_sources_authenticated,
        vec![chrony::init_chrony_config],
    )
    .skip_when(chrony::skip_no_chrony)
    .with_description("Plain NTP is not authenticated: an on-path attacker can shift the clock, to replay expired certificates or tokens, or to hide events in the logs. NTS (Network Time Security, RFC 8915) authenticates the server with TLS, a symmetric `key` authenticates a peer. Requires servers supporting NTS.")
    .with_fix(format!("Add the `nts` option to every `server` and `pool` in {}, with servers supporting NTS, for example `server time.cloudflare.com iburst nts`.", CONF))
    .with_link("https://datatracker.ietf.org/doc/html/rfc8915")
    .register(r);

    check::Check::new(
        "CHR_003",
        "chrony does not serve time to NTP clients",
        Severity::Low,
        vec!["chrony", "ntp", "time", "server"],
        chrony::check_no_ntp_server,
        vec![chrony::init_chrony_config],
    )
    .skip_when(chrony::skip_no_chrony)
    .with_description("An `allow` directive makes chronyd answer NTP requests on UDP port 123, which exposes it to the network: attacks on the NTP server code, and use in amplification attacks. Only time servers of the network need it.")
    .with_fix(format!("Remove the `allow` directives from {} on hosts that are not time servers.", CONF))
    .register(r);

    check::Check::new(
        "CHR_004",
        "chrony command port is not reachable from the network",
        Severity::Medium,
        vec!["chrony", "ntp", "time"],
        chrony::check_cmd_local,
        vec![chrony::init_chrony_config],
    )
    .skip_when(chrony::skip_no_chrony)
    .with_description("chronyc monitoring commands are sent to UDP port 323. By default chronyd only listens on loopback, `bindcmdaddress` on another address or a `cmdallow` directive lets remote hosts query the daemon, disclosing its sources and state.")
    .with_fix(format!("Remove `cmdallow` and non-loopback `bindcmdaddress` directives from {}, or set `cmdport 0` (chronyc still works on the Unix socket as root).", CONF))
    .register(r);

    check::Check::new(
        "CHR_005",
        "chrony does not run as root",
        Severity::Medium,
        vec!["chrony", "ntp", "time"],
        chrony::check_user,
        vec![chrony::init_chrony_config],
    )
    .skip_when(chrony::skip_no_chrony)
    .with_description("chronyd drops root privileges to the `user` of its configuration (`_chrony` or `chrony` on most distributions) after binding its sockets. `user root` keeps them, so a flaw in the network facing code gives root access.")
    .with_fix(format!("Remove the `user root` directive from {}.", CONF))
    .register(r);

    check::Check::new(
        "CHR_006",
        "chrony configuration files permissions",
        Severity::Medium,
        vec!["chrony", "ntp", "time"],
        chrony::check_permissions,
        vec![chrony::init_chrony_config],
    )
    .skip_when(chrony::skip_no_chrony)
    .with_description("Anyone able to write the configuration or one of its included files can change the time sources of a daemon started as root. The `keyfile` holds the symmetric keys authenticating NTP peers and must not be readable by other users.")
    .with_fix("`chown root:root` the configuration files and `chmod go-w` them, `chmod o-rwx` the `keyfile`.")
    .register(r);
}
