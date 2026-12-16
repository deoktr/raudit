//! systemd-timesyncd.
//!
//! Checks that systemd-timesyncd synchronizes the clock from chosen servers,
//! without another time daemon competing with it.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::timesyncd;

const CONF: &str =
    "`/etc/systemd/timesyncd.conf` (or a drop-in in `/etc/systemd/timesyncd.conf.d/`)";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "TSD_001",
        "systemd-timesyncd NTP servers are set",
        Severity::Low,
        vec!["timesyncd", "ntp", "time", "systemd"],
        timesyncd::check_ntp_servers,
        vec![timesyncd::init_timesyncd_config],
    )
    .skip_when(timesyncd::skip_no_timesyncd)
    .with_description("Without `NTP=`, systemd-timesyncd takes its servers from the network configuration (DHCP), then from `FallbackNTP=` or the compiled-in public pool (`*.pool.ntp.org`, distribution servers). Time is then taken from servers outside the organization, or from whatever the DHCP server announces. timesyncd does not authenticate NTP: chrony with NTS is needed for authenticated time.")
    .with_fix(format!("Set `NTP=` to the internal time servers in the `[Time]` section of {}, then `systemctl restart systemd-timesyncd`.", CONF))
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/timesyncd.conf.html")
    .register(r);

    check::Check::new(
        "TSD_002",
        "systemd-timesyncd is the only time synchronization service",
        Severity::Low,
        vec!["timesyncd", "ntp", "time", "systemd"],
        timesyncd::check_single_daemon,
        vec![],
    )
    .skip_when(timesyncd::skip_no_timesyncd)
    .with_description("Two time synchronization services (systemd-timesyncd with chronyd, ntpd or OpenNTPD) adjust the clock against each other, which makes it jump. The hardening and authentication of one is bypassed by the other.")
    .with_fix("Disable one of them: `systemctl disable --now systemd-timesyncd`, or the other daemon.")
    .register(r);

    check::Check::new(
        "TSD_003",
        "systemd-timesyncd maximum root distance is not raised",
        Severity::Low,
        vec!["timesyncd", "ntp", "time", "systemd"],
        timesyncd::check_root_distance,
        vec![timesyncd::init_timesyncd_config],
    )
    .skip_when(timesyncd::skip_no_timesyncd)
    .with_description("`RootDistanceMaxSec` (5 seconds by default) is the largest estimated error of a server accepted to set the clock. A larger value accepts servers far from a reference clock or with a broken one.")
    .with_fix(format!("Remove `RootDistanceMaxSec`, or set it to 5 seconds or less, in {}.", CONF))
    .register(r);
}
