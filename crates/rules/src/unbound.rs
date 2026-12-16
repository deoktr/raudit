//! Unbound DNS resolver.
//!
//! Checks that Unbound is not an open resolver, validates DNSSEC, keeps its
//! default hardening, hides its identity and runs without root privileges.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::unbound;

const CONF: &str = "the `server:` clause of `/etc/unbound/unbound.conf` (or a file in `/etc/unbound/unbound.conf.d/`)";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "UNB_001",
        "Unbound is not an open resolver",
        Severity::High,
        vec!["unbound", "dns", "server"],
        unbound::check_access_control,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("`access-control: 0.0.0.0/0 allow` (or `::/0`) lets any host use the resolver: it is then used for DNS amplification attacks, and discloses the names cached for the internal clients.")
    .with_fix(format!("Replace the `/0` `access-control` entries in {} by the internal networks, for example `access-control: 10.0.0.0/8 allow`.", CONF))
    .with_link("https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html")
    .register(r);

    check::Check::new(
        "UNB_002",
        "Unbound hides its version",
        Severity::Low,
        vec!["unbound", "dns", "server"],
        unbound::check_hide_version,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("Without `hide-version: yes`, Unbound answers `version.server` and `version.bind` CHAOS queries with its version, to look up its vulnerabilities.")
    .with_fix(format!("Set `hide-version: yes` in {}.", CONF))
    .register(r);

    check::Check::new(
        "UNB_003",
        "Unbound hides its identity",
        Severity::Low,
        vec!["unbound", "dns", "server"],
        unbound::check_hide_identity,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("Without `hide-identity: yes`, Unbound answers `id.server` and `hostname.bind` CHAOS queries with the host name.")
    .with_fix(format!("Set `hide-identity: yes` in {}.", CONF))
    .register(r);

    check::Check::new(
        "UNB_004",
        "Unbound validates DNSSEC",
        Severity::Medium,
        vec!["unbound", "dns", "server"],
        unbound::check_dnssec,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("Without DNSSEC validation, forged DNS answers (cache poisoning, on-path attacker) are accepted and served to every client. Validation needs the `validator` module and a root trust anchor, `val-permissive-mode: yes` still returns the answers failing validation.")
    .with_fix(format!("Set `auto-trust-anchor-file: \"/var/lib/unbound/root.key\"` in {}, keep `validator` in `module-config` and remove `val-permissive-mode: yes`.", CONF))
    .register(r);

    check::Check::new(
        "UNB_005",
        "Unbound default hardening is not disabled",
        Severity::Medium,
        vec!["unbound", "dns", "server"],
        unbound::check_hardening,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("`harden-glue` drops out-of-zone glue records (cache poisoning), `harden-dnssec-stripped` refuses answers stripped of their DNSSEC signatures (downgrade), `harden-below-nxdomain` uses NXDOMAIN answers to stop resolving names below them, and `qname-minimisation` only sends each server the part of the name it needs. They are enabled by default.")
    .with_fix(format!("Remove the `harden-glue: no`, `harden-dnssec-stripped: no`, `harden-below-nxdomain: no` and `qname-minimisation: no` settings from {}.", CONF))
    .register(r);

    check::Check::new(
        "UNB_006",
        "Unbound protects against DNS rebinding",
        Severity::Low,
        vec!["unbound", "dns", "server"],
        unbound::check_private_address,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("`private-address` removes the private addresses from the answers of public names: without it, a web page from an attacker can resolve its own name to an internal address and reach internal services from the browser (DNS rebinding). Internal zones are allowed with `private-domain`.")
    .with_fix(format!("Add `private-address:` lines for `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fd00::/8` and `fe80::/10` in {}, and `private-domain:` for the internal zones.", CONF))
    .register(r);

    check::Check::new(
        "UNB_007",
        "Unbound remote control is not exposed without authentication",
        Severity::High,
        vec!["unbound", "dns", "server"],
        unbound::check_remote_control,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("`unbound-control` can flush and poison the cache, change the forwarders and stop the server. With `control-use-cert: no` it is not authenticated, which is only safe on a loopback address or a Unix socket.")
    .with_fix("In the `remote-control:` clause, set `control-interface` to `127.0.0.1` or a Unix socket path, or remove `control-use-cert: no`.")
    .register(r);

    check::Check::new(
        "UNB_008",
        "Unbound does not run as root",
        Severity::Medium,
        vec!["unbound", "dns", "server"],
        unbound::check_username,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("Unbound drops root privileges to `username` (`unbound` by default) after binding its ports. `username: \"\"` keeps them, so a flaw in the resolver gives root access.")
    .with_fix(format!("Remove the `username` setting from {}, or set it to `unbound`.", CONF))
    .register(r);

    check::Check::new(
        "UNB_009",
        "Unbound configuration files permissions",
        Severity::Medium,
        vec!["unbound", "dns", "server"],
        unbound::check_config_permissions,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("Unbound reads its configuration as root: a user able to write it or an included file can redirect the names resolved for every client or keep root privileges.")
    .with_fix("Run `chown root:root` and `chmod 644` on `/etc/unbound/unbound.conf` and its included files.")
    .register(r);

    check::Check::new(
        "UNB_010",
        "Unbound remote control keys are not accessible to other users",
        Severity::Medium,
        vec!["unbound", "dns", "server"],
        unbound::check_key_permissions,
        vec![unbound::init_unbound_config],
    )
    .skip_when(unbound::skip_no_unbound)
    .with_description("The `unbound_control.key` and `unbound_server.key` private keys authenticate `unbound-control` and the server: a user reading them can control the resolver.")
    .with_fix("Run `chown root:unbound` and `chmod 640` on `/etc/unbound/unbound_control.key` and `/etc/unbound/unbound_server.key`.")
    .register(r);
}
