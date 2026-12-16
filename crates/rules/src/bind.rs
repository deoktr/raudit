//! BIND DNS server.
//!
//! Checks the BIND 9 (`named`) DNS server: information disclosure, open
//! recursion, zone transfers and dynamic updates, DNSSEC validation, the
//! process user and the permissions of the configuration and key files.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::bind;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "BND_001",
        "BIND version is hidden",
        Severity::Low,
        vec!["bind", "dns", "server"],
        bind::check_version_hidden,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("Without `version` in `options`, anyone can read the exact BIND release with a `version.bind` CHAOS TXT query (`dig @server version.bind chaos txt`), and look up the vulnerabilities it is exposed to.")
    .with_fix("Set `version \"none\";` in the `options` block.")
    .with_link("https://bind9.readthedocs.io/en/stable/reference.html#namedconf-statement-version")
    .register(r);

    check::Check::new(
        "BND_002",
        "BIND host name is hidden",
        Severity::Low,
        vec!["bind", "dns", "server"],
        bind::check_hostname_hidden,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("Without `hostname` in `options`, BIND answers `hostname.bind` and `id.server` CHAOS TXT queries with the host name of the server, revealing internal naming to anyone able to query it.")
    .with_fix("Set `hostname none;` in the `options` block.")
    .register(r);

    check::Check::new(
        "BND_003",
        "BIND recursion is not open to any client",
        Severity::High,
        vec!["bind", "dns", "server"],
        bind::check_no_open_recursion,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("An open resolver answers recursive queries from the whole Internet: it is used to amplify reflected denial of service attacks, and exposes its cache to poisoning and snooping. `allow-recursion` and `allow-query-cache` default to `localnets; localhost;`, setting either to `any` (or `0.0.0.0/0`, `::/0`, directly or through an `acl`) while `recursion` is enabled opens the resolver. Views are checked one by one, inheriting `options`.")
    .with_fix("Set `recursion no;` on an authoritative-only server, else restrict `allow-recursion` and `allow-query-cache` to the client networks, e.g. `allow-recursion { localhost; 192.0.2.0/24; };`.")
    .with_link("https://kb.isc.org/docs/aa-00269")
    .register(r);

    check::Check::new(
        "BND_004",
        "BIND zone transfers are restricted",
        Severity::Medium,
        vec!["bind", "dns", "server"],
        bind::check_transfer_restricted,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("A zone transfer (AXFR) hands out every record of the zone, mapping the internal hosts and services. `allow-transfer` defaults to `any` before BIND 9.20 and `none` since, so every primary and secondary zone must set it, in the zone, its view or `options`, to the secondary servers or a TSIG key, never to any client.")
    .with_fix("Set `allow-transfer { none; };` in `options`, and allow the secondaries in the zones they serve, preferably with a TSIG key: `allow-transfer { key \"transfer-key\"; };`.")
    .with_link("https://gitlab.isc.org/isc-projects/bind9/-/issues/4728")
    .register(r);

    check::Check::new(
        "BND_005",
        "BIND dynamic updates are not open to any client",
        Severity::High,
        vec!["bind", "dns", "server"],
        bind::check_update_restricted,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("`allow-update` set to `any` (or `0.0.0.0/0`, `::/0`, directly or through an `acl`) lets any client add, change or delete the records of the zone with an RFC 2136 UPDATE message, redirecting its traffic. `allow-update-forwarding` set to `any` on a secondary forwards such updates to the primary.")
    .with_fix("Remove `allow-update { any; };`, and authorize the updates with a TSIG key through `update-policy` or `allow-update { key \"update-key\"; };`.")
    .register(r);

    check::Check::new(
        "BND_006",
        "BIND DNSSEC validation is enabled",
        Severity::Medium,
        vec!["bind", "dns", "server"],
        bind::check_dnssec_validation,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("DNSSEC validation rejects the forged answers of cache poisoning attacks on signed zones. `dnssec-validation` defaults to `auto`, using the built-in root trust anchor, `dnssec-validation no;` turns it off for the resolver.")
    .with_fix("Remove `dnssec-validation no;`, or set `dnssec-validation auto;`.")
    .register(r);

    check::Check::new(
        "BND_007",
        "BIND configuration file permissions",
        Severity::Medium,
        vec!["bind", "dns", "server"],
        bind::check_config_permissions,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("Anyone able to write the configuration of a server that starts as root can open recursion and zone transfers, add zones redirecting traffic, or load a plugin as root.")
    .with_fix("`chown root` `named.conf` and the files it includes, and `chmod go-w` them, the group may stay `bind` or `named` to let the server read them.")
    .register(r);

    check::Check::new(
        "BND_008",
        "BIND key files are not accessible to others",
        Severity::High,
        vec!["bind", "dns", "server"],
        bind::check_key_permissions,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("A TSIG `secret` authorizes zone transfers and dynamic updates, the `rndc` key controls the server (reload, freeze, dump the cache). Every configuration file holding a `secret`, `/etc/bind/rndc.key` and `/etc/rndc.key` must not be readable by others.")
    .with_fix("`chmod o-rwx` the key files, `chown root:bind` (Debian) or `root:named` (RHEL) with mode 640.")
    .register(r);

    check::Check::new(
        "BND_009",
        "BIND named does not run as root",
        Severity::High,
        vec!["bind", "dns", "server"],
        bind::check_not_root,
        vec![],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("named parses untrusted DNS messages from the network, a memory corruption bug in it gives the attacker the privileges of the process. With `-u`, named drops root after binding port 53. Each running `named` process must have no UID 0 (real, effective, saved or filesystem). A warning is reported when named is not running.")
    .with_fix("Start named with `-u bind` (Debian, `OPTIONS` in `/etc/default/named`) or `-u named` (RHEL, the default of `named.service`).")
    .register(r);

    check::Check::new(
        "BND_010",
        "BIND response rate limiting is configured",
        Severity::Low,
        vec!["bind", "dns", "server"],
        bind::check_rate_limit,
        vec![bind::init_bind_config],
    )
    .skip_when(bind::skip_no_bind)
    .with_description("Response rate limiting (RRL) caps the identical answers sent to a client network, so a server reachable from the Internet, an authoritative one in particular, cannot be used to amplify a reflected denial of service attack with spoofed queries. It is off unless `rate-limit` is set in `options` or every view.")
    .with_fix("Add `rate-limit { responses-per-second 10; };` to the `options` block.")
    .with_link("https://kb.isc.org/docs/aa-00994")
    .register(r);
}
