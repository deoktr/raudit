//! systemd-resolved.
//!
//! Checks that systemd-resolved validates and encrypts DNS queries, does not
//! answer or trust local multicast name resolution, and is not exposed on the
//! network.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::resolved;
use raudit_modules::sysctl;

const CONF: &str = "`/etc/systemd/resolved.conf` (or a drop-in in `/etc/systemd/resolved.conf.d/`)";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "RSV_001",
        "systemd-resolved enforces DNSSEC validation",
        Severity::Medium,
        vec!["resolved", "dns", "systemd"],
        resolved::check_dnssec,
        vec![resolved::init_resolved_config],
    )
    .skip_when(resolved::skip_no_resolved)
    .with_description("Without DNSSEC validation, forged DNS answers (cache poisoning, on-path attacker) are accepted. `allow-downgrade` gives no protection against an attacker able to strip the DNSSEC records. Validation needs upstream servers and zones supporting DNSSEC.")
    .with_fix(format!("Set `DNSSEC=yes` in the `[Resolve]` section of {}, then `systemctl restart systemd-resolved`.", CONF))
    .with_link("https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html")
    .register(r);

    check::Check::new(
        "RSV_002",
        "systemd-resolved enforces DNS over TLS",
        Severity::Medium,
        vec!["resolved", "dns", "systemd"],
        resolved::check_dns_over_tls,
        vec![resolved::init_resolved_config, sysctl::init_sysctl_config],
    )
    .skip_when(resolved::skip_no_resolved)
    .with_description("Plain DNS queries can be read and altered on the network. `opportunistic` falls back to plain DNS and does not authenticate the server, an on-path attacker can downgrade it.")
    .with_fix(format!("Set `DNSOverTLS=yes` and `DNS=` to servers supporting DNS over TLS (`9.9.9.9#dns.quad9.net`) in {}.", CONF))
    .register(r);

    check::Check::new(
        "RSV_003",
        "systemd-resolved LLMNR is disabled",
        Severity::Medium,
        vec!["resolved", "dns", "systemd"],
        resolved::check_llmnr_disabled,
        vec![resolved::init_resolved_config],
    )
    .skip_when(resolved::skip_no_resolved)
    .with_description("LLMNR resolves names by asking the local network, any host on it can answer and redirect the connection (LLMNR poisoning, used to capture credentials). It also announces the hostname.")
    .with_fix(format!("Set `LLMNR=no` in {}.", CONF))
    .register(r);

    check::Check::new(
        "RSV_004",
        "systemd-resolved Multicast DNS is disabled",
        Severity::Low,
        vec!["resolved", "dns", "systemd"],
        resolved::check_mdns_disabled,
        vec![resolved::init_resolved_config],
    )
    .skip_when(resolved::skip_no_resolved)
    .with_description("Multicast DNS answers for `.local` names come from any host on the local network and can be spoofed, and responding announces the hostname. `resolve` still trusts the answers.")
    .with_fix(format!("Set `MulticastDNS=no` in {}.", CONF))
    .register(r);

    check::Check::new(
        "RSV_005",
        "systemd-resolved fallback DNS servers are set",
        Severity::Low,
        vec!["resolved", "dns", "systemd"],
        resolved::check_fallback_dns,
        vec![resolved::init_resolved_config],
    )
    .skip_when(resolved::skip_no_resolved)
    .with_description("When no DNS server is configured, systemd-resolved uses compiled-in public servers (Cloudflare, Google, Quad9), sending the queries outside the organization and bypassing its DNS filtering.")
    .with_fix(format!("Set `FallbackDNS=` to the internal servers, or empty to disable the fallback, in {}.", CONF))
    .register(r);

    check::Check::new(
        "RSV_006",
        "systemd-resolved stub listener is not exposed on the network",
        Severity::Medium,
        vec!["resolved", "dns", "systemd"],
        resolved::check_stub_listener_local,
        vec![resolved::init_resolved_config],
    )
    .skip_when(resolved::skip_no_resolved)
    .with_description("`DNSStubListenerExtra` on a non-loopback address makes the host an open resolver for the network, usable for DNS amplification and to query the internal names it resolves.")
    .with_fix(format!("Remove the `DNSStubListenerExtra` entries not on `127.0.0.0/8` or `::1` from {}.", CONF))
    .register(r);
}
