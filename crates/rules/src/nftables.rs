//! nftables firewall.
//!
//! Checks the nftables ruleset: default deny policies, loopback traffic, and
//! that it is loaded at boot. On the running host the loaded ruleset is read
//! with `nft list ruleset`, with `--root` the boot configuration.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::nftables;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "NFT_001",
        "nftables service is enabled",
        Severity::Medium,
        vec!["nftables", "firewall", "server", "workstation"],
        nftables::check_service_enabled,
        vec![],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("The ruleset loaded in the kernel is lost on reboot, the `nftables` service loads the configuration (`/etc/nftables.conf`, `/etc/sysconfig/nftables.conf` on RHEL) at boot. Without it the host boots with no firewall.")
    .with_fix("`systemctl enable nftables`, or `rc-update add nftables` on OpenRC.")
    .with_link("https://wiki.nftables.org/wiki-nftables/index.php/Scripting")
    .register(r);

    check::Check::new(
        "NFT_002",
        "nftables drops incoming traffic by default",
        Severity::High,
        vec!["nftables", "firewall", "server", "workstation"],
        |ctx| nftables::check_default_deny(ctx, "input"),
        vec![nftables::init_nft_ruleset],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("A filter base chain on the `input` hook must drop the packets no rule accepted, with `policy drop` or a final `drop` or `reject` rule, so only the services explicitly opened are reachable. An `inet` table covers IPv4 and IPv6, an `ip` table leaves IPv6 open.")
    .with_fix("In an `inet` table: `chain input { type filter hook input priority filter; policy drop; ... }`, after rules accepting loopback, established connections and the needed services.")
    .with_link("https://wiki.nftables.org/wiki-nftables/index.php/Simple_ruleset_for_a_server")
    .register(r);

    check::Check::new(
        "NFT_003",
        "nftables drops forwarded traffic by default",
        Severity::Medium,
        vec!["nftables", "firewall", "server", "workstation"],
        |ctx| nftables::check_default_deny(ctx, "forward"),
        vec![nftables::init_nft_ruleset],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("Without a `forward` chain dropping by default, a host with forwarding enabled routes any traffic between its interfaces, and container or VM networks. A host that is not a router must not forward packets.")
    .with_fix("In an `inet` table: `chain forward { type filter hook forward priority filter; policy drop; }`, accepting only the forwarding needed.")
    .register(r);

    check::Check::new(
        "NFT_004",
        "nftables drops outgoing traffic by default",
        Severity::Low,
        vec!["nftables", "firewall", "server"],
        |ctx| nftables::check_default_deny(ctx, "output"),
        vec![nftables::init_nft_ruleset],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("Filtering outgoing traffic limits what a compromised service can reach: data exfiltration, command and control, and lateral movement. It requires allowing every outgoing flow the host needs (DNS, NTP, updates...).")
    .with_fix("In an `inet` table: `chain output { type filter hook output priority filter; policy drop; ... }`, after rules accepting loopback, established connections and the needed destinations.")
    .register(r);

    check::Check::new(
        "NFT_005",
        "nftables accepts loopback traffic",
        Severity::Low,
        vec!["nftables", "firewall", "server", "workstation"],
        nftables::check_loopback_accept,
        vec![nftables::init_nft_ruleset],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("Local services talk over the loopback interface, a default deny `input` chain must accept it explicitly, for IPv4 and IPv6.")
    .with_fix("Add `iif lo accept` at the top of the `input` chain of an `inet` table.")
    .register(r);

    check::Check::new(
        "NFT_006",
        "nftables drops spoofed loopback addresses",
        Severity::Medium,
        vec!["nftables", "firewall", "server", "workstation"],
        nftables::check_loopback_spoof,
        vec![nftables::init_nft_ruleset],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("Packets with a loopback source address (`127.0.0.0/8`, `::1`) can only come from the loopback interface. Received on another interface they are spoofed, to reach services that trust local clients.")
    .with_fix("In the `input` chain of an `inet` table add: `iif != lo ip saddr 127.0.0.0/8 drop` and `iif != lo ip6 saddr ::1 drop`.")
    .register(r);

    check::Check::new(
        "NFT_007",
        "nftables configuration files permissions are restricted",
        Severity::Medium,
        vec!["nftables", "firewall", "server", "workstation"],
        nftables::check_config_permissions,
        vec![nftables::init_nft_config_files],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("The configuration and its includes define the firewall loaded at boot, a user able to write them can open the host at the next reboot. They must be owned by root and not writable by group or others.")
    .with_fix("`chown root:root /etc/nftables.conf && chmod 644 /etc/nftables.conf`, and the same on included files.")
    .register(r);

    check::Check::new(
        "NFT_008",
        "nftables is the only firewall service enabled",
        Severity::Low,
        vec!["nftables", "firewall", "server", "workstation"],
        nftables::check_single_firewall,
        vec![],
    )
    .skip_when(nftables::skip_no_nft)
    .with_description("`firewalld`, `ufw` and the `iptables` service also load rules at boot. Enabled with the `nftables` service, they flush or add rules in an order that is hard to predict, and the effective firewall is not the one configured.")
    .with_fix("Use a single firewall manager: disable the other service (`systemctl disable --now firewalld`), or disable `nftables` when using `firewalld` or `ufw`.")
    .register(r);
}
