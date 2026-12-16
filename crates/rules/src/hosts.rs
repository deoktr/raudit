//! Hosts file (`/etc/hosts`).
//!
//! Checks that the local names resolve to the loopback addresses.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::hosts;

const IPV4_LOCALHOST: &str = "Ensures localhost resolves to the IPv4 loopback address without relying on DNS, preventing spoofing and breakage of services that bind to, or trust localhost.";
const IPV6_LOCALHOST: &str = "Ensures localhost resolves to the IPv6 loopback address without relying on DNS, preventing spoofing and breakage of services that bind to, or trust localhost.";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "HST_001",
        "Hosts file resolves `localhost` to `127.0.0.1`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "127.0.0.1", "localhost"),
        vec![hosts::init_hosts],
    )
    .with_description(IPV4_LOCALHOST)
    .with_fix("Add `127.0.0.1 localhost` to `/etc/hosts`.")
    .register(r);

    check::Check::new(
        "HST_002",
        "Hosts file resolves `localhost.localdomain` to `127.0.0.1`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "127.0.0.1", "localhost.localdomain"),
        vec![hosts::init_hosts],
    )
    .with_description(IPV4_LOCALHOST)
    .with_fix("Add `127.0.0.1 localhost.localdomain` to `/etc/hosts`.")
    .register(r);

    check::Check::new(
        "HST_003",
        "Hosts file resolves `local` to `127.0.0.1`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "127.0.0.1", "local"),
        vec![hosts::init_hosts],
    )
    .with_description(IPV4_LOCALHOST)
    .with_fix("Add `127.0.0.1 local` to `/etc/hosts`.")
    .register(r);

    check::Check::new(
        "HST_004",
        "Hosts file resolves `localhost` to `::1`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "::1", "localhost"),
        vec![hosts::init_hosts],
    )
    .with_description(IPV6_LOCALHOST)
    .with_fix("Add `::1 localhost` to `/etc/hosts`.")
    .register(r);

    check::Check::new(
        "HST_005",
        "Hosts file resolves `ip6-localhost` to `::1`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "::1", "ip6-localhost"),
        vec![hosts::init_hosts],
    )
    .with_description(IPV6_LOCALHOST)
    .with_fix("Add `::1 ip6-localhost` to `/etc/hosts`.")
    .register(r);

    check::Check::new(
        "HST_006",
        "Hosts file resolves `ip6-loopback` to `::1`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "::1", "ip6-loopback"),
        vec![hosts::init_hosts],
    )
    .with_description(IPV6_LOCALHOST)
    .with_fix("Add `::1 ip6-loopback` to `/etc/hosts`.")
    .register(r);

    check::Check::new(
        "HST_007",
        "Hosts file resolves `0.0.0.0` to `0.0.0.0`",
        Severity::Low,
        vec!["hosts", "server", "workstation"],
        |ctx| hosts::entry_present(ctx, "0.0.0.0", "0.0.0.0"),
        vec![hosts::init_hosts],
    )
    .with_description("0.0.0.0 does not resolve to a host")
    .with_fix("Add `0.0.0.0 0.0.0.0` to `/etc/hosts`.")
    .register(r);
}
