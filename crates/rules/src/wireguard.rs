//! WireGuard interfaces.
//!
//! Checks the WireGuard interfaces configured for `wg-quick` in
//! `/etc/wireguard` and for systemd-networkd in `.netdev` files with
//! `Kind=wireguard`: configuration, directory and key file permissions,
//! pre-shared keys for post-quantum resistance, key reuse and `SaveConfig`.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::wireguard;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "WRG_001",
        "WireGuard configuration files are owned by root",
        Severity::Medium,
        vec!["wireguard", "server"],
        wireguard::check_config_owner,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("A configuration file owned by another user can be rewritten by it: peers and `PostUp` commands run as root by `wg-quick` are then under its control. `wg-quick` files must belong to `root:root`, systemd-networkd `.netdev` files to root, with the `systemd-network` group allowed.")
    .with_fix("Run `chown root:root /etc/wireguard/*.conf`, and `chown root:systemd-network` on the WireGuard `.netdev` files.")
    .register(r);

    check::Check::new(
        "WRG_002",
        "WireGuard configuration files are not accessible to other users",
        Severity::High,
        vec!["wireguard", "server"],
        wireguard::check_config_permissions,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("A configuration file holding an inline `PrivateKey` or `PresharedKey` lets any user reading it impersonate the interface or decrypt recorded traffic. `wg-quick` files with a key must have permissions 600, `.netdev` files with a key 640 (read by the `systemd-network` group). Files without a key must not be writable by group or others.")
    .with_fix("Run `chmod 600 /etc/wireguard/*.conf`, and `chmod 640` on the WireGuard `.netdev` files, or move the keys to `PrivateKeyFile=` and `PresharedKeyFile=`.")
    .with_link("https://man7.org/linux/man-pages/man8/wg-quick.8.html")
    .register(r);

    check::Check::new(
        "WRG_003",
        "WireGuard key files are not accessible to other users",
        Severity::High,
        vec!["wireguard", "server"],
        wireguard::check_key_permissions,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("Key files referenced by systemd-networkd `PrivateKeyFile=` and `PresharedKeyFile=`, or by `wg set ... private-key|preshared-key <file>` in the `wg-quick` hooks, must exist, be owned by root, unreadable by others and not writable by their group.")
    .with_fix("Run `chown root:systemd-network <key>` and `chmod 640 <key>` (or `600` for `wg-quick` keys).")
    .with_link("https://man7.org/linux/man-pages/man5/systemd.netdev.5.html")
    .register(r);

    check::Check::new(
        "WRG_004",
        "WireGuard configuration directory is only accessible to root",
        Severity::Medium,
        vec!["wireguard", "server"],
        wireguard::check_dir_permissions,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("`/etc/wireguard` holds the `wg-quick` configuration and usually the key files. A directory accessible to other users exposes new files created with a loose umask, and a writable one lets them replace the configuration.")
    .with_fix("Run `chown root:root /etc/wireguard` and `chmod 700 /etc/wireguard`.")
    .register(r);

    check::Check::new(
        "WRG_005",
        "WireGuard peers use a pre-shared key",
        Severity::Low,
        vec!["wireguard", "server", "pqc"],
        wireguard::check_preshared_key,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("The WireGuard handshake relies on Curve25519 alone: traffic recorded today can be decrypted by a future quantum computer. A per-peer pre-shared key mixed into the handshake is the protocol's post-quantum mitigation. `PresharedKey` (wg-quick) and `PresharedKeyFile=` (networkd) count.")
    .with_fix("Generate a key per peer with `wg genpsk`, and set it as `PresharedKey` in the `[Peer]` section on both ends.")
    .with_link("https://www.wireguard.com/protocol/")
    .register(r);

    check::Check::new(
        "WRG_006",
        "WireGuard pre-shared keys are not reused across peers",
        Severity::Low,
        vec!["wireguard", "server"],
        wireguard::check_unique_preshared_key,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("A pre-shared key shared by several peers of an interface is known to all of them, and a single leak removes the post-quantum protection of every one. Inline `PresharedKey` values are compared within each file.")
    .with_fix("Generate a distinct key per peer with `wg genpsk`.")
    .register(r);

    check::Check::new(
        "WRG_007",
        "WireGuard wg-quick does not save the runtime configuration",
        Severity::Low,
        vec!["wireguard", "server"],
        wireguard::check_save_config,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("With `SaveConfig = true`, `wg-quick down` overwrites the configuration file with the running interface state: a peer added at runtime, legitimately or not, becomes persistent and the reviewed file is silently replaced.")
    .with_fix("Remove `SaveConfig = true` from the `[Interface]` section and manage peers in the configuration file.")
    .with_link("https://man7.org/linux/man-pages/man8/wg-quick.8.html")
    .register(r);

    check::Check::new(
        "WRG_008",
        "WireGuard interfaces do not share a private key",
        Severity::Low,
        vec!["wireguard", "server"],
        wireguard::check_unique_private_key,
        vec![wireguard::init_wireguard_config],
    )
    .skip_when(wireguard::skip_no_wireguard)
    .with_description("Interfaces sharing an inline `PrivateKey` share an identity: a peer of one interface is accepted by the other, and a leak of one configuration compromises both.")
    .with_fix("Generate a key per interface with `wg genkey`.")
    .register(r);
}
