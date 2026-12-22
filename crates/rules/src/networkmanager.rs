//! NetworkManager.
//!
//! Checks the NetworkManager connection profiles: permissions of the
//! secrets they hold, Wi-Fi security, automatic connections and 802.1X
//! server validation.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::networkmanager;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "NMG_001",
        "NetworkManager connection profiles are only accessible to root",
        Severity::Medium,
        vec!["networkmanager", "network"],
        networkmanager::check_profile_permissions,
        vec![networkmanager::init_nm_profiles],
    )
    .skip_when(networkmanager::skip_no_networkmanager)
    .with_description("The `.nmconnection` profiles hold Wi-Fi passphrases, VPN and WireGuard private keys and 802.1X passwords. NetworkManager ignores a profile not owned by root with mode 600, but its secrets are still readable by the users it is open to.")
    .with_fix("Run `chown root:root` and `chmod 600` on the files of `/etc/NetworkManager/system-connections`, then `nmcli connection reload`.")
    .with_link("https://networkmanager.dev/docs/api/latest/nm-settings-keyfile.html")
    .register(r);

    check::Check::new(
        "NMG_002",
        "NetworkManager Wi-Fi profiles do not use open or WEP networks",
        Severity::Medium,
        vec!["networkmanager", "network", "wifi"],
        networkmanager::check_wifi_security,
        vec![networkmanager::init_nm_profiles],
    )
    .skip_when(networkmanager::skip_no_networkmanager)
    .with_description("An open Wi-Fi network sends the traffic in plaintext to anyone in range, and any access point with the same name is joined automatically. WEP (`key-mgmt=none` with a WEP key, `ieee8021x` dynamic WEP) is broken in minutes.")
    .with_fix("Use WPA2 or WPA3 (`key-mgmt=wpa-psk`, `sae` or `wpa-eap`) in the `[wifi-security]` section, or remove the profile with `nmcli connection delete`.")
    .register(r);

    check::Check::new(
        "NMG_003",
        "NetworkManager 802.1X profiles validate the server certificate",
        Severity::High,
        vec!["networkmanager", "network", "wifi", "tls"],
        networkmanager::check_8021x_server_validation,
        vec![networkmanager::init_nm_profiles],
    )
    .skip_when(networkmanager::skip_no_networkmanager)
    .with_description("With PEAP, TTLS or EAP-TLS, the client authenticates the network from its certificate. Without `ca-cert` (or `system-ca-certs=true`), any rogue access point or switch is accepted and captures the inner credentials (MSCHAPv2 hashes are cracked offline). With a public CA, `domain-suffix-match` is also needed, otherwise any certificate of that CA is accepted.")
    .with_fix("Set `ca-cert` to the CA of the authentication server and `domain-suffix-match` to its name in the `[802-1x]` section of the profile.")
    .register(r);

    check::Check::new(
        "NMG_004",
        "NetworkManager Wi-Fi profiles do not connect automatically",
        Severity::Medium,
        vec!["networkmanager", "network", "wifi"],
        networkmanager::check_wifi_autoconnect,
        vec![networkmanager::init_nm_profiles],
    )
    .skip_when(networkmanager::skip_no_networkmanager)
    .with_description("NetworkManager connects Wi-Fi profiles automatically by default (`connection.autoconnect=true`). A profile that autoconnects joins a known SSID without the user asking, exposing the host to a rogue access point with the same name and to untrusted networks. Disable `autoconnect` on every Wi-Fi profile and activate it manually when needed.")
    .with_fix("Set `autoconnect=false` in the `[connection]` section of each Wi-Fi profile, or run `nmcli connection modify <id> connection.autoconnect no`.")
    .with_link("https://networkmanager.dev/docs/api/latest/settings-connection.html")
    .register(r);
}
