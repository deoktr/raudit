//! OpenVPN server and client.
//!
//! Checks the OpenVPN instances configured in `/etc/openvpn`, its `server`
//! and `client` subdirectories: control and data channel cryptography,
//! certificate verification, post-quantum key exchange, privileges,
//! compression, management interface exposure and the configuration and key
//! file permissions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::openvpn;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "OVP_001",
        "OpenVPN TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["openvpn", "server", "tls"],
        openvpn::check_tls_version_min,
        vec![openvpn::init_openvpn_config, openvpn::init_openvpn_version],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and rely on broken constructions. OpenVPN 2.6 defaults to a TLS 1.2 minimum for the control channel, older versions accept TLS 1.0 unless `tls-version-min` is set. Every TLS instance (server, client or TLS peer) is checked.")
    .with_fix("Set `tls-version-min 1.2` in every configuration file, and upgrade to OpenVPN 2.6 or later.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "OVP_002",
        "OpenVPN control channel TLS 1.2 cipher list has no weak cipher",
        Severity::Medium,
        vec!["openvpn", "server", "tls"],
        openvpn::check_tls_cipher,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The `tls-cipher` option selects the TLS 1.2 cipher suites of the control channel, it must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. The OpenSSL defaults, used when unset, exclude them.")
    .with_fix("Remove `tls-cipher`, or restrict it to ECDHE AEAD suites such as `TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384`.")
    .register(r);

    check::Check::new(
        "OVP_003",
        "OpenVPN data channel has no weak cipher",
        Severity::High,
        vec!["openvpn", "server", "tls"],
        openvpn::check_data_ciphers,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The `data-ciphers` (`ncp-ciphers`), `data-ciphers-fallback` and `cipher` options select the ciphers encrypting the tunnel traffic. 64-bit block ciphers (Blowfish `BF-CBC`, the default before OpenVPN 2.5, CAST5, DES, 3DES, IDEA) are open to the SWEET32 attack, and `none` disables the encryption. OpenVPN 2.5+ appends `cipher` to the negotiable list.")
    .with_fix("Set `data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` and remove `cipher BF-CBC` or any other weak cipher.")
    .with_link("https://sweet32.info/")
    .register(r);

    check::Check::new(
        "OVP_004",
        "OpenVPN HMAC digest is not broken",
        Severity::High,
        vec!["openvpn", "server"],
        openvpn::check_auth_digest,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The `auth` option selects the HMAC digest authenticating the `tls-auth` packets and the data channel with CBC ciphers. `none` disables the packet authentication, MD4 and MD5 are broken.")
    .with_fix("Set `auth SHA256`, or remove the `auth` option.")
    .register(r);

    check::Check::new(
        "OVP_005",
        "OpenVPN control channel is protected by tls-crypt or tls-auth",
        Severity::Medium,
        vec!["openvpn", "server", "tls"],
        openvpn::check_tls_auth,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("`tls-crypt`, `tls-crypt-v2` and `tls-auth` add a pre-shared key authenticating (and with `tls-crypt` encrypting) the control channel packets. Unauthenticated packets are dropped before reaching the TLS stack, protecting from port scanning, denial of service and TLS implementation vulnerabilities. Inline `<tls-crypt>` blocks count.")
    .with_fix("Generate a key with `openvpn --genkey tls-crypt ta.key`, then set `tls-crypt ta.key` on the server and the clients.")
    .with_link("https://community.openvpn.net/openvpn/wiki/Hardening")
    .register(r);

    check::Check::new(
        "OVP_006",
        "OpenVPN server requires a client certificate",
        Severity::High,
        vec!["openvpn", "server", "tls"],
        openvpn::check_verify_client_cert,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("With `verify-client-cert none` or `optional`, or the deprecated `client-cert-not-required`, the server accepts clients without a certificate and relies on username and password authentication alone. Only server configurations are checked.")
    .with_fix("Remove `verify-client-cert none|optional` and `client-cert-not-required`, the default `verify-client-cert require` asks every client for a certificate signed by the `ca`.")
    .register(r);

    check::Check::new(
        "OVP_007",
        "OpenVPN client verifies the server certificate usage",
        Severity::High,
        vec!["openvpn", "server", "tls"],
        openvpn::check_remote_cert_tls,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("Without `remote-cert-tls server` (or `verify-x509-name`, `peer-fingerprint`), a client accepts any certificate signed by the CA, including another client's one: any client of the VPN can impersonate the server to the others. Only client configurations are checked.")
    .with_fix("Add `remote-cert-tls server` to every client configuration, and `verify-x509-name <server CN> name` when possible.")
    .with_link("https://community.openvpn.net/openvpn/wiki/Hardening")
    .register(r);

    check::Check::new(
        "OVP_008",
        "OpenVPN server drops root privileges",
        Severity::Medium,
        vec!["openvpn", "server"],
        openvpn::check_drop_privileges,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The `user` and `group` options make OpenVPN drop its root privileges after initialization, limiting the impact of a remote compromise. Only server configurations are checked.")
    .with_fix("Add `user nobody` and `group nogroup` (or a dedicated `openvpn` user and group) to the server configuration, with `persist-key` and `persist-tun`.")
    .register(r);

    check::Check::new(
        "OVP_009",
        "OpenVPN script security does not pass passwords to scripts",
        Severity::Medium,
        vec!["openvpn", "server"],
        openvpn::check_script_security,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("`script-security 3` lets OpenVPN pass passwords to external scripts through environment variables, readable by other processes of the same user.")
    .with_fix("Set `script-security 2` or lower, and use `auth-user-pass-verify` with the `via-file` method.")
    .register(r);

    check::Check::new(
        "OVP_010",
        "OpenVPN server does not allow duplicate client certificates",
        Severity::Low,
        vec!["openvpn", "server"],
        openvpn::check_duplicate_cn,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("`duplicate-cn` lets several clients connect at the same time with the same certificate, a stolen certificate is then used unnoticed alongside the legitimate one. Only server configurations are checked.")
    .with_fix("Remove `duplicate-cn` and issue one certificate per client.")
    .register(r);

    check::Check::new(
        "OVP_011",
        "OpenVPN tunnel compression is disabled",
        Severity::Medium,
        vec!["openvpn", "server"],
        openvpn::check_compression,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("Compressing data before encryption leaks information about the plaintext through the packet size (VORACLE attack). `compress lzo|lz4|lz4-v2` and `comp-lzo` (other than `no`) enable it, unless `allow-compression no` is set. `compress` alone and `compress stub` only frame packets.")
    .with_fix("Remove `compress` and `comp-lzo`, and set `allow-compression no`.")
    .with_link("https://community.openvpn.net/openvpn/wiki/VORACLE")
    .register(r);

    check::Check::new(
        "OVP_012",
        "OpenVPN management interface is restricted",
        Severity::High,
        vec!["openvpn", "server"],
        openvpn::check_management,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The management interface controls the OpenVPN instance: killing clients, reading their addresses or, with `management-query-passwords`, their credentials. It must be a UNIX socket, or listen on a loopback address with a password file.")
    .with_fix("Use `management /run/openvpn/server.sock unix`, or `management 127.0.0.1 7505 /etc/openvpn/management.pw`.")
    .register(r);

    check::Check::new(
        "OVP_013",
        "OpenVPN static key mode is not used",
        Severity::High,
        vec!["openvpn", "server"],
        openvpn::check_no_static_key,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The static key mode (`secret` without TLS) has no forward secrecy and uses the same key for every session, a leaked key decrypts all recorded traffic. It is deprecated and removed in OpenVPN 2.7.")
    .with_fix("Switch to the TLS mode with certificates, or `peer-fingerprint` for point-to-point links.")
    .register(r);

    check::Check::new(
        "OVP_014",
        "OpenVPN configuration files are owned by root",
        Severity::Medium,
        vec!["openvpn", "server"],
        openvpn::check_config_owner,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The configuration files define the keys, scripts and routes of OpenVPN, which runs them as root: a non-root owner can rewrite them and execute commands as root at the next restart. Every `*.conf` file of `/etc/openvpn`, `/etc/openvpn/server` and `/etc/openvpn/client` is checked.")
    .with_fix("`chown root:root /etc/openvpn/*.conf /etc/openvpn/server/*.conf /etc/openvpn/client/*.conf`")
    .register(r);

    check::Check::new(
        "OVP_015",
        "OpenVPN configuration files are not writable by other users",
        Severity::Medium,
        vec!["openvpn", "server"],
        openvpn::check_config_permissions,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The configuration files must not be writable by other users than their owner, and must have permissions 640 or stricter when they hold inline secret keys (`<key>`, `<tls-crypt>`, `<tls-auth>`, `<secret>`, `<pkcs12>`).")
    .with_fix("`chmod 644` the configuration files, `chmod 600` those holding inline keys.")
    .register(r);

    check::Check::new(
        "OVP_016",
        "OpenVPN private keys are not readable by other users",
        Severity::High,
        vec!["openvpn", "server", "tls"],
        openvpn::check_key_permissions,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("A leaked private key or `tls-crypt` key lets an attacker impersonate the server or a client. The files of the `key`, `pkcs12`, `secret`, `tls-auth`, `tls-crypt` and `tls-crypt-v2` options (relative paths resolved against `cd` or the configuration directory) must have permissions 640 or stricter.")
    .with_fix("`chmod 600` the key files and `chown root` them.")
    .register(r);

    check::Check::new(
        "OVP_017",
        "OpenVPN TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["openvpn", "server", "tls", "pqc"],
        openvpn::check_tls_library_pqc,
        vec![openvpn::init_openvpn_version],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("Post-quantum key exchange protects the control channel, and the data channel keys derived from it, against decryption by a future quantum computer (harvest now, decrypt later). OpenVPN delegates the key exchange to its TLS library, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library is read from the `library versions` line of `openvpn --version`.")
    .with_fix("Upgrade OpenVPN to a build linked against OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "OVP_018",
        "OpenVPN TLS 1.3 is enabled",
        Severity::Medium,
        vec!["openvpn", "server", "tls", "pqc"],
        openvpn::check_tls13_enabled,
        vec![openvpn::init_openvpn_config],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, an instance restricted to older protocols with `tls-version-max 1.2` can never negotiate them.")
    .with_fix("Remove `tls-version-max` from the configuration files.")
    .register(r);

    check::Check::new(
        "OVP_019",
        "OpenVPN TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["openvpn", "server", "tls", "pqc"],
        openvpn::check_tls_groups_pqc,
        vec![openvpn::init_openvpn_config, openvpn::init_openvpn_version],
    )
    .skip_when(openvpn::skip_no_openvpn)
    .with_description("The `tls-groups` option selects the key exchange groups of the control channel, an ML-KEM hybrid group (`X25519MLKEM768`) must be in it for post-quantum peers to negotiate it. An unset value uses the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+. Every TLS instance is checked.")
    .with_fix("Set `tls-groups X25519MLKEM768:X25519:prime256v1` with OpenVPN linked against a TLS library supporting ML-KEM.")
    .register(r);
}
