//! IPsec VPN (strongSwan and Libreswan).
//!
//! Checks the IPsec connections of `ipsec.conf` (Libreswan, legacy
//! strongSwan `starter`) and `swanctl.conf` (strongSwan `vici`): IKE version
//! and mode, IKE and ESP proposals, perfect forward secrecy, authentication,
//! pre-shared keys, post-quantum key exchange and the configuration, secrets
//! and private key file permissions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::ipsec;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "IPS_001",
        "IPsec connections do not initiate IKEv1",
        Severity::Medium,
        vec!["ipsec", "server"],
        ipsec::check_no_ikev1,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("IKEv1 is deprecated (RFC 9395): it lacks the IKEv2 protections against denial of service and reflection, its aggressive mode exposes the pre-shared key hash, and modern algorithms are not defined for it. Flagged settings: `keyexchange=ikev1`, Libreswan `ikev2=no|never|permit`, swanctl `version = 1`.")
    .with_fix("Set `keyexchange=ikev2` (`ipsec.conf`) or `version = 2` (`swanctl.conf`) on every connection, and migrate the IKEv1 peers.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc9395")
    .register(r);

    check::Check::new(
        "IPS_002",
        "IPsec IKEv1 aggressive mode is disabled",
        Severity::High,
        vec!["ipsec", "server"],
        ipsec::check_no_aggressive,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("In IKEv1 aggressive mode, the responder sends a hash derived from the pre-shared key before authenticating the peer: anybody who can reach the gateway gets it and cracks the key offline. Flagged settings: `aggressive=yes`, Libreswan `aggrmode=yes`, swanctl `aggressive = yes`.")
    .with_fix("Remove `aggressive=yes` (`aggrmode=yes`) and use IKEv2.")
    .register(r);

    check::Check::new(
        "IPS_003",
        "IPsec IKE proposals have no weak algorithm",
        Severity::High,
        vec!["ipsec", "server"],
        ipsec::check_ike_proposals,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("The IKE proposals (`ike=`, swanctl `proposals`) must not offer 64-bit block or broken ciphers (DES, 3DES, Blowfish, CAST, IDEA, RC5), MD5, or key exchange groups weaker than 2048-bit MODP (groups 1, 2, 5, 22 to 24, `ecp192`, `ecp224`), which RFC 8247 deprecates. An unset value uses the implementation defaults, which exclude them.")
    .with_fix("Set `ike=aes256gcm16-prfsha384-ecp384` (strongSwan) or `ike=aes_gcm256-sha2_384+sha2_256-dh20` (Libreswan), or remove the option.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8247")
    .register(r);

    check::Check::new(
        "IPS_004",
        "IPsec ESP and AH proposals have no weak algorithm",
        Severity::High,
        vec!["ipsec", "server"],
        ipsec::check_child_proposals,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("The ESP and AH proposals (`esp=`, `ah=`, Libreswan `phase2alg=`, swanctl `esp_proposals` and `ah_proposals`) protect the tunnel traffic. They must not offer NULL encryption, 64-bit block or broken ciphers (DES, 3DES, Blowfish, CAST, IDEA, RC5), MD5, or a weak key exchange group (RFC 8221).")
    .with_fix("Set `esp=aes256gcm16-ecp384` (strongSwan) or `esp=aes_gcm256` (Libreswan), or remove the option.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8221")
    .register(r);

    check::Check::new(
        "IPS_005",
        "IPsec SA rekeying uses perfect forward secrecy",
        Severity::Medium,
        vec!["ipsec", "server"],
        ipsec::check_pfs,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("Without perfect forward secrecy, the IPsec SA keys are derived from the IKE SA keys alone: compromising one IKE SA exposes the traffic of every rekeyed IPsec SA. strongSwan only runs a new key exchange when every ESP (or AH) proposal names a key exchange group, its default ESP proposals have none. Libreswan does it by default, unless `pfs=no` is set.")
    .with_fix("strongSwan: add a key exchange group to every ESP proposal, e.g. `esp=aes256gcm16-ecp384` or `esp_proposals = aes256gcm16-ecp384`. Libreswan: remove `pfs=no`.")
    .with_link("https://docs.strongswan.org/docs/latest/config/proposals.html")
    .register(r);

    check::Check::new(
        "IPS_006",
        "IPsec connections do not use NULL authentication",
        Severity::High,
        vec!["ipsec", "server"],
        ipsec::check_no_null_auth,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("The NULL authentication (RFC 7619) encrypts the traffic without authenticating the peer: anybody can establish the tunnel, and an active attacker can sit in the middle. It is meant for opportunistic encryption only. Flagged settings: `authby=null`, `leftauth=null`, `rightauth=null`, swanctl `auth = null`.")
    .with_fix("Authenticate both peers with certificates (`authby=rsasig`, swanctl `auth = pubkey`) or strong pre-shared keys.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc7619")
    .register(r);

    check::Check::new(
        "IPS_007",
        "IPsec pre-shared keys are at least 20 bytes long",
        Severity::High,
        vec!["ipsec", "server"],
        ipsec::check_psk_length,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("An attacker who records an IKE exchange authenticated with a pre-shared key, or completes one as initiator, can test candidate keys offline. A short or human-chosen key falls to a dictionary or brute force attack. The `PSK` entries of `ipsec.secrets` (and its includes) and the swanctl `secrets.ike*` sections are checked, `0x` hex and `0s` base64 values measured once decoded.")
    .with_fix("Generate random keys of 32 bytes or more, e.g. `openssl rand -base64 32`, or use certificates.")
    .with_link("https://docs.strongswan.org/docs/latest/howtos/securityRecommendations.html")
    .register(r);

    check::Check::new(
        "IPS_008",
        "IPsec configuration files are owned by root and not writable by other users",
        Severity::Medium,
        vec!["ipsec", "server"],
        ipsec::check_config_permissions,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("The IPsec daemon runs as root and loads plugins and `updown` scripts from its configuration: a user who can write it executes commands as root. Checked files: `ipsec.conf`, `swanctl.conf`, their includes, and `strongswan.conf`.")
    .with_fix("`chown root:root` the configuration files and `chmod 644` (or stricter) them.")
    .register(r);

    check::Check::new(
        "IPS_009",
        "IPsec secrets and private keys are not accessible to other users",
        Severity::High,
        vec!["ipsec", "server"],
        ipsec::check_secret_permissions,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("A leaked pre-shared key or private key lets an attacker impersonate the gateway or a peer. `ipsec.secrets` and its includes, the swanctl files defining `secrets`, the private keys of `ipsec.d/private` and `swanctl/{private,rsa,ecdsa,pkcs8,pkcs12}`, and the Libreswan NSS `key4.db` must be owned by root with permissions 640 or stricter.")
    .with_fix("`chown root:root` the files and `chmod 600` them.")
    .register(r);

    check::Check::new(
        "IPS_010",
        "IPsec IKE proposals offer a post-quantum key exchange",
        Severity::Medium,
        vec!["ipsec", "server", "pqc"],
        ipsec::check_ike_pqc,
        vec![ipsec::init_ipsec_config],
    )
    .skip_when(ipsec::skip_no_ipsec)
    .with_description("A key exchange recorded today can be decrypted by a future quantum computer (harvest now, decrypt later). IKEv2 adds ML-KEM as an additional key exchange (RFC 9370), offered with the `mlkem` methods in the IKE proposals, e.g. `ke1_mlkem768` since strongSwan 6.0. The default proposals have none.")
    .with_fix("Add an additional ML-KEM key exchange to the IKE proposals, e.g. `proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768` (strongSwan 6.0+), keeping a classical group for the peers without it.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc9370")
    .register(r);
}
