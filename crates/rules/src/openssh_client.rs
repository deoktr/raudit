//! OpenSSH client configuration (`ssh_config`).
//!
//! Checks the defaults of the SSH client: modern cryptographic algorithms, host
//! key verification and the privacy of known hosts.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::openssh_client;

const MOZILLA_LINK: &str = "https://infosec.mozilla.org/guidelines/openssh#openssh-client";

/// post-quantum hybrid ML-DSA-44 + Ed25519 signatures.
const HOST_KEY_ALGORITHMS: &str = "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp521-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp521,ecdsa-sha2-nistp384,ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com";

/// Post-quantum hybrid ML-DSA-44 + Ed25519 host keys (and certificates) only.
const HOST_KEY_ALGORITHMS_PQC: &str =
    "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519";

/// Same modern set as the sshd `SSH_038` check, with post-quantum hybrids.
const KEX_ALGORITHMS: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521";

/// Post-quantum hybrid key exchanges only, same as the `pqc` variant of the
/// sshd `SSH_038` check.
const KEX_ALGORITHMS_PQC: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com";

const MACS: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,umac-128@openssh.com";

/// Encrypt-then-MAC HMAC-SHA-2 only, in line with CNSA 2.0.
const MACS_PQC: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com";

const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "SSC_001",
        "SSH client is configured with `HashKnownHosts yes`",
        Severity::Low,
        vec!["openssh-client", "ssh", "mozilla"],
        |ctx| openssh_client::check_ssh_config(ctx, "HashKnownHosts", "yes"),
        vec![openssh_client::init_ssh_config],
    )
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("Hashing host names in `known_hosts` keeps a leaked file from revealing the list of servers a user connects to, which an attacker could otherwise use as a map for lateral movement.")
    .with_fix("In `/etc/ssh/ssh_config` add: `HashKnownHosts yes`")
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_002",
        format!("SSH client is configured with `HostKeyAlgorithms {HOST_KEY_ALGORITHMS}`"),
        Severity::Medium,
        vec!["openssh-client", "ssh", "mozilla", "crypto"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "HostKeyAlgorithms", HOST_KEY_ALGORITHMS),
        vec![openssh_client::init_ssh_config],
    )
    .variant("standard")
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("Restricting accepted host key algorithms prevents a server, or an attacker in the middle, from negotiating weak host key signatures such as SHA-1 `ssh-rsa` or DSA. Servers that only offer legacy host keys will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `HostKeyAlgorithms {HOST_KEY_ALGORITHMS}`"))
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_002",
        format!("SSH client is configured with `HostKeyAlgorithms {HOST_KEY_ALGORITHMS_PQC}`"),
        Severity::Medium,
        vec!["openssh-client", "ssh", "mozilla", "crypto", "pqc"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "HostKeyAlgorithms", HOST_KEY_ALGORITHMS_PQC),
        vec![openssh_client::init_ssh_config],
    )
    .variant("pqc")
    .skip_when(openssh_client::skip_no_ssh)
    .skip_when(|ctx| openssh_client::skip_ssh_before(ctx, (10, 6, 0)))
    .with_description("Accepting only post-quantum hybrid ML-DSA-44 + Ed25519 host keys keeps a future quantum-capable adversary from forging a server host key signature to impersonate a server. Servers without an ML-DSA host key will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `HostKeyAlgorithms {HOST_KEY_ALGORITHMS_PQC}`"))
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_003",
        format!("SSH client is configured with `KexAlgorithms {KEX_ALGORITHMS}`"),
        Severity::High,
        vec!["openssh-client", "ssh", "mozilla", "crypto"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "KexAlgorithms", KEX_ALGORITHMS),
        vec![openssh_client::init_ssh_config],
    )
    .variant("standard")
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("Pinning client key-exchange algorithms to a vetted modern set blocks downgrade to weak/legacy KEX (e.g. SHA-1-based DH groups) when connecting to a hostile or misconfigured server. Servers that only support legacy algorithms will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `KexAlgorithms {KEX_ALGORITHMS}`"))
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_003",
        format!("SSH client is configured with `KexAlgorithms {KEX_ALGORITHMS_PQC}`"),
        Severity::High,
        vec!["openssh-client", "ssh", "mozilla", "crypto", "pqc"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "KexAlgorithms", KEX_ALGORITHMS_PQC),
        vec![openssh_client::init_ssh_config],
    )
    .variant("pqc")
    .skip_when(openssh_client::skip_no_ssh)
    .skip_when(|ctx| openssh_client::skip_ssh_before(ctx, (9, 9, 0)))
    .with_description("Pinning client key-exchange algorithms to post-quantum hybrids only blocks downgrade to non-quantum safe algorithms, so today's recorded sessions cannot be decrypted by future quantum-capable adversaries. Servers that do not support post-quantum key exchange will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `KexAlgorithms {KEX_ALGORITHMS_PQC}`"))
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_004",
        format!("SSH client is configured with `MACs {MACS}`"),
        Severity::Medium,
        vec!["openssh-client", "ssh", "mozilla", "crypto"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "MACs", MACS),
        vec![openssh_client::init_ssh_config],
    )
    .variant("standard")
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("Pinning client MACs to the SHA-2 family blocks the MD5, SHA-1 and 64-bit tag MACs. Encrypt-then-MAC (`-etm`) MACs are preferred, the encrypt-and-MAC ones are still accepted for compatibility with older servers. MACs are only used with CTR ciphers, AEAD ciphers (`chacha20-poly1305`, `aes*-gcm`) have built-in integrity. Servers that only support legacy MACs will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `MACs {MACS}`"))
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_004",
        format!("SSH client is configured with `MACs {MACS_PQC}`"),
        Severity::Medium,
        vec!["openssh-client", "ssh", "crypto", "pqc"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "MACs", MACS_PQC),
        vec![openssh_client::init_ssh_config],
    )
    .variant("pqc")
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("Pinning client MACs to encrypt-then-MAC HMAC-SHA-2 only, in line with CNSA 2.0, drops the encrypt-and-MAC ordering and UMAC. HMAC-SHA-2 keeps at least 128-bit security against quantum (Grover) attacks, and a MAC can only be forged during the live session, so recorded traffic is not at risk. MACs are only used with CTR ciphers, AEAD ciphers have built-in integrity. Servers that only support legacy MACs will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `MACs {MACS_PQC}`"))
    .register(r);

    check::Check::new(
        "SSC_005",
        format!("SSH client is configured with `Ciphers {CIPHERS}`"),
        Severity::High,
        vec!["openssh-client", "ssh", "mozilla", "crypto"],
        |ctx| openssh_client::check_ssh_config_algos(ctx, "Ciphers", CIPHERS),
        vec![openssh_client::init_ssh_config],
    )
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("Pinning client ciphers to authenticated-encryption (AEAD) and CTR modes blocks downgrade to CBC, RC4 and 3DES. Servers that only support legacy ciphers will be unreachable.")
    .with_fix(format!("In `/etc/ssh/ssh_config` add: `Ciphers {CIPHERS}`"))
    .with_link(MOZILLA_LINK)
    .register(r);

    check::Check::new(
        "SSC_201",
        "SSH client version supports post-quantum key exchange (OpenSSH >= 9.9)",
        Severity::High,
        vec!["openssh-client", "ssh", "crypto", "pqc"],
        |ctx| openssh_client::check_ssh_version_since(ctx, (9, 9, 0)),
        vec![],
    )
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("OpenSSH 9.9 adds the post-quantum hybrid `mlkem768x25519-sha256` key exchange, the default since 10.0. Older clients cannot negotiate it, and the post-quantum `KexAlgorithms` check is skipped on them, so sessions recorded today could be decrypted by a future quantum-capable adversary (harvest now, decrypt later) without any other check failing.")
    .with_fix("Upgrade the OpenSSH client to version 9.9 or newer.")
    .register(r);

    check::Check::new(
        "SSC_202",
        "SSH client version supports post-quantum signatures (OpenSSH >= 10.6)",
        Severity::Medium,
        vec!["openssh-client", "ssh", "crypto", "pqc"],
        |ctx| openssh_client::check_ssh_version_since(ctx, (10, 6, 0)),
        vec![],
    )
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("OpenSSH 10.6 enables the post-quantum hybrid `ssh-mldsa44-ed25519` signature algorithm for host and user keys. Older clients cannot use it, and the post-quantum `HostKeyAlgorithms` check is skipped on them, so a future quantum-capable adversary could forge signatures to impersonate servers or users without any other check failing. Lower severity than key exchange, as forging requires an active attack once quantum computers exist, while recorded traffic can be decrypted later.")
    .with_fix("Upgrade the OpenSSH client to version 10.6 or newer.")
    .register(r);

    check::Check::new(
        "SSC_203",
        "SSH client version supports strict key exchange against Terrapin (OpenSSH >= 9.6)",
        Severity::High,
        vec!["openssh-client", "ssh", "crypto"],
        |ctx| openssh_client::check_ssh_version_since(ctx, (9, 6, 0)),
        vec![],
    )
    .skip_when(openssh_client::skip_no_ssh)
    .with_description("The Terrapin attack (CVE-2023-48795) lets an attacker in the middle silently drop messages at the start of the session, for example to downgrade the extensions negotiation, with `chacha20-poly1305` and encrypt-then-MAC (`-etm`) MACs. OpenSSH 9.6 adds strict key exchange (`kex-strict`), which prevents it when both client and server support it. No algorithm configuration fully mitigates it short of disabling these modes.")
    .with_fix("Upgrade the OpenSSH client to version 9.6 or newer.")
    .with_link("https://terrapin-attack.com")
    .register(r);
}
