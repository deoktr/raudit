//! System-wide cryptographic policies.
//!
//! Checks that the policy applied to OpenSSL, GnuTLS, NSS, OpenSSH and
//! Kerberos does not allow legacy algorithms.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::crypto_policies;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "CRP_001",
        "System-wide crypto policy is not `LEGACY` and does not allow SHA-1",
        Severity::Medium,
        vec!["crypto", "tls", "rhel", "server", "workstation"],
        crypto_policies::check_policy_not_legacy,
        vec![],
    )
    .skip_when(crypto_policies::skip_no_crypto_policies)
    .with_description("The `LEGACY` policy enables TLS 1.0 and 1.1, SHA-1 signatures, 1024-bit DH and RSA keys and 3DES for every library following the system policy, and the `SHA1` sub-policy re-enables SHA-1 signatures. They allow downgrade attacks and forged certificates.")
    .with_fix("`update-crypto-policies --set DEFAULT` (or `FUTURE`), then reboot so every service loads it.")
    .with_link("https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/using-the-system-wide-cryptographic-policies_security-hardening")
    .register(r);

    check::Check::new(
        "CRP_002",
        "System-wide crypto policy offers post-quantum TLS key exchange",
        Severity::Medium,
        vec!["crypto", "tls", "rhel", "server", "workstation", "pqc"],
        crypto_policies::check_policy_tls_pqc,
        vec![],
    )
    .skip_when(crypto_policies::skip_no_crypto_policies)
    .with_description("Post-quantum key exchange protects TLS sessions recorded today against decryption by a future quantum computer (harvest now, decrypt later). Applications following the system policy only offer the groups of the OpenSSL back-end (`/etc/crypto-policies/back-ends/opensslcnf.config`), an ML-KEM hybrid group (`X25519MLKEM768`) must be in its `Groups`. Recent policies enable it in `DEFAULT`, RHEL 10.0 needs the `TEST-PQ` sub-policy.")
    .with_fix("Update `crypto-policies` and OpenSSL, or on RHEL 10.0 run `update-crypto-policies --set DEFAULT:TEST-PQ`, then restart the services.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "CRP_003",
        "System-wide crypto policy offers post-quantum SSH key exchange",
        Severity::Medium,
        vec!["crypto", "ssh", "rhel", "server", "workstation", "pqc"],
        crypto_policies::check_policy_ssh_pqc,
        vec![],
    )
    .skip_when(crypto_policies::skip_no_crypto_policies)
    .with_description("OpenSSH follows the `KexAlgorithms` of the OpenSSH back-end (`/etc/crypto-policies/back-ends/openssh.config`) unless its own configuration overrides it. A post-quantum hybrid (`mlkem768x25519-sha256` or `sntrup761x25519-sha512`) must be in it so SSH sessions recorded today cannot be decrypted by a future quantum computer.")
    .with_fix("Update `crypto-policies` and OpenSSH, or on RHEL 10.0 run `update-crypto-policies --set DEFAULT:TEST-PQ`, then restart `sshd`.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-sshm-mlkem-hybrid-kex/")
    .register(r);
}
