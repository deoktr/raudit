//! System-wide cryptographic policies (`update-crypto-policies`), used by
//! RHEL, Fedora and their derivatives.

use raudit_core::Ctx;
use raudit_core::check;

use crate::utils;

const CONFIG: &str = "/etc/crypto-policies/config";

/// OpenSSL back-end generated from the policy.
const OPENSSL_BACKEND: &str = "/etc/crypto-policies/back-ends/opensslcnf.config";

/// OpenSSH server and client back-end generated from the policy.
const OPENSSH_BACKEND: &str = "/etc/crypto-policies/back-ends/openssh.config";

use crate::tls::curve_list_has_mlkem;

/// Skip when crypto-policies is not installed.
pub fn skip_no_crypto_policies(ctx: &Ctx) -> bool {
    ctx.metadata(CONFIG).is_err()
}

/// Policy of the configuration file: `POLICY[:SUBPOLICY...]`.
pub fn parse_policy(content: &str) -> Option<String> {
    content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
}

/// Weak parts of a policy: the `LEGACY` policy and the `SHA1` sub-policy
/// enabling SHA-1 signatures.
pub fn weak_parts(policy: &str) -> Vec<&str> {
    policy
        .split(':')
        .filter(|p| p.eq_ignore_ascii_case("LEGACY") || p.eq_ignore_ascii_case("SHA1"))
        .collect()
}

/// Check that the system-wide policy is not `LEGACY` and does not enable
/// SHA-1.
pub fn check_policy_not_legacy(ctx: &Ctx) -> check::CheckReturn {
    let content = match ctx.read_to_string(CONFIG) {
        Ok(c) => c,
        Err(err) => {
            return (
                check::CheckState::Warning,
                Some(format!("failed to read `{}`: {}", CONFIG, err)),
            );
        }
    };
    let Some(policy) = parse_policy(&content) else {
        return utils::pass_or_fail(false, || format!("no policy in `{}`", CONFIG));
    };
    let weak = weak_parts(&policy);
    utils::pass_or_fail(weak.is_empty(), || format!("policy `{}`", policy))
}

/// Value of the first `key` line of a back-end file, `Key = value` or
/// `Key value`.
fn backend_value(content: &str, key: &str) -> Option<String> {
    content.lines().map(str::trim).find_map(|line| {
        let (name, value) = line.split_once(['=', ' ', '\t'])?;
        name.trim()
            .eq_ignore_ascii_case(key)
            .then(|| value.trim().trim_start_matches('=').trim().to_string())
    })
}

/// Read a back-end, a missing one fails the check.
fn read_backend(ctx: &Ctx, path: &str) -> Result<String, check::CheckReturn> {
    ctx.read_to_string(path).map_err(|err| {
        (
            check::CheckState::Fail,
            Some(format!("failed to read `{}`: {}", path, err)),
        )
    })
}

/// Whether an OpenSSL `Groups` value holds an ML-KEM hybrid group.
pub fn openssl_groups_pqc(content: &str) -> Result<(), String> {
    match backend_value(content, "Groups") {
        Some(groups) if curve_list_has_mlkem(&groups) => Ok(()),
        Some(groups) => Err(format!("no ML-KEM hybrid group in `Groups = {}`", groups)),
        None => Err("no `Groups` in the OpenSSL back-end".to_string()),
    }
}

/// Whether an OpenSSH `KexAlgorithms` value holds a post-quantum hybrid.
pub fn openssh_kex_pqc(content: &str) -> Result<(), String> {
    match backend_value(content, "KexAlgorithms") {
        Some(kex)
            if kex.split(',').any(|alg| {
                !alg.starts_with('-') && (alg.contains("mlkem") || alg.contains("sntrup"))
            }) =>
        {
            Ok(())
        }
        Some(kex) => Err(format!("no post-quantum hybrid in `KexAlgorithms {}`", kex)),
        None => Err("no `KexAlgorithms` in the OpenSSH back-end".to_string()),
    }
}

fn backend_result(
    ctx: &Ctx,
    path: &str,
    check: fn(&str) -> Result<(), String>,
) -> check::CheckReturn {
    let content = match read_backend(ctx, path) {
        Ok(c) => c,
        Err(err) => return err,
    };
    match check(&content) {
        Ok(()) => (check::CheckState::Pass, None),
        Err(message) => (check::CheckState::Fail, Some(message)),
    }
}

/// Check that the policy offers an ML-KEM hybrid TLS key exchange group.
pub fn check_policy_tls_pqc(ctx: &Ctx) -> check::CheckReturn {
    backend_result(ctx, OPENSSL_BACKEND, openssl_groups_pqc)
}

/// Check that the policy offers a post-quantum hybrid SSH key exchange.
pub fn check_policy_ssh_pqc(ctx: &Ctx) -> check::CheckReturn {
    backend_result(ctx, OPENSSH_BACKEND, openssh_kex_pqc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weak_parts() {
        assert!(weak_parts("DEFAULT").is_empty());
        assert!(weak_parts("FUTURE:NO-SHA1").is_empty());
        assert_eq!(weak_parts("DEFAULT:SHA1"), vec!["SHA1"]);
        assert_eq!(weak_parts("LEGACY"), vec!["LEGACY"]);
    }

    #[test]
    fn test_backends_pqc() {
        assert!(
            openssl_groups_pqc("[openssl_init]\nGroups = *X25519MLKEM768:*X25519:P-256\n").is_ok()
        );
        assert!(openssl_groups_pqc("Groups = X25519:secp256r1\n").is_err());
        assert!(openssl_groups_pqc("CipherString = @SECLEVEL=2\n").is_err());
        assert!(openssh_kex_pqc("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n").is_ok());
        assert!(
            openssh_kex_pqc("Ciphers aes256-gcm@openssh.com\nKexAlgorithms curve25519-sha256\n")
                .is_err()
        );
    }

    #[test]
    fn test_parse_policy() {
        assert_eq!(
            parse_policy("# c\n\nDEFAULT:NO-SHA1\n").as_deref(),
            Some("DEFAULT:NO-SHA1")
        );
    }
}
