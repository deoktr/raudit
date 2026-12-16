//! Postfix server.
//!
//! Checks the Postfix MTA: relaying, information disclosure, TLS for the
//! server and the client, SASL authentication and configuration files.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::postfix;

const MAIN: &str = "`/etc/postfix/main.cf`";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "PFX_001",
        "Postfix is not an open relay",
        Severity::High,
        vec!["postfix", "mail", "server"],
        postfix::check_no_open_relay,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("An open relay forwards mail from anyone to anywhere: it is used to send spam and phishing, gets the host blocklisted and its own mail rejected. Postfix only relays when both `smtpd_relay_restrictions` and `smtpd_recipient_restrictions` permit it, one of them must reject unauthorized destinations before any `permit`. The `master.cf` `-o` overrides of each `smtpd` service are taken into account.")
    .with_fix(format!("Set `smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination` in {}.", MAIN))
    .with_link("https://www.postfix.org/SMTPD_ACCESS_README.html")
    .register(r);

    check::Check::new(
        "PFX_002",
        "Postfix trusted networks do not include every address",
        Severity::High,
        vec!["postfix", "mail", "server"],
        postfix::check_mynetworks,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("Clients in `mynetworks` are allowed to relay by `permit_mynetworks`. `0.0.0.0/0` or `::/0` makes the server an open relay.")
    .with_fix(format!("Set `mynetworks` to the loopback and internal networks allowed to relay in {}, for example `mynetworks = 127.0.0.0/8 [::1]/128`.", MAIN))
    .register(r);

    check::Check::new(
        "PFX_003",
        "Postfix SMTP banner does not disclose the version",
        Severity::Low,
        vec!["postfix", "mail", "server"],
        postfix::check_banner,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("A `$mail_version` in `smtpd_banner` gives the exact Postfix version to anyone connecting, to look up its vulnerabilities.")
    .with_fix(format!("Remove `$mail_version` from `smtpd_banner` in {} (the default is `$myhostname ESMTP $mail_name`).", MAIN))
    .register(r);

    check::Check::new(
        "PFX_004",
        "Postfix VRFY command is disabled",
        Severity::Low,
        vec!["postfix", "mail", "server"],
        postfix::check_vrfy_disabled,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("The `VRFY` command tells whether an address exists, which lets a client harvest the valid addresses for spam or password guessing.")
    .with_fix(format!("Set `disable_vrfy_command = yes` in {}.", MAIN))
    .register(r);

    check::Check::new(
        "PFX_005",
        "Postfix SMTP server offers TLS",
        Severity::Medium,
        vec!["postfix", "mail", "server", "tls"],
        postfix::check_smtpd_tls,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("Without `smtpd_tls_security_level` (the default is `none`), the server does not offer STARTTLS: mail and SASL credentials are received in plaintext. `may` offers TLS on port 25, `encrypt` requires it, as needed on the submission port.")
    .with_fix(format!("Set `smtpd_tls_security_level = may` with `smtpd_tls_chain_files` (or `smtpd_tls_cert_file` and `smtpd_tls_key_file`) in {}, and `-o smtpd_tls_security_level=encrypt` for the `submission` service of `master.cf`.", MAIN))
    .with_link("https://www.postfix.org/TLS_README.html")
    .register(r);

    check::Check::new(
        "PFX_006",
        "Postfix SMTP client uses TLS",
        Severity::Medium,
        vec!["postfix", "mail", "tls"],
        postfix::check_smtp_tls,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("Without `smtp_tls_security_level` (the default is `none`), Postfix sends outgoing mail in plaintext even to servers offering STARTTLS.")
    .with_fix(format!("Set `smtp_tls_security_level = may` (or `dane` with a DNSSEC validating resolver, or `encrypt` to a relay host) in {}.", MAIN))
    .register(r);

    check::Check::new(
        "PFX_007",
        "Postfix SMTP server does not accept protocols older than TLS 1.2",
        Severity::Medium,
        vec!["postfix", "mail", "server", "tls"],
        postfix::check_smtpd_protocols,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("TLS 1.0 and 1.1 are deprecated (RFC 8996). `smtpd_tls_protocols` (opportunistic TLS) and `smtpd_tls_mandatory_protocols` (required TLS) default to `>=TLSv1`. On port 25, a sender without TLS 1.2 then falls back to plaintext instead.")
    .with_fix(format!("Set `smtpd_tls_protocols = >=TLSv1.2` and `smtpd_tls_mandatory_protocols = >=TLSv1.2` in {}.", MAIN))
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "PFX_008",
        "Postfix SMTP server does not select weak cipher grades",
        Severity::Medium,
        vec!["postfix", "mail", "server", "tls"],
        postfix::check_smtpd_ciphers,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("The `export`, `low` and `null` grades of `smtpd_tls_ciphers` and `smtpd_tls_mandatory_ciphers` enable export, 56-bit or unencrypted cipher suites, which an attacker can break or downgrade to. The default is `medium`.")
    .with_fix(format!("Set `smtpd_tls_ciphers` and `smtpd_tls_mandatory_ciphers` to `medium` or `high` in {}.", MAIN))
    .register(r);

    check::Check::new(
        "PFX_009",
        "Postfix SASL authentication requires TLS",
        Severity::High,
        vec!["postfix", "mail", "server", "tls"],
        postfix::check_auth_only_tls,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("With `smtpd_sasl_auth_enable = yes` and opportunistic TLS, `AUTH` is offered before `STARTTLS`: `PLAIN` and `LOGIN` credentials can then be sent in plaintext, or a downgrade attack can strip `STARTTLS`.")
    .with_fix(format!("Set `smtpd_tls_auth_only = yes` in {}, or `-o smtpd_tls_security_level=encrypt` on the `master.cf` services enabling SASL.", MAIN))
    .register(r);

    check::Check::new(
        "PFX_010",
        "Postfix configuration files permissions",
        Severity::Medium,
        vec!["postfix", "mail", "server"],
        postfix::check_config_permissions,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("`main.cf` and `master.cf` set the commands the `master` daemon, running as root, starts. A user able to write them gets root access.")
    .with_fix("Run `chown root:root /etc/postfix/main.cf /etc/postfix/master.cf` and `chmod 644` them.")
    .register(r);

    check::Check::new(
        "PFX_011",
        "Postfix TLS private keys are not accessible to other users",
        Severity::High,
        vec!["postfix", "mail", "server", "tls"],
        postfix::check_key_permissions,
        vec![postfix::init_postfix_config],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("A user reading the private key of `smtpd_tls_key_file` or `smtpd_tls_chain_files` (`smtp_tls_*` for the client) can impersonate the mail server, or decrypt recorded sessions without forward secrecy. Postfix reads the keys as root before dropping privileges.")
    .with_fix("Run `chown root:root` and `chmod 600` on the private key files.")
    .register(r);

    check::Check::new(
        "PFX_012",
        "Postfix TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["postfix", "mail", "server", "tls", "pqc"],
        postfix::check_tls_library_pqc,
        vec![postfix::init_postfix_tls_library],
    )
    .skip_when(postfix::skip_no_postfix)
    .with_description("Post-quantum key exchange protects the recorded mail sessions against decryption by a future quantum computer (harvest now, decrypt later). Postfix delegates the key exchange to the TLS library `smtpd` is linked against, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC.")
    .with_fix("Upgrade Postfix and OpenSSL to a release shipping OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);
}
