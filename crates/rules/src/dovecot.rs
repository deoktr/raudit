//! Dovecot server.
//!
//! Checks the Dovecot IMAP/POP3 server: TLS settings, authentication,
//! logging and configuration files.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::dovecot;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "DOV_001",
        "Dovecot TLS is enabled",
        Severity::High,
        vec!["dovecot", "mail", "server", "tls"],
        dovecot::check_ssl_enabled,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("IMAP and POP3 send the credentials and the mails in plaintext. `ssl = no` disables STARTTLS and the implicit TLS ports (993, 995).")
    .with_fix("Set `ssl = required` (or `yes`, the default) with a certificate and a private key.")
    .with_link("https://doc.dovecot.org/2.4.1/core/config/ssl.html")
    .register(r);

    check::Check::new(
        "DOV_002",
        "Dovecot refuses cleartext authentication without TLS",
        Severity::High,
        vec!["dovecot", "mail", "server", "tls"],
        dovecot::check_no_cleartext_auth,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("Dovecot refuses the cleartext mechanisms (`PLAIN`, `LOGIN`) on connections without TLS by default. `disable_plaintext_auth = no` (Dovecot 2.3) or `auth_allow_cleartext = yes` (Dovecot 2.4) lets clients send the password in plaintext.")
    .with_fix("Remove `disable_plaintext_auth = no` and `auth_allow_cleartext = yes`.")
    .register(r);

    check::Check::new(
        "DOV_003",
        "Dovecot TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["dovecot", "mail", "server", "tls"],
        dovecot::check_ssl_min_protocol,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996), SSLv3 is broken. `ssl_min_protocol` defaults to `TLSv1.2` since Dovecot 2.3.15, it must not be lowered.")
    .with_fix("Set `ssl_min_protocol = TLSv1.2` or `TLSv1.3`.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "DOV_004",
        "Dovecot TLS cipher list has no weak cipher",
        Severity::Medium,
        vec!["dovecot", "mail", "server", "tls"],
        dovecot::check_ssl_ciphers,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("Weak ciphers enabled in `ssl_cipher_list` (RC4, DES, 3DES, NULL, EXPORT, anonymous) can be broken or remove authentication. The default list excludes them.")
    .with_fix("Remove `ssl_cipher_list` to use the default, or set it to `HIGH:!aNULL:!MD5:!RC4:!3DES`.")
    .register(r);

    check::Check::new(
        "DOV_005",
        "Dovecot anonymous login is disabled",
        Severity::Medium,
        vec!["dovecot", "mail", "server"],
        dovecot::check_no_anonymous,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("The `anonymous` SASL mechanism in `auth_mechanisms` lets anyone log in without a password, as the `auth_anonymous_username` user.")
    .with_fix("Remove `anonymous` from `auth_mechanisms`.")
    .register(r);

    check::Check::new(
        "DOV_006",
        "Dovecot legacy authentication mechanisms are disabled",
        Severity::Medium,
        vec!["dovecot", "mail", "server"],
        dovecot::check_no_legacy_mechanisms,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("`CRAM-MD5`, `DIGEST-MD5`, `NTLM`, `RPA`, `APOP`, `SKEY` and `OTP` rely on MD5 or MD4 and need the passwords stored in plaintext or an equivalent form. Over TLS, `PLAIN` with hashed passwords, or `SCRAM-SHA-256`, is safer.")
    .with_fix("Set `auth_mechanisms = plain login`, or add `scram-sha-256`.")
    .register(r);

    check::Check::new(
        "DOV_007",
        "Dovecot delays failed authentications",
        Severity::Low,
        vec!["dovecot", "mail", "server"],
        dovecot::check_auth_failure_delay,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("`auth_failure_delay` (2 seconds by default) slows down password guessing, set to 0 a client can try passwords as fast as the server answers.")
    .with_fix("Remove `auth_failure_delay = 0`, or set it to 2 seconds or more.")
    .register(r);

    check::Check::new(
        "DOV_008",
        "Dovecot authentication failures are logged",
        Severity::Low,
        vec!["dovecot", "mail", "server", "log"],
        dovecot::check_auth_verbose,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("Without `auth_verbose = yes` (no by default), failed authentications are not logged with their reason, hiding password guessing from the logs and tools such as fail2ban.")
    .with_fix("Set `auth_verbose = yes`.")
    .register(r);

    check::Check::new(
        "DOV_009",
        "Dovecot mail processes cannot run as root",
        Severity::Medium,
        vec!["dovecot", "mail", "server"],
        dovecot::check_first_valid_uid,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("`first_valid_uid` (500 by default) is the lowest UID a mail user may have. Set to 0, a user database returning UID 0 makes Dovecot access the mails as root.")
    .with_fix("Remove `first_valid_uid = 0`, or set it to the first UID of the mail users.")
    .register(r);

    check::Check::new(
        "DOV_010",
        "Dovecot configuration file permissions",
        Severity::Medium,
        vec!["dovecot", "mail", "server"],
        dovecot::check_config_permissions,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("Anyone able to write the configuration of a server that starts as root can disable TLS, add a user database or run commands as root.")
    .with_fix("`chown root:root` `/etc/dovecot/dovecot.conf` and the files it includes, and `chmod go-w` them.")
    .register(r);

    check::Check::new(
        "DOV_011",
        "Dovecot TLS private key permissions",
        Severity::High,
        vec!["dovecot", "mail", "server", "tls"],
        dovecot::check_key_permissions,
        vec![dovecot::init_dovecot_config],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("Anyone able to read the private key of `ssl_key` (Dovecot 2.3) or `ssl_server_key_file` (Dovecot 2.4) can impersonate the server and decrypt recorded sessions without forward secrecy.")
    .with_fix("`chown root` the private key and `chmod o-rwx` it.")
    .register(r);

    check::Check::new(
        "DOV_012",
        "Dovecot TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["dovecot", "mail", "server", "tls", "pqc"],
        dovecot::check_tls_library_pqc,
        vec![dovecot::init_dovecot_tls_library],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("Post-quantum key exchange protects the recorded mail sessions against decryption by a future quantum computer (harvest now, decrypt later). Dovecot delegates the key exchange to the TLS library `libssl_iostream_openssl.so` is linked against, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC.")
    .with_fix("Upgrade Dovecot and OpenSSL to a release shipping OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "DOV_013",
        "Dovecot TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["dovecot", "mail", "server", "tls", "pqc"],
        dovecot::check_groups_pqc,
        vec![dovecot::init_dovecot_config, dovecot::init_dovecot_tls_library],
    )
    .skip_when(dovecot::skip_no_dovecot)
    .with_description("`ssl_curve_list` restricts the key exchange groups offered by the server, an ML-KEM hybrid group (`X25519MLKEM768`) must be in it for post-quantum clients to negotiate it. An unset value uses the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+.")
    .with_fix("Remove `ssl_curve_list`, or add `X25519MLKEM768` to it, with Dovecot linked against OpenSSL 3.5 or later.")
    .register(r);
}
