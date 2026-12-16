//! ProFTPD server.
//!
//! Checks the ProFTPD FTP server: FTPS settings, login restrictions, banner
//! and configuration files.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::proftpd;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "PFT_001",
        "ProFTPD TLS is enabled",
        Severity::High,
        vec!["proftpd", "ftp", "server", "tls"],
        proftpd::check_tls_engine,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("FTP sends the credentials and the files in plaintext. `mod_tls` adds FTPS (explicit TLS with `AUTH TLS`) when `TLSEngine on` is set for every server, the main one and each `<VirtualHost>`.")
    .with_fix("Load `mod_tls` and set `TLSEngine on` with `TLSRSACertificateFile` and `TLSRSACertificateKeyFile` (on Debian, uncomment `Include /etc/proftpd/tls.conf`).")
    .with_link("http://www.proftpd.org/docs/howto/TLS.html")
    .register(r);

    check::Check::new(
        "PFT_002",
        "ProFTPD requires TLS",
        Severity::High,
        vec!["proftpd", "ftp", "server", "tls"],
        proftpd::check_tls_required,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("With TLS enabled but not required, clients can still log in without `AUTH TLS`, sending the password in plaintext, and transfer data on unencrypted channels.")
    .with_fix("Set `TLSRequired on` (control and data channels) once every client supports FTPS.")
    .register(r);

    check::Check::new(
        "PFT_003",
        "ProFTPD TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["proftpd", "ftp", "server", "tls"],
        proftpd::check_tls_protocols,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and SSLv3 is broken (POODLE). The default of `TLSProtocol` changed between ProFTPD versions, so it must be set explicitly.")
    .with_fix("Set `TLSProtocol TLSv1.2 TLSv1.3`.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "PFT_004",
        "ProFTPD TLS cipher list has no weak cipher",
        Severity::Medium,
        vec!["proftpd", "ftp", "server", "tls"],
        proftpd::check_tls_ciphers,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("Explicitly enabled weak ciphers (RC4, DES, 3DES, NULL, EXPORT, anonymous) can be broken or remove authentication. An unset `TLSCipherSuite` uses a safe default.")
    .with_fix("Set `TLSCipherSuite HIGH:!aNULL:!MD5:!RC4:!3DES`, or remove the directive.")
    .register(r);

    check::Check::new(
        "PFT_005",
        "ProFTPD root login is disabled",
        Severity::High,
        vec!["proftpd", "ftp", "server"],
        proftpd::check_root_login,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("`RootLogin on` lets `root` log in over FTP, exposing its password to guessing and, without TLS, to the network.")
    .with_fix("Remove `RootLogin on` from the configuration, the default is off.")
    .register(r);

    check::Check::new(
        "PFT_006",
        "ProFTPD anonymous login is disabled",
        Severity::Medium,
        vec!["proftpd", "ftp", "server"],
        proftpd::check_no_anonymous,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("An `<Anonymous>` block lets anyone log in as `anonymous` or `ftp` without a password, to read and possibly write files, and is a common way to host illegal content.")
    .with_fix("Remove the `<Anonymous>` blocks, unless a public download server is intended.")
    .register(r);

    check::Check::new(
        "PFT_007",
        "ProFTPD users are jailed in their home directory",
        Severity::Medium,
        vec!["proftpd", "ftp", "server"],
        proftpd::check_default_root,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("Without `DefaultRoot`, logged in users can browse the whole filesystem readable by them (`/etc`, other users' homes).")
    .with_fix("Set `DefaultRoot ~` (optionally `DefaultRoot ~ !trusted` to exempt a group).")
    .with_link("http://www.proftpd.org/docs/howto/Chroot.html")
    .register(r);

    check::Check::new(
        "PFT_008",
        "ProFTPD banner does not show the version",
        Severity::Low,
        vec!["proftpd", "ftp", "server"],
        proftpd::check_server_ident,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("The default banner announces `ProFTPD x.y.z Server`, letting an attacker match the version to known vulnerabilities without logging in.")
    .with_fix("Set `ServerIdent off`, or `ServerIdent on \"FTP Server\"` with a custom message.")
    .register(r);

    check::Check::new(
        "PFT_009",
        "ProFTPD configuration files permissions",
        Severity::Medium,
        vec!["proftpd", "ftp", "server"],
        proftpd::check_config_permissions,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("Anyone able to write the configuration or one of its `Include` files can change the settings of a server that starts as root, for example to enable anonymous write access or load a module.")
    .with_fix("`chown root:root` the configuration files and `chmod go-w` them.")
    .register(r);

    check::Check::new(
        "PFT_010",
        "ProFTPD TLS 1.3 is enabled",
        Severity::Medium,
        vec!["proftpd", "ftp", "server", "tls", "pqc"],
        proftpd::check_tls13_enabled,
        vec![proftpd::init_proftpd_config],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a server restricted to older protocols can never negotiate them. `TLSProtocol` enables TLS 1.3 by default since ProFTPD 1.3.7, an explicit value must list it.")
    .with_fix("Set `TLSProtocol TLSv1.2 TLSv1.3`.")
    .register(r);

    check::Check::new(
        "PFT_011",
        "ProFTPD TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["proftpd", "ftp", "server", "tls", "pqc"],
        proftpd::check_tls_library_pqc,
        vec![proftpd::init_proftpd_tls_library],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("Post-quantum key exchange protects the recorded transfers against decryption by a future quantum computer (harvest now, decrypt later). ProFTPD delegates the key exchange to the TLS library `mod_tls` is linked against, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC.")
    .with_fix("Upgrade ProFTPD and OpenSSL to a release shipping OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "PFT_012",
        "ProFTPD TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["proftpd", "ftp", "server", "tls", "pqc"],
        proftpd::check_groups_pqc,
        vec![proftpd::init_proftpd_config, proftpd::init_proftpd_tls_library],
    )
    .skip_when(proftpd::skip_no_proftpd)
    .with_description("`TLSECDHCurve` restricts the key exchange groups offered by the server, an ML-KEM hybrid group (`X25519MLKEM768`) must be in it for post-quantum clients to negotiate it. An unset value uses the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+.")
    .with_fix("Remove `TLSECDHCurve`, or add `X25519MLKEM768` to it, with `mod_tls` linked against OpenSSL 3.5 or later.")
    .with_link("http://www.proftpd.org/docs/contrib/mod_tls.html#TLSECDHCurve")
    .register(r);
}
