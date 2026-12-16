//! Squid proxy.
//!
//! Checks the Squid configuration: the `http_access` rules that keep the
//! proxy from being open, information leaks, and the TLS settings of the
//! listening ports and of the connections to origin servers.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::squid;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "SQD_001",
        "Squid access rules end with `http_access deny all`",
        Severity::High,
        vec!["squid", "server"],
        squid::check_deny_all_last,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("When no `http_access` rule matches a request, Squid applies the opposite of the last rule action: a list ending with a `deny` rule other than `deny all` allows every request it does not match. An explicit final `http_access deny all` makes the default deny.")
    .with_fix("Add `http_access deny all` as the last `http_access` rule.")
    .with_link("https://www.squid-cache.org/Doc/config/http_access/")
    .register(r);

    check::Check::new(
        "SQD_002",
        "Squid is not an open proxy",
        Severity::Critical,
        vec!["squid", "server"],
        squid::check_no_allow_all,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("An `http_access allow` rule matching every client (`all`, or a `src` ACL of `0.0.0.0/0` or `::/0`) turns Squid into an open proxy, abused to relay attacks, spam and illegal content under the server address.")
    .with_fix("Allow only the client networks, e.g. `acl localnet src 10.0.0.0/8` and `http_access allow localnet`, and remove `http_access allow all`.")
    .register(r);

    check::Check::new(
        "SQD_003",
        "Squid CONNECT is restricted to SSL ports",
        Severity::Medium,
        vec!["squid", "server"],
        squid::check_connect_restricted,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("The `CONNECT` method opens a raw tunnel, without restriction clients can tunnel to any port (SMTP, SSH, databases) through the proxy. The stock configuration denies it to ports other than `SSL_ports` before any allow rule.")
    .with_fix("Add `acl SSL_ports port 443`, `acl CONNECT method CONNECT` and `http_access deny CONNECT !SSL_ports` before the first `http_access allow` rule.")
    .register(r);

    check::Check::new(
        "SQD_004",
        "Squid denies requests to unsafe ports",
        Severity::Medium,
        vec!["squid", "server"],
        squid::check_unsafe_ports_denied,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("Requests to arbitrary ports let clients reach services that were never meant to be proxied. The stock configuration denies ports outside `Safe_ports` before any allow rule.")
    .with_fix("Define `acl Safe_ports port 80 443 ...` and add `http_access deny !Safe_ports` before the first `http_access allow` rule.")
    .register(r);

    check::Check::new(
        "SQD_005",
        "Squid cache manager is only reachable from localhost",
        Severity::Medium,
        vec!["squid", "server"],
        squid::check_manager_restricted,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("The cache manager exposes the proxy configuration, statistics and the requests of other clients, and can reconfigure or shut down Squid. Every `http_access allow` rule placed before `http_access deny manager` must be restricted to loopback clients.")
    .with_fix("Add `http_access allow localhost manager` and `http_access deny manager` before the other `http_access allow` rules.")
    .with_link("https://wiki.squid-cache.org/Features/CacheManager/")
    .register(r);

    check::Check::new(
        "SQD_006",
        "Squid version is hidden",
        Severity::Low,
        vec!["squid", "server"],
        squid::check_suppress_version,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("Squid shows its version in error pages and the `Server` header, helping an attacker pick known vulnerabilities.")
    .with_fix("Set `httpd_suppress_version_string on`.")
    .register(r);

    check::Check::new(
        "SQD_007",
        "Squid `Via` header is disabled",
        Severity::Low,
        vec!["squid", "server"],
        squid::check_via_off,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("The `Via` header added to requests and replies discloses the proxy host name and Squid version to origin servers and clients.")
    .with_fix("Set `via off`.")
    .register(r);

    check::Check::new(
        "SQD_008",
        "Squid does not leak client addresses in `X-Forwarded-For`",
        Severity::Low,
        vec!["squid", "server"],
        squid::check_forwarded_for,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("With `forwarded_for on`, the default, Squid sends the internal address of every client to the origin servers in the `X-Forwarded-For` header.")
    .with_fix("Set `forwarded_for delete` (or `off`).")
    .register(r);

    check::Check::new(
        "SQD_009",
        "Squid configuration files are owned by root and not writable by others",
        Severity::Medium,
        vec!["squid", "server", "file"],
        squid::check_config_permissions,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("A user able to write `squid.conf` or an included file can open the proxy, or run programs as the Squid user through helpers. The files must be owned by root and not writable by the group or others.")
    .with_fix("Run `chown root /etc/squid/squid.conf` and `chmod go-w /etc/squid/squid.conf`, and the same on included files.")
    .register(r);

    check::Check::new(
        "SQD_010",
        "Squid TLS listeners refuse protocols older than TLS 1.2",
        Severity::High,
        vec!["squid", "server", "tls"],
        squid::check_listener_min_tls,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996). Squid accepts every protocol the TLS library allows on `https_port` and SSL-Bump `http_port` unless `tls-min-version` or `options=NO_TLSv1,NO_TLSv1_1` is set. Passes when no port does TLS.")
    .with_fix("Add `tls-min-version=1.2` to every `https_port`, and to `http_port` with `tls-cert`.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "SQD_011",
        "Squid connections to origin servers refuse protocols older than TLS 1.2",
        Severity::Medium,
        vec!["squid", "server", "tls"],
        squid::check_outgoing_min_tls,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("Squid opens TLS connections to origin servers for `https://` requests, SSL-Bump and TLS peers, accepting every protocol the TLS library allows unless `tls_outgoing_options min-version=` is set.")
    .with_fix("Set `tls_outgoing_options min-version=1.2`.")
    .with_link("https://www.squid-cache.org/Doc/config/tls_outgoing_options/")
    .register(r);

    check::Check::new(
        "SQD_012",
        "Squid verifies origin server certificates",
        Severity::High,
        vec!["squid", "server", "tls"],
        squid::check_outgoing_verify,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("`DONT_VERIFY_PEER` in `tls_outgoing_options flags=` or `sslproxy_flags`, or `sslproxy_cert_error allow all`, make Squid accept any origin server certificate, letting an attacker on the network path intercept the traffic of every client.")
    .with_fix("Remove `flags=DONT_VERIFY_PEER` and `sslproxy_flags DONT_VERIFY_PEER`, and restrict `sslproxy_cert_error allow` to specific ACLs.")
    .register(r);

    check::Check::new(
        "SQD_013",
        "Squid TLS cipher lists have no weak cipher",
        Severity::Medium,
        vec!["squid", "server", "tls"],
        squid::check_no_weak_ciphers,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("The `tls-cipher=` port option and `tls_outgoing_options cipher=` select the TLS 1.2 cipher suites, they must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. The TLS library defaults, used when unset, exclude them.")
    .with_fix("Remove weak ciphers from `tls-cipher=` and `cipher=`, or remove the options.")
    .register(r);

    check::Check::new(
        "SQD_014",
        "Squid TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["squid", "server", "tls", "pqc"],
        squid::check_tls_library_pqc,
        vec![squid::init_squid_tls_library],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("Post-quantum key exchange protects TLS sessions recorded today against decryption by a future quantum computer (harvest now, decrypt later). Squid delegates the key exchange of its listeners and of its connections to origin servers to its TLS library, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library is found with `ldd squid` and its version read from the library file.")
    .with_fix("Upgrade Squid to a build linked against OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "SQD_015",
        "Squid TLS 1.3 is enabled",
        Severity::Medium,
        vec!["squid", "server", "tls", "pqc"],
        squid::check_tls13_enabled,
        vec![squid::init_squid_config],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a port or origin connection with `options=NO_TLSv1_3` can never negotiate them.")
    .with_fix("Remove `NO_TLSv1_3` from the `options=` of the ports and of `tls_outgoing_options`.")
    .register(r);

    check::Check::new(
        "SQD_016",
        "Squid TLS listeners offer a post-quantum hybrid group",
        Severity::Medium,
        vec!["squid", "server", "tls", "pqc"],
        squid::check_groups_pqc,
        vec![squid::init_squid_config, squid::init_squid_tls_library],
    )
    .skip_when(squid::skip_no_squid)
    .with_description("Squid has no group list directive: its ports offer the TLS library default groups, which only include `X25519MLKEM768` with OpenSSL 3.5+, unless `tls-dh=curve:file` forces a single classic curve. Passes when no port does TLS.")
    .with_fix("Link Squid against OpenSSL 3.5 or later, and remove the curve from `tls-dh=` (keep only the DH parameters file).")
    .register(r);
}
