//! Apache HTTP server.
//!
//! Checks the Apache configuration: information disclosure, directory listing,
//! security headers, HTTPS redirection, TLS settings, backend certificate
//! verification and the configuration and private key file permissions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::apache;
use raudit_modules::base;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "APA_001",
        "Apache ServerTokens is set to Prod",
        Severity::Low,
        vec!["apache", "server"],
        apache::check_server_tokens,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The `ServerTokens` directive controls the `Server` response header. The default, `Full`, discloses the Apache version, the operating system and the loaded modules, Debian sets `OS`. This offers no protection against attacks by itself, but prevents leaking the patch level of the server.")
    .with_fix("Set `ServerTokens Prod` in the main configuration (`/etc/apache2/conf-available/security.conf` on Debian).")
    .with_link("https://httpd.apache.org/docs/2.4/mod/core.html#servertokens")
    .register(r);

    check::Check::new(
        "APA_002",
        "Apache ServerSignature is set to Off",
        Severity::Low,
        vec!["apache", "server"],
        apache::check_server_signature,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The `ServerSignature` directive adds a footer with the server version to the generated pages (error pages, directory listings). Every instance of the directive is checked, a `ServerSignature On` in a virtual host or directory re-enables it there.")
    .with_fix("Set `ServerSignature Off` in the main configuration, and remove any `ServerSignature On` or `EMail` override.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/core.html#serversignature")
    .register(r);

    check::Check::new(
        "APA_003",
        "Apache TRACE method is disabled",
        Severity::Medium,
        vec!["apache", "server"],
        apache::check_trace_enable,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The TRACE method echoes the request back, headers included, it can be abused in cross-site tracing attacks to read cookies and authentication headers. Apache enables it by default, every instance of `TraceEnable` is checked.")
    .with_fix("Set `TraceEnable Off` in the main configuration, and remove any `TraceEnable On` or `extended` override.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/core.html#traceenable")
    .register(r);

    check::Check::new(
        "APA_004",
        "Apache directory listing is disabled",
        Severity::Medium,
        vec!["apache", "server"],
        apache::check_no_indexes,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("With `Options Indexes`, a directory without an index file is served as a list of its files, exposing backups, configuration files and other content not meant to be published. `Options All` enables it too. Every `Options` directive is checked.")
    .with_fix("Replace `Indexes` by `-Indexes` in the `Options` directives, such as `Options -Indexes +FollowSymLinks`.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/core.html#options")
    .register(r);

    check::Check::new(
        "APA_005",
        "Apache worker processes do not run as root",
        Severity::High,
        vec!["apache", "server"],
        apache::check_user_not_root,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The parent process starts as root to bind the privileged ports, then the worker processes handling the requests switch to the `User` directive account. With `User root`, any vulnerability in a module or application gives a root shell. The `${APACHE_RUN_USER}` variables are resolved from `/etc/apache2/envvars`.")
    .with_fix("Set `User www-data` (Debian) or `User apache` (RHEL), a dedicated unprivileged account.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/mod_unixd.html#user")
    .register(r);

    check::Check::new(
        "APA_006",
        "Apache TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["apache", "server", "tls"],
        apache::check_no_weak_protocols,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and rely on broken constructions. The `SSLProtocol` default, `all -SSLv3`, still enables them. Every virtual host with `SSLEngine on` is checked with its effective `SSLProtocol` value, a keyword without `+` or `-` replaces the protocols enabled so far.")
    .with_fix("Set `SSLProtocol -all +TLSv1.2 +TLSv1.3` in the main configuration, and remove the virtual host overrides enabling older protocols.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslprotocol")
    .register(r);

    check::Check::new(
        "APA_007",
        "Apache TLS 1.3 is enabled",
        Severity::Medium,
        vec!["apache", "server", "tls", "pqc"],
        apache::check_tls13_enabled,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("TLS 1.3 removes the legacy key exchanges and ciphers, and the hybrid post-quantum key exchange groups are only defined for it. Every virtual host with `SSLEngine on` is checked with its effective `SSLProtocol` value.")
    .with_fix("Set `SSLProtocol -all +TLSv1.2 +TLSv1.3` in the main configuration, and remove the virtual host overrides dropping TLSv1.3.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslprotocol")
    .register(r);

    check::Check::new(
        "APA_008",
        "Apache TLS 1.2 cipher list has no weak cipher",
        Severity::Medium,
        vec!["apache", "server", "tls"],
        apache::check_no_weak_ciphers,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The `SSLCipherSuite` directive selects the TLS 1.2 cipher suites, it must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. Every virtual host with `SSLEngine on` is checked with its effective value, `SSLCipherSuite TLSv1.3` lines are ignored.")
    .with_fix("Set `SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305` in the main configuration.")
    .with_link("https://ssl-config.mozilla.org/#server=apache")
    .register(r);

    check::Check::new(
        "APA_009",
        "Apache verifies the TLS certificates of proxied backends",
        Severity::High,
        vec!["apache", "server", "tls"],
        apache::check_proxy_verify,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("With `SSLProxyEngine on`, `mod_proxy` connects to the backends over TLS, but `SSLProxyVerify` defaults to `none`: any certificate is accepted, the backend traffic is encrypted but open to a man-in-the-middle. `SSLProxyCheckPeerName off` also disables the host name verification.")
    .with_fix("Set `SSLProxyVerify require` and `SSLProxyCACertificateFile <ca.pem>` next to `SSLProxyEngine on`, and remove `SSLProxyCheckPeerName off`.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslproxyverify")
    .register(r);

    check::Check::new(
        "APA_010",
        "Apache X-Frame-Options header is set",
        Severity::High,
        vec!["apache", "server"],
        |ctx| apache::check_header(ctx, "X-Frame-Options"),
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The X-Frame-Options header prevents clickjacking attacks by controlling whether the page can be embedded in frames. Every virtual host must set it with a `Header` directive, at its level or inherited from the main configuration, a header set in a `<Directory>` or `<Location>` only covers that path.")
    .with_fix("Add `Header always set X-Frame-Options \"DENY\"` in the main configuration, with `mod_headers` enabled.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options")
    .register(r);

    check::Check::new(
        "APA_011",
        "Apache X-Content-Type-Options header is set",
        Severity::High,
        vec!["apache", "server"],
        |ctx| apache::check_header(ctx, "X-Content-Type-Options"),
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The X-Content-Type-Options header prevents MIME type sniffing, which can lead to XSS attacks. Every virtual host must set it with a `Header` directive, at its level or inherited from the main configuration.")
    .with_fix("Add `Header always set X-Content-Type-Options \"nosniff\"` in the main configuration, with `mod_headers` enabled.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options")
    .register(r);

    check::Check::new(
        "APA_012",
        "Apache Strict-Transport-Security (HSTS) header is set",
        Severity::High,
        vec!["apache", "server", "tls"],
        apache::check_hsts,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("HSTS tells browsers to only connect over HTTPS, preventing protocol downgrade attacks and cookie hijacking. Every virtual host with `SSLEngine on` must set it, at its level or inherited from the main configuration.")
    .with_fix("Add `Header always set Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\"` to the HTTPS virtual hosts.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security")
    .register(r);

    check::Check::new(
        "APA_013",
        "Apache HTTP to HTTPS redirect is configured",
        Severity::High,
        vec!["apache", "server", "tls"],
        apache::check_https_redirect,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("An HTTP to HTTPS redirect ensures all traffic is encrypted. Every virtual host on the port 80 must redirect to an `https://` URL with `Redirect` or a `RewriteRule`, one in an unrelated virtual host protects nobody.")
    .with_fix("Add `Redirect permanent / https://<host>/` to the virtual hosts listening on the port 80.")
    .with_link("https://cwiki.apache.org/confluence/display/HTTPD/RedirectSSL")
    .register(r);

    check::Check::new(
        "APA_014",
        "Apache configuration file is owned by root",
        Severity::Medium,
        vec!["apache", "server"],
        |ctx| base::check_file_owner_id(ctx, apache::config_path(ctx), 0, 0),
        vec![],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("The main configuration file defines the modules, virtual hosts, certificates and the account the workers run as, a non-root owner can rewrite it and take over the server at the next reload.")
    .with_fix("`chown root:root /etc/apache2/apache2.conf` (`/etc/httpd/conf/httpd.conf` on RHEL).")
    .register(r);

    check::Check::new(
        "APA_015",
        "Apache configuration file has permissions 644 or stricter",
        Severity::Medium,
        vec!["apache", "server"],
        |ctx| base::check_file_permission_or_stricter(ctx, apache::config_path(ctx), 0o644),
        vec![],
    )
    .skip_when(apache::skip_no_apache)
    .with_description(
        "The main configuration file must not be writable by other users than its owner.",
    )
    .with_fix("`chmod 644 /etc/apache2/apache2.conf` (`/etc/httpd/conf/httpd.conf` on RHEL).")
    .register(r);

    check::Check::new(
        "APA_016",
        "Apache TLS private keys are not readable by other users",
        Severity::High,
        vec!["apache", "server", "tls"],
        apache::check_key_permissions,
        vec![apache::init_apache_config],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("A leaked private key lets an attacker impersonate the server and, without forward secrecy, decrypt recorded traffic. The files of the `SSLCertificateKeyFile` directives must have permissions 640 or stricter. Keys bundled in an `SSLCertificateFile` without `SSLCertificateKeyFile` are not checked.")
    .with_fix("`chmod 640` the key files with a dedicated group (`ssl-cert` on Debian), or `chmod 600`, and `chown root` them.")
    .register(r);

    check::Check::new(
        "APA_017",
        "Apache TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["apache", "server", "tls", "pqc"],
        apache::check_tls_library_pqc,
        vec![apache::init_apache_tls_library],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("Post-quantum key exchange protects TLS sessions recorded today against decryption by a future quantum computer (harvest now, decrypt later). Apache delegates the key exchange to the TLS library `mod_ssl` is linked against, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library is found with `ldd mod_ssl.so` and its version read from the library file.")
    .with_fix("Upgrade Apache and OpenSSL to a release shipping OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "APA_018",
        "Apache TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["apache", "server", "tls", "pqc"],
        apache::check_groups_pqc,
        vec![apache::init_apache_config, apache::init_apache_tls_library],
    )
    .skip_when(apache::skip_no_apache)
    .with_description("`SSLOpenSSLConfCmd Groups` (or `Curves`) selects the key exchange groups offered by the server, an ML-KEM hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) must be in it for post-quantum clients to negotiate it. Every virtual host with `SSLEngine on` is checked with its effective value. An unset value uses the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+.")
    .with_fix("Set `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1` in the server configuration, with `mod_ssl` linked against OpenSSL 3.5 or later.")
    .with_link("https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd")
    .register(r);
}
