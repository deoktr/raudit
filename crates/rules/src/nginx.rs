//! Nginx web server.
//!
//! Checks the Nginx configuration: information disclosure, security headers,
//! HTTPS redirection, TLS settings, and the configuration and private key
//! file permissions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::nginx;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "NGX_001",
        "Nginx server_tokens is set to off",
        Severity::Low,
        vec!["nginx", "server"],
        |ctx| nginx::check_all_directives(ctx, "server_tokens", "off"),
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("The `server_tokens` directive controls whether nginx sends its version number in error pages and the Server response header. This is not directly a security measure as it offer no protection against attacks, but prevent information leakage about update management that could reflect a company security and operational posture. Every instance of the directive is checked, a per-server `server_tokens on` under an http-level `off` re-enables the leak for that vhost.")
    .with_fix("Add `server_tokens off;` in the http block, and remove any `server_tokens on;` override in the server/location blocks.")
    .register(r);

    check::Check::new(
        "NGX_002",
        "Nginx X-Frame-Options header is set",
        Severity::High,
        vec!["nginx", "server"],
        |ctx| nginx::check_header_present(ctx, "X-Frame-Options"),
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("The X-Frame-Options header prevents clickjacking attacks by controlling whether the page can be embedded in frames. The header must be effective in every server and location block, nginx drops the inherited `add_header` directives in a block defining its own, and it must carry the `always` flag to also be sent on error responses.")
    .with_fix("Add `add_header X-Frame-Options \"DENY\" always;` in the http or server block.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options")
    .register(r);

    check::Check::new(
        "NGX_003",
        "Nginx X-Content-Type-Options header is set",
        Severity::High,
        vec!["nginx", "server"],
        |ctx| nginx::check_header_present(ctx, "X-Content-Type-Options"),
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("The X-Content-Type-Options header prevents MIME type sniffing, which can lead to XSS attacks. The header must be effective in every server and location block, nginx drops the inherited `add_header` directives in a block defining its own, and it must carry the `always` flag to also be sent on error responses.")
    .with_fix("Add `add_header X-Content-Type-Options \"nosniff\" always;` in the http or server block.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options")
    .register(r);

    check::Check::new(
        "NGX_005",
        "Nginx Strict-Transport-Security (HSTS) header is set",
        Severity::High,
        vec!["nginx", "server"],
        |ctx| nginx::check_header_present(ctx, "Strict-Transport-Security"),
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("HSTS tells browsers to only connect over HTTPS, preventing protocol downgrade attacks and cookie hijacking. The header must be effective in every server and location block, nginx drops the inherited `add_header` directives in a block defining its own, and it must carry the `always` flag to also be sent on error responses.")
    .with_fix("Add `add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;` in the http or server block.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security")
    .register(r);

    check::Check::new(
        "NGX_006",
        "Nginx HTTP to HTTPS redirect is configured",
        Severity::High,
        vec!["nginx", "server"],
        nginx::check_https_redirect,
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("An HTTP to HTTPS redirect ensures all traffic is encrypted. Without it, users may inadvertently send data over unencrypted connections. Every server listening on the port 80 must hold the redirect, one in an unrelated vhost protects nobody.")
    .with_fix("Add a server block listening on port 80 with 'return 301 https://$host$`request_uri`;'.")
    .register(r);

    check::Check::new(
        "NGX_007",
        "Nginx TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["nginx", "server", "tls", "pqc"],
        nginx::check_tls_library_pqc,
        vec![nginx::init_nginx_tls_library],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("Post-quantum key exchange protects TLS sessions recorded today against decryption by a future quantum computer (harvest now, decrypt later). nginx delegates the key exchange to its TLS library, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library nginx runs with is read from `nginx -V`.")
    .with_fix("Upgrade nginx to a build linked against OpenSSL 3.5 or later, or another TLS library implementing ML-KEM.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "NGX_008",
        "Nginx TLS 1.3 is enabled",
        Severity::Medium,
        vec!["nginx", "server", "tls", "pqc"],
        nginx::check_tls13_enabled,
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a server restricted to older protocols can never negotiate them. Every server listening with `ssl` or `quic` is checked with its effective, inherited `ssl_protocols` value. nginx enables TLS 1.3 by default since 1.23.4.")
    .with_fix("Set `ssl_protocols TLSv1.2 TLSv1.3;` (or `TLSv1.3` only) in the http block, and remove any server-level override dropping TLSv1.3.")
    .with_link("https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_protocols")
    .register(r);

    check::Check::new(
        "NGX_009",
        "Nginx TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["nginx", "server", "tls", "pqc"],
        nginx::check_ecdh_curve_pqc,
        vec![nginx::init_nginx_config, nginx::init_nginx_tls_library],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("The `ssl_ecdh_curve` directive selects the key exchange groups offered by the server, an ML-KEM hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) must be in it for post-quantum clients to negotiate it. Every server listening with `ssl` or `quic` is checked with its effective, inherited value. An unset or `auto` value uses the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+.")
    .with_fix("Set `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;` in the http block, with nginx linked against a TLS library supporting ML-KEM.")
    .with_link("https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve")
    .register(r);

    check::Check::new(
        "NGX_010",
        "Nginx configuration files are owned by root and not writable by other users",
        Severity::Medium,
        vec!["nginx", "server"],
        nginx::check_config_permissions,
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("The nginx master process runs as root and reads its configuration at every reload: a user able to write it, such as the `www-data` worker account after a web application compromise, can load modules, change the `user` directive or serve any file and take over the server. Every file listed by `nginx -T`, the main file and all its includes, must be owned by root and not writable by group or others.")
    .with_fix("`chown -R root:root /etc/nginx` and `chmod -R go-w /etc/nginx`, and the same for the included files outside of it.")
    .register(r);

    check::Check::new(
        "NGX_011",
        "Nginx TLS private keys are not readable by other users",
        Severity::High,
        vec!["nginx", "server", "tls"],
        nginx::check_key_permissions,
        vec![nginx::init_nginx_config],
    )
    .skip_when(nginx::skip_no_nginx)
    .with_description("A leaked private key lets an attacker impersonate the server and, without forward secrecy, decrypt recorded traffic. The files of the `ssl_certificate_key` directives must have permissions 640 or stricter, nginx reads them as root before dropping privileges. Keys loaded with variables, `data:` or `engine:` are not checked.")
    .with_fix("`chown root:root` and `chmod 600` the key files.")
    .register(r);
}
