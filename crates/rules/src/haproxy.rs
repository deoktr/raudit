//! HAProxy load balancer.
//!
//! Checks the HAProxy TLS settings, on the client side (`bind` lines) and on
//! the backend side (`server` lines), including the post-quantum key exchange,
//! the statistics page and runtime API exposure, the HTTPS headers and the
//! configuration and private key file permissions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::base;
use raudit_modules::haproxy;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "HAP_001",
        "HAProxy TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["haproxy", "server", "tls"],
        haproxy::check_no_weak_protocols,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and rely on broken constructions. HAProxy 2.2+ only enables TLSv1.2 and TLSv1.3 by default, `ssl-min-ver` or `force-*` options in `ssl-default-bind-options` or on a `bind` line may re-enable older protocols. Every `bind` line with `ssl` is checked with its effective protocol range.")
    .with_fix("Set `ssl-default-bind-options ssl-min-ver TLSv1.2` in the global section, and remove any `ssl-min-ver TLSv1.0`/`TLSv1.1` or `force-tlsv1x` option from the `bind` lines.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "HAP_002",
        "HAProxy TLS 1.2 cipher list has no weak cipher",
        Severity::Medium,
        vec!["haproxy", "server", "tls"],
        haproxy::check_no_weak_ciphers,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The `ciphers` bind option, or the global `ssl-default-bind-ciphers`, selects the TLS 1.2 cipher suites, it must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. The OpenSSL defaults, used when unset, exclude them.")
    .with_fix("Set `ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305` in the global section, and remove weak `ciphers` overrides from the `bind` lines.")
    .with_link("https://ssl-config.mozilla.org/#server=haproxy")
    .register(r);

    check::Check::new(
        "HAP_003",
        "HAProxy verifies the TLS certificates of backend servers",
        Severity::High,
        vec!["haproxy", "server", "tls"],
        haproxy::check_server_verify,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("A `server` connecting with `ssl` and `verify none` accepts any certificate, the backend traffic is encrypted but open to a man-in-the-middle. The global `ssl-server-verify none` disables the verification of every server.")
    .with_fix("Remove `ssl-server-verify none` from the global section, and replace `verify none` by `verify required ca-file <ca.pem>` on the `server` and `default-server` lines.")
    .register(r);

    check::Check::new(
        "HAP_004",
        "HAProxy TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["haproxy", "server", "tls", "pqc"],
        haproxy::check_tls_library_pqc,
        vec![haproxy::init_haproxy_tls_library],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("Post-quantum key exchange protects TLS sessions recorded today against decryption by a future quantum computer (harvest now, decrypt later). HAProxy delegates the key exchange to its TLS library, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library HAProxy runs with is read from the `Running on` line of `haproxy -vv`.")
    .with_fix("Upgrade HAProxy to a build linked against OpenSSL 3.5 or later, or AWS-LC.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "HAP_005",
        "HAProxy TLS 1.3 is enabled",
        Severity::Medium,
        vec!["haproxy", "server", "tls", "pqc"],
        haproxy::check_tls13_enabled,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a listener restricted to older protocols can never negotiate them. Every `bind` line with `ssl` is checked with its effective protocol range, `ssl-max-ver TLSv1.2`, `no-tlsv13` or `force-tlsv12` disable TLS 1.3.")
    .with_fix("Remove `ssl-max-ver TLSv1.2`, `no-tlsv13` and `force-tlsv1x` from `ssl-default-bind-options` and the `bind` lines.")
    .register(r);

    check::Check::new(
        "HAP_006",
        "HAProxy TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["haproxy", "server", "tls", "pqc"],
        haproxy::check_curves_pqc,
        vec![haproxy::init_haproxy_config, haproxy::init_haproxy_tls_library],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The `curves` bind option, or the global `ssl-default-bind-curves`, selects the key exchange groups offered by the listener, an ML-KEM hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) must be in it for post-quantum clients to negotiate it. Every `bind` line with `ssl` is checked with its effective value. An unset value uses the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+.")
    .with_fix("Set `ssl-default-bind-curves X25519MLKEM768:X25519:P-256:P-384` in the global section, with HAProxy linked against a TLS library supporting ML-KEM.")
    .with_link("https://docs.haproxy.org/3.0/configuration.html#3.1-ssl-default-bind-curves")
    .register(r);

    check::Check::new(
        "HAP_007",
        "HAProxy statistics page requires authentication",
        Severity::High,
        vec!["haproxy", "server"],
        haproxy::check_stats_auth,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The statistics page (`stats enable` or `stats uri`) discloses the backend servers, their addresses and health, and with `stats admin` lets its users disable servers. Every proxy serving it, directly or inherited from a `defaults` section, must ask for credentials with `stats auth` or an `http-request auth` rule.")
    .with_fix("Add `stats auth <user>:<password>` to the proxy serving the statistics page, bind it to a management address only, and avoid `stats admin if TRUE`.")
    .with_link("https://docs.haproxy.org/3.0/configuration.html#4.2-stats%20auth")
    .register(r);

    check::Check::new(
        "HAP_008",
        "HAProxy runtime API socket is restricted",
        Severity::High,
        vec!["haproxy", "server"],
        haproxy::check_stats_socket,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The runtime API (`stats socket`) has no authentication: anyone reaching it can read the state and, at the `admin` level, change servers, maps and certificates. It must be a UNIX socket, not a TCP address, and its `mode` must not grant access to other users.")
    .with_fix("Use `stats socket /run/haproxy/admin.sock mode 660 level admin` in the global section, and remove `stats socket` lines bound to an IP address.")
    .with_link("https://docs.haproxy.org/3.0/management.html#9.3")
    .register(r);

    check::Check::new(
        "HAP_009",
        "HAProxy Strict-Transport-Security (HSTS) header is set",
        Severity::Medium,
        vec!["haproxy", "server", "tls"],
        haproxy::check_hsts,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("HSTS tells browsers to only connect over HTTPS, preventing protocol downgrade attacks and cookie hijacking. Every `frontend` and `listen` section in `mode http` with a TLS `bind` line must set it, directly or from its `defaults` section. TCP mode proxies are not checked.")
    .with_fix("Add `http-response set-header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\"` to the HTTPS frontends.")
    .with_link("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security")
    .register(r);

    check::Check::new(
        "HAP_010",
        "HAProxy HTTP to HTTPS redirect is configured",
        Severity::High,
        vec!["haproxy", "server", "tls"],
        haproxy::check_https_redirect,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("An HTTP to HTTPS redirect ensures all traffic is encrypted. Every `frontend` and `listen` section in `mode http` with a plaintext `bind` line must redirect with `http-request redirect scheme https` (or `redirect scheme https`), usually `unless { ssl_fc }` when it also listens with TLS.")
    .with_fix("Add `http-request redirect scheme https unless { ssl_fc }` to the frontends listening on plaintext HTTP.")
    .register(r);

    check::Check::new(
        "HAP_011",
        "HAProxy configuration file is owned by root",
        Severity::Medium,
        vec!["haproxy", "server"],
        |ctx| base::check_file_owner_id(ctx, haproxy::config_path(), 0, 0),
        vec![],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The configuration file defines the listeners, backends, certificates and credentials of HAProxy, a non-root owner can rewrite it and take over the traffic at the next reload.")
    .with_fix("`chown root:root /etc/haproxy/haproxy.cfg`")
    .register(r);

    check::Check::new(
        "HAP_012",
        "HAProxy configuration file has permissions 644 or stricter",
        Severity::Medium,
        vec!["haproxy", "server"],
        |ctx| base::check_file_permission_or_stricter(ctx, haproxy::config_path(), 0o644),
        vec![],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("The configuration file must not be writable by other users than its owner. Prefer 640 when it holds secrets such as `stats auth` passwords or `userlist` entries.")
    .with_fix("`chmod 644 /etc/haproxy/haproxy.cfg`, or `chmod 640` when it holds credentials.")
    .register(r);

    check::Check::new(
        "HAP_013",
        "HAProxy TLS private keys are not readable by other users",
        Severity::High,
        vec!["haproxy", "server", "tls"],
        haproxy::check_key_permissions,
        vec![haproxy::init_haproxy_config],
    )
    .skip_when(haproxy::skip_no_haproxy)
    .with_description("A leaked private key lets an attacker impersonate the server and, without forward secrecy, decrypt recorded traffic. The files of the `crt` and `key` options of `bind` and `server` lines (every file of a `crt` directory, relative paths resolved against `crt-base` and `key-base`) must have permissions 640 or stricter. Files listed in a `crt-list` are not checked.")
    .with_fix("`chmod 600` (or `640` with the `haproxy` group) the certificate and key files, and `chown root` them.")
    .register(r);
}
