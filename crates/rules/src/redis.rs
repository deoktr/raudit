//! Redis server.
//!
//! Checks the Redis configuration, mostly the TLS settings that protect the
//! data and credentials in transit.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::redis;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "RDS_001",
        "Redis TLS listener is enabled",
        Severity::High,
        vec!["redis", "server", "tls"],
        redis::check_tls_enabled,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("Redis speaks plaintext by default, exposing data and the `AUTH` password to anyone on the network path. Since Redis 6.0 a TLS listener is enabled by setting `tls-port`, with Redis built with TLS support.")
    .with_fix("Set `tls-port 6379` with `tls-cert-file`, `tls-key-file` and `tls-ca-cert-file` in the Redis configuration.")
    .with_link("https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/")
    .register(r);

    check::Check::new(
        "RDS_002",
        "Redis plaintext listener is disabled",
        Severity::High,
        vec!["redis", "server", "tls"],
        redis::check_plaintext_disabled,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("Enabling TLS does not close the plaintext port, Redis listens on the port 6379 unless `port 0` is set, and clients can keep connecting without encryption.")
    .with_fix("Set `port 0` in the Redis configuration once every client uses TLS.")
    .register(r);

    check::Check::new(
        "RDS_003",
        "Redis TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["redis", "server", "tls"],
        redis::check_no_weak_protocols,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and rely on broken constructions. Redis enables only TLSv1.2 and TLSv1.3 when `tls-protocols` is unset, an explicit value may re-enable older protocols.")
    .with_fix("Set `tls-protocols \"TLSv1.2 TLSv1.3\"`, or remove the directive.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "RDS_004",
        "Redis TLS 1.2 cipher list has no weak cipher",
        Severity::Medium,
        vec!["redis", "server", "tls"],
        redis::check_no_weak_ciphers,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("The `tls-ciphers` directive selects the TLS 1.2 cipher suites, it must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. The OpenSSL defaults, used when unset, exclude them.")
    .with_fix("Set `tls-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305`, or remove the directive.")
    .register(r);

    check::Check::new(
        "RDS_005",
        "Redis TLS server cipher preference is enforced",
        Severity::Low,
        vec!["redis", "server", "tls"],
        redis::check_prefer_server_ciphers,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("By default Redis follows the client cipher preference, a client can then pick the weakest cipher the server allows. `tls-prefer-server-ciphers yes` makes the server order win.")
    .with_fix("Set `tls-prefer-server-ciphers yes`.")
    .register(r);

    check::Check::new(
        "RDS_006",
        "Redis TLS clients must present a certificate",
        Severity::Low,
        vec!["redis", "server", "tls"],
        redis::check_auth_clients,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("With `tls-auth-clients yes`, the default, clients and replicas must present a certificate signed by the configured CA, adding mutual TLS authentication on top of the ACL passwords. `no` or `optional` accept unauthenticated clients.")
    .with_fix("Set `tls-auth-clients yes`, or remove the directive, and issue client certificates.")
    .register(r);

    check::Check::new(
        "RDS_007",
        "Redis replica connects to its master with TLS",
        Severity::Medium,
        vec!["redis", "server", "tls"],
        redis::check_tls_replication,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("A replica connects to its master in plaintext unless `tls-replication yes` is set, the whole dataset then crosses the network unencrypted. Only servers with `replicaof` are checked.")
    .with_fix("Set `tls-replication yes` on the replicas, and point `replicaof` at the master TLS port.")
    .register(r);

    check::Check::new(
        "RDS_008",
        "Redis cluster bus uses TLS",
        Severity::Medium,
        vec!["redis", "server", "tls"],
        redis::check_tls_cluster,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("The cluster bus carries node gossip and failover messages, it stays plaintext unless `tls-cluster yes` is set. Only servers with `cluster-enabled yes` are checked.")
    .with_fix("Set `tls-cluster yes` on every cluster node.")
    .register(r);

    check::Check::new(
        "RDS_009",
        "Redis TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["redis", "server", "tls", "pqc"],
        redis::check_tls_library_pqc,
        vec![redis::init_redis_tls_library],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("Post-quantum key exchange protects TLS sessions recorded today against decryption by a future quantum computer (harvest now, decrypt later). Redis delegates the key exchange to its TLS library, which must implement the ML-KEM hybrid groups (`X25519MLKEM768`): OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library is found with `ldd redis-server` and its version read from the library file.")
    .with_fix("Upgrade Redis to a build linked against OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "RDS_010",
        "Redis TLS 1.3 is enabled",
        Severity::Medium,
        vec!["redis", "server", "tls", "pqc"],
        redis::check_tls13_enabled,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a server restricted to older protocols can never negotiate them. Redis enables TLS 1.3 by default when `tls-protocols` is unset.")
    .with_fix("Set `tls-protocols \"TLSv1.2 TLSv1.3\"` (or `TLSv1.3` only), or remove the directive.")
    .register(r);

    check::Check::new(
        "RDS_011",
        "Redis TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["redis", "server", "tls", "pqc"],
        redis::check_groups_pqc,
        vec![redis::init_redis_config, redis::init_redis_tls_library],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("The `tls-groups` directive selects the key exchange groups offered by the server, an ML-KEM hybrid group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) must be in it for post-quantum clients to negotiate it. The directive only exists in recent Redis releases, older ones and an unset value use the TLS library defaults, which only offer `X25519MLKEM768` with OpenSSL 3.5+.")
    .with_fix("Link Redis against OpenSSL 3.5 or later, and if `tls-groups` is set, include `X25519MLKEM768` in it (e.g. `tls-groups X25519MLKEM768:X25519:prime256v1:secp384r1`).")
    .register(r);

    check::Check::new(
        "RDS_012",
        "Redis configuration files are not accessible by other users",
        Severity::Medium,
        vec!["redis", "server"],
        redis::check_config_permissions,
        vec![redis::init_redis_config_files],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("The configuration holds the `requirepass` and `masterauth` passwords and settings such as `dir` and `dbfilename`, a user able to read it gets access to the data, and one able to write it can make the server write files anywhere its user can. The main file and its includes must be owned by root or the `redis` user, not writable by group and not accessible by others. Redis needs write access to the main file for `CONFIG REWRITE`.")
    .with_fix("`chown redis:redis` and `chmod 640` the configuration files (`/etc/redis/redis.conf` on Debian, `/etc/redis.conf` or `/etc/redis/redis.conf` on RHEL).")
    .register(r);

    check::Check::new(
        "RDS_013",
        "Redis TLS private keys are not readable by other users",
        Severity::High,
        vec!["redis", "server", "tls"],
        redis::check_key_permissions,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("A leaked private key lets an attacker impersonate the server and, without forward secrecy, decrypt recorded traffic. The files of the `tls-key-file` and `tls-client-key-file` directives must have permissions 640 or stricter.")
    .with_fix("`chown redis:redis` and `chmod 600` the key files.")
    .register(r);

    check::Check::new(
        "RDS_014",
        "Redis protected mode is enabled",
        Severity::High,
        vec!["redis", "server"],
        redis::check_protected_mode,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("Protected mode makes Redis refuse connections from non-loopback addresses while the `default` user has no password and no `bind` is set, the safety net that keeps a misconfigured server from being open to the network. It is on by default, `protected-mode no` removes it.")
    .with_fix("Set `protected-mode yes`, or remove the directive.")
    .register(r);

    check::Check::new(
        "RDS_015",
        "Redis does not listen on every interface",
        Severity::Medium,
        vec!["redis", "server"],
        redis::check_bind,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("Without `bind`, or with a wildcard address (`0.0.0.0`, `*`, `::`), Redis accepts connections on every interface, exposing it to every network the host is on. The packaged configurations bind to the loopback addresses, a server that must be reachable should bind to the specific interfaces its clients use.")
    .with_fix("Set `bind 127.0.0.1 -::1`, adding only the addresses of the interfaces the clients connect to.")
    .register(r);

    check::Check::new(
        "RDS_016",
        "Redis requires authentication",
        Severity::High,
        vec!["redis", "server"],
        redis::check_authentication,
        vec![redis::init_redis_config],
    )
    .skip_when(redis::skip_no_redis)
    .with_description("By default the `default` user has no password and every command allowed, any client reaching the port can read and write the data, and with `CONFIG SET` write files as the Redis user. Authentication is enforced by `requirepass`, or by an ACL (`user` directives or the `aclfile`) that turns the `default` user `off` or gives it a password instead of `nopass`.")
    .with_fix("Define users with `ACL SETUSER` or `user` directives (e.g. `user default off`, `user app on >strong-password ~app:* +@read +@write`), or at least set a long random `requirepass`.")
    .with_link("https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/")
    .register(r);
}
