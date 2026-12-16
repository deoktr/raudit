//! PostgreSQL server.
//!
//! Checks the PostgreSQL clusters configured in `/etc/postgresql` (Debian)
//! or in the `/var/lib/pgsql` and `/var/lib/postgresql` data directories,
//! with their includes and `postgresql.auto.conf`: TLS configuration,
//! post-quantum key exchange, password hashing, `pg_hba.conf`
//! authentication methods, connection logging and configuration file
//! permissions.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::postgresql;

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "PGS_001",
        "PostgreSQL SSL is enabled",
        Severity::High,
        vec!["postgresql", "server", "tls"],
        postgresql::check_ssl_enabled,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("Without SSL, passwords, queries and results cross the network in clear text and can be read or altered by anyone on the path. PostgreSQL defaults to `ssl = off`.")
    .with_fix("Set `ssl = on` with `ssl_cert_file` and `ssl_key_file`, and require it with `hostssl` records in `pg_hba.conf`.")
    .with_link("https://www.postgresql.org/docs/current/ssl-tcp.html")
    .register(r);

    check::Check::new(
        "PGS_002",
        "PostgreSQL TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["postgresql", "server", "tls"],
        postgresql::check_ssl_min_protocol,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and rely on broken constructions. `ssl_min_protocol_version` defaults to `TLSv1.2` since PostgreSQL 12, older versions accept TLS 1.0.")
    .with_fix("Set `ssl_min_protocol_version = 'TLSv1.2'`, and upgrade to PostgreSQL 12 or later.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register(r);

    check::Check::new(
        "PGS_003",
        "PostgreSQL TLS 1.2 cipher list has no weak cipher",
        Severity::Medium,
        vec!["postgresql", "server", "tls"],
        postgresql::check_ssl_ciphers,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("The `ssl_ciphers` setting selects the TLS 1.2 cipher suites, it must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. Its default, `HIGH:MEDIUM:+3DES:!aNULL`, explicitly keeps 3DES, open to the SWEET32 attack.")
    .with_fix("Set `ssl_ciphers = 'HIGH:!aNULL:!MD5:!3DES:!MEDIUM'`, or restrict it to ECDHE AEAD suites.")
    .with_link("https://sweet32.info/")
    .register(r);

    check::Check::new(
        "PGS_004",
        "PostgreSQL TLS 1.3 is enabled",
        Severity::Medium,
        vec!["postgresql", "server", "tls", "pqc"],
        postgresql::check_tls13_enabled,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("The hybrid post-quantum key exchange groups are only defined for TLS 1.3, a cluster restricted to older protocols with `ssl_max_protocol_version` can never negotiate them.")
    .with_fix("Remove `ssl_max_protocol_version`, or set it to `TLSv1.3`.")
    .register(r);

    check::Check::new(
        "PGS_005",
        "PostgreSQL TLS key exchange offers a post-quantum hybrid group",
        Severity::Medium,
        vec!["postgresql", "server", "tls", "pqc"],
        postgresql::check_ssl_groups_pqc,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("Post-quantum key exchange protects the recorded traffic against decryption by a future quantum computer (harvest now, decrypt later). PostgreSQL sets the key exchange groups itself with `ssl_groups` (PostgreSQL 18+, `ssl_ecdh_curve` before), whose defaults (`X25519:prime256v1`, `prime256v1` before 18) override the TLS library ones and hold no ML-KEM hybrid group. A colon separated list needs PostgreSQL 18, earlier versions take a single group.")
    .with_fix("Set `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` with PostgreSQL 18 linked against OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);

    check::Check::new(
        "PGS_006",
        "PostgreSQL passwords are hashed with SCRAM-SHA-256",
        Severity::Medium,
        vec!["postgresql", "server"],
        postgresql::check_password_encryption,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("The `password_encryption` setting selects the hash of the stored passwords. MD5 hashes, the default before PostgreSQL 14, are unsalted beyond the user name, fast to brute force, and the hash itself is enough to log in with the `md5` method. MD5 passwords are deprecated in PostgreSQL 18.")
    .with_fix("Set `password_encryption = 'scram-sha-256'` and reset every password stored as MD5 (`SELECT rolname FROM pg_authid WHERE rolpassword LIKE 'md5%'`).")
    .with_link("https://www.postgresql.org/docs/current/auth-password.html")
    .register(r);

    check::Check::new(
        "PGS_007",
        "PostgreSQL trust authentication is not used",
        Severity::High,
        vec!["postgresql", "server"],
        postgresql::check_hba_no_trust,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("The `trust` method of `pg_hba.conf` lets anyone matching the record connect as any database user, superusers included, without a password. On a local socket it gives every system user the database superuser.")
    .with_fix("Replace `trust` with `peer` for local connections and `scram-sha-256` or `cert` for TCP connections in `pg_hba.conf`, then reload PostgreSQL.")
    .with_link("https://www.postgresql.org/docs/current/auth-trust.html")
    .register(r);

    check::Check::new(
        "PGS_008",
        "PostgreSQL password authentication uses SCRAM",
        Severity::Medium,
        vec!["postgresql", "server"],
        postgresql::check_hba_no_weak_password,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("The `password` method of `pg_hba.conf` sends the password in clear text, and the `md5` method accepts MD5 hashed passwords, a stolen hash being enough to log in. The `scram-sha-256` method proves knowledge of the password without sending it nor a replayable hash.")
    .with_fix("Replace `password` and `md5` with `scram-sha-256` in `pg_hba.conf` once every password is stored as SCRAM.")
    .with_link("https://www.postgresql.org/docs/current/auth-password.html")
    .register(r);

    check::Check::new(
        "PGS_009",
        "PostgreSQL remote connections are encrypted",
        Severity::Medium,
        vec!["postgresql", "server", "tls"],
        postgresql::check_hba_remote_encrypted,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("A `host` record of `pg_hba.conf` accepts connections with or without SSL, and a `hostnossl` one only without it: a client, or an attacker downgrading it, can then connect in clear text. Remote addresses must only be matched by `hostssl` or `hostgssenc` records, loopback addresses are not checked.")
    .with_fix("Replace `host` and `hostnossl` with `hostssl` for every non-loopback address in `pg_hba.conf`.")
    .with_link("https://www.postgresql.org/docs/current/auth-pg-hba-conf.html")
    .register(r);

    check::Check::new(
        "PGS_010",
        "PostgreSQL connections are logged",
        Severity::Low,
        vec!["postgresql", "server", "log"],
        postgresql::check_log_connections,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("Logging connection attempts and successful authentications records brute force attempts and the origin of each session. `log_connections` defaults to `off`, since PostgreSQL 18 it also takes a list of aspects to log.")
    .with_fix("Set `log_connections = on`.")
    .register(r);

    check::Check::new(
        "PGS_011",
        "PostgreSQL disconnections are logged",
        Severity::Low,
        vec!["postgresql", "server", "log"],
        postgresql::check_log_disconnections,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("Logging session ends, with their duration, completes the connection logs to reconstruct the activity of a session. `log_disconnections` defaults to `off`.")
    .with_fix("Set `log_disconnections = on`.")
    .register(r);

    check::Check::new(
        "PGS_012",
        "PostgreSQL configuration files are not writable by other users",
        Severity::Medium,
        vec!["postgresql", "server"],
        postgresql::check_config_permissions,
        vec![postgresql::init_postgresql_config],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("`postgresql.conf` sets the programs PostgreSQL runs (`archive_command`, `ssl_passphrase_command`) and `pg_hba.conf` who may connect: another user able to write them can execute commands as the server user or open the databases. They must be owned by root or the owner of the data directory, and not writable by group or others.")
    .with_fix("`chown postgres:postgres` and `chmod 640` the `postgresql.conf` and `pg_hba.conf` files.")
    .register(r);

    check::Check::new(
        "PGS_013",
        "PostgreSQL TLS library supports post-quantum key exchange",
        Severity::Medium,
        vec!["postgresql", "server", "tls", "pqc"],
        postgresql::check_tls_library_pqc,
        vec![postgresql::init_postgresql_tls_library],
    )
    .skip_when(postgresql::skip_no_postgresql)
    .with_description("The ML-KEM hybrid groups set with `ssl_groups` only work when PostgreSQL is linked against a TLS library implementing them: OpenSSL 3.5+, LibreSSL 4.1+, BoringSSL or AWS-LC. The library is found with `ldd postgres` and its version read from the library file.")
    .with_fix("Upgrade PostgreSQL and OpenSSL to a release shipping OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register(r);
}
