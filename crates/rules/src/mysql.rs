/*
 * rAudit, a Linux security auditing toolkit
 * Copyright (C) 2024 - 2025  deoktr
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
//! MySQL and MariaDB server.
//!
//! Checks the server option groups of `/etc/my.cnf` and `/etc/mysql/my.cnf`,
//! with their `!include` and `!includedir` files: authentication bypass,
//! file access, TLS configuration, password hashing and option file
//! permissions. Defaults differ between MySQL and MariaDB, the server is
//! MariaDB when a `mariadbd` binary is installed.

use raudit_core::check;
use raudit_core::check::Severity;
use raudit_modules::mysql;

pub fn add_checks() {
    check::Check::new(
        "MYS_001",
        "MySQL grant tables are enforced",
        Severity::Critical,
        vec!["mysql", "server"],
        mysql::check_grant_tables,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("`skip-grant-tables` starts the server without loading the privilege system: anyone who can connect logs in as any user, without password, with every privilege. It is meant for a one-off root password recovery and must never stay in an option file.")
    .with_fix("Remove `skip-grant-tables` from the option files and restart the server.")
    .with_link("https://dev.mysql.com/doc/refman/8.4/en/server-options.html#option_mysqld_skip-grant-tables")
    .register();

    check::Check::new(
        "MYS_002",
        "MySQL LOAD DATA LOCAL is disabled",
        Severity::Medium,
        vec!["mysql", "server"],
        mysql::check_local_infile,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("With `local_infile` on, `LOAD DATA LOCAL INFILE` lets the server ask the client for any file the client can read, a malicious or compromised server, or an SQL injection, can then steal files from client hosts. It is off by default since MySQL 8.0, on in MariaDB.")
    .with_fix("Set `local-infile = 0` in the `[mysqld]` group.")
    .with_link("https://dev.mysql.com/doc/refman/8.4/en/load-data-local-security.html")
    .register();

    check::Check::new(
        "MYS_003",
        "MySQL symbolic links are disabled",
        Severity::Low,
        vec!["mysql", "server"],
        mysql::check_symbolic_links,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("Symbolic link support lets `DATA DIRECTORY` and `INDEX DIRECTORY` place table files outside the data directory, a user with the `FILE` or `CREATE` privileges may then overwrite or read files the server user can access. It is off by default since MySQL 8.0, on in MariaDB.")
    .with_fix("Set `skip-symbolic-links` in the `[mysqld]` group.")
    .with_link("https://dev.mysql.com/doc/refman/8.4/en/symbolic-links-to-tables.html")
    .register();

    check::Check::new(
        "MYS_004",
        "MySQL file import and export is restricted",
        Severity::Medium,
        vec!["mysql", "server"],
        mysql::check_secure_file_priv,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("`secure_file_priv` limits `LOAD DATA`, `SELECT ... INTO OUTFILE` and `LOAD_FILE()` to one directory. Empty, a user with the `FILE` privilege, or an SQL injection, can read and write any file the server user can, such as `/etc/passwd` or a web shell. The MySQL packages default to `/var/lib/mysql-files`, MariaDB has no restriction by default.")
    .with_fix("Set `secure-file-priv = /var/lib/mysql-files` (a dedicated directory), or `secure-file-priv = NULL` to disable the statements, in the `[mysqld]` group.")
    .with_link("https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_secure_file_priv")
    .register();

    check::Check::new(
        "MYS_005",
        "MySQL connections are encrypted",
        Severity::Medium,
        vec!["mysql", "server", "tls"],
        mysql::check_require_secure_transport,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("The server accepts both encrypted and plaintext connections by default, the client chooses. Over plaintext, queries, results and the authentication exchange can be read or altered on the network path. `require_secure_transport` rejects TCP connections without TLS, the local socket stays allowed.")
    .with_fix("Configure the TLS certificate and key, and set `require-secure-transport = ON` in the `[mysqld]` group.")
    .with_link("https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html")
    .register();

    check::Check::new(
        "MYS_006",
        "MySQL TLS protocols older than TLS 1.2 are disabled",
        Severity::High,
        vec!["mysql", "server", "tls"],
        mysql::check_no_weak_protocols,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and rely on broken constructions. MySQL 8.0.28+ only enables TLSv1.2 and TLSv1.3 when `tls_version` is unset, older MariaDB releases also enable TLSv1.1, and an explicit value may re-enable older protocols.")
    .with_fix("Set `tls-version = TLSv1.2,TLSv1.3` in the `[mysqld]` group.")
    .with_link("https://datatracker.ietf.org/doc/html/rfc8996")
    .register();

    check::Check::new(
        "MYS_007",
        "MySQL TLS 1.3 is enabled",
        Severity::Medium,
        vec!["mysql", "server", "tls", "pqc"],
        mysql::check_tls13_enabled,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("TLS 1.3 removes the legacy key exchanges and ciphers of TLS 1.2, and the hybrid post-quantum key exchange groups are only defined for it. It is enabled when `tls_version` is unset, an explicit value must list it.")
    .with_fix("Set `tls-version = TLSv1.2,TLSv1.3` (or `TLSv1.3` only), or remove the option.")
    .register();

    check::Check::new(
        "MYS_008",
        "MySQL TLS 1.2 cipher list has no weak cipher",
        Severity::Medium,
        vec!["mysql", "server", "tls"],
        mysql::check_no_weak_ciphers,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("The `ssl_cipher` option selects the TLS 1.2 cipher suites, it must not enable NULL, anonymous, export, RC4, DES, 3DES, MD5 or other weak ciphers. The server defaults, used when unset, exclude them.")
    .with_fix("Set `ssl-cipher = ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305`, or remove the option.")
    .register();

    check::Check::new(
        "MYS_009",
        "MySQL passwords are not hashed with SHA-1",
        Severity::Medium,
        vec!["mysql", "server"],
        mysql::check_password_hashing,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("`mysql_native_password` stores an unsalted double SHA-1 of the password, quick to crack once the `mysql.user` table leaks, and its challenge lets a captured exchange be brute forced offline. `old_passwords` selects the even weaker pre-4.1 hash. `caching_sha2_password`, the MySQL 8.0 default, uses salted SHA-256 rounds. The `default_authentication_plugin`, `authentication_policy` and `old_passwords` options are checked.")
    .with_fix("Remove `default-authentication-plugin = mysql_native_password` and `old-passwords`, or set `authentication-policy = caching_sha2_password,,`, then `ALTER USER` the accounts still on `mysql_native_password`.")
    .with_link("https://dev.mysql.com/doc/refman/8.4/en/caching-sha2-pluggable-authentication.html")
    .register();

    check::Check::new(
        "MYS_010",
        "MySQL suspicious user-defined functions are refused",
        Severity::Low,
        vec!["mysql", "server"],
        mysql::check_no_suspicious_udfs,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("By default the server only loads a user-defined function from a library exporting the expected `xxx_init` or `xxx_deinit` symbol, which prevents calling arbitrary functions of system libraries. `allow-suspicious-udfs` lifts that restriction, easing code execution for a user able to create functions.")
    .with_fix("Remove `allow-suspicious-udfs` from the option files.")
    .register();

    check::Check::new(
        "MYS_011",
        "MySQL option files are not writable by other users",
        Severity::Medium,
        vec!["mysql", "server"],
        mysql::check_config_permissions,
        vec![mysql::init_mysql_config],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("Option files set the server behavior, such as `skip-grant-tables`, the plugin directory or the libraries to load: another user able to write them can open the databases or execute code as the server user. They must be owned by root or the `mysql` user, and not writable by group or others. The server ignores world-writable option files but still reads group-writable ones.")
    .with_fix("`chown root:root` and `chmod 644` the files in `/etc/mysql` and `/etc/my.cnf.d`, and `/etc/my.cnf`.")
    .register();

    check::Check::new(
        "MYS_012",
        "MySQL TLS library offers post-quantum key exchange",
        Severity::Medium,
        vec!["mysql", "server", "tls", "pqc"],
        mysql::check_tls_library_pqc,
        vec![mysql::init_mysql_tls_library],
    )
    .skip_when(mysql::skip_no_mysql)
    .with_description("Post-quantum key exchange protects the recorded traffic against decryption by a future quantum computer (harvest now, decrypt later). MySQL and MariaDB have no option selecting the TLS key exchange groups, the defaults of their TLS library apply, and only OpenSSL 3.5+ offers the ML-KEM hybrid group `X25519MLKEM768` by default. The library is found with `ldd` on the server binary, a bundled wolfSSL or a static OpenSSL is reported as unknown.")
    .with_fix("Upgrade the server to a build linked against the system OpenSSL 3.5 or later.")
    .with_link("https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")
    .register();
}
