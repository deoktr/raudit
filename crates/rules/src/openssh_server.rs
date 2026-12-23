//! OpenSSH server configuration (`sshd_config`).
//!
//! Checks the SSH daemon settings: authentication methods, root login,
//! cryptographic algorithms, logging, forwarding and session limits.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::{base, openssh_server, systemd};

/// Modern key exchanges, with post-quantum hybrids, for OpenSSH 9.9 and newer.
const KEX_ALGORITHMS: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521";

/// Modern key exchanges for OpenSSH before 9.9 (no mlkem), an "at most" list.
const KEX_ALGORITHMS_LEGACY: &str = "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256";

/// Post-quantum hybrid key exchanges only.
const KEX_ALGORITHMS_PQC: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com";

/// AEAD and CTR ciphers, AES-256 only to protect from quantum attacks.
const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr";

/// SHA-2 family MACs, encrypt-then-MAC preferred.
const MACS: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256,umac-128@openssh.com";

/// Encrypt-then-MAC HMAC-SHA-2 only, in line with CNSA 2.0.
const MACS_PQC: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com";

pub fn add_checks(r: &mut Registry) {
    check::Check::new(
        "SSH_001",
        "sshd is configured with `FingerprintHash SHA256`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "FingerprintHash", "SHA256"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("SHA-256 host-key fingerprints are collision-resistant and fit on one terminal line, unlike MD5. Using a weak hash risks accepting a forged fingerprint during first-connect trust-on-first-use.")
    .with_fix("In `/etc/ssh/sshd_config` add: `FingerprintHash SHA256`")
    .register(r);

    check::Check::new(
        "SSH_002",
        "sshd is configured with `SyslogFacility AUTH`",
        Severity::Low,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "SyslogFacility", "AUTH"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Routing sshd logs to the AUTH facility keeps authentication events alongside PAM, sudo, and su in the same log stream, simplifying correlation in SIEM rules and incident-response queries. Only useful if you are collecting logs via syslog.")
    .with_fix("In `/etc/ssh/sshd_config` add: `SyslogFacility AUTH`")
    .register(r);

    check::Check::new(
        "SSH_003",
        "sshd is configured with `LogLevel VERBOSE`",
        Severity::Low,
        vec!["openssh-server", "CIS", "mozilla", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "LogLevel", "VERBOSE"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("VERBOSE logging records the fingerprint of every key used to authenticate, turning silent key compromises into detectable events and providing forensic evidence for incident response.")
    .with_fix("In `/etc/ssh/sshd_config` add: `LogLevel VERBOSE`")
    .register(r);

    check::Check::new(
        "SSH_004",
        "sshd is configured with `LoginGraceTime` <= 60",
        Severity::Medium,
        vec!["openssh-server", "CIS", "server"],
        |ctx| {
            const VAL: i32 = 60;
            match openssh_server::get_sshd_config_value(ctx, "LoginGraceTime") {
                Ok(str_value) => match str_value.parse::<i32>() {
                    Ok(value) => {
                        if value <= VAL {
                            (check::CheckState::Pass, Some(format!("{}", value)))
                        } else {
                            (
                                check::CheckState::Fail,
                                Some(format!("{} > {}", value, VAL)),
                            )
                        }
                    }
                    Err(err) => (check::CheckState::Warning, Some(err.to_string())),
                },
                Err(err) => (check::CheckState::Warning, Some(err)),
            }
        },
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("A long `LoginGraceTime` lets an attacker hold open many half-finished auth attempts that consume sshd connection slots, enabling slow-DoS or password-spray campaigns. 60s is enough for legitimate logins. Increase on very slow connection if you timeout.")
    .with_fix("In `/etc/ssh/sshd_config` add: `LoginGraceTime 60`")
    .register(r);

    check::Check::new(
        "SSH_005",
        "sshd is configured with `PermitRootLogin no`",
        Severity::Critical,
        vec!["openssh-server", "CIS", "mozilla", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PermitRootLogin", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Direct SSH login as root collapses two security barriers into one: an attacker who phishes or cracks the root password gets immediate full control with no intermediate user account, and audit logs cannot attribute the action to a specific user. Requires an alternative out-of-band access method (e.g. console, serial) for emergency root access.")
    .with_fix("In `/etc/ssh/sshd_config` add: `PermitRootLogin no`")
    .register(r);

    check::Check::new(
        "SSH_006",
        "sshd is configured with `StrictModes yes`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "StrictModes", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`StrictModes` makes sshd refuse to read `authorized_keys`/`.ssh` files that are world- or group-writable. Without it, an attacker who gains any write access to a user's home dir can append a key to `authorized_keys` and gain persistent SSH login.")
    .with_fix("In `/etc/ssh/sshd_config` add: `StrictModes yes`")
    .register(r);

    check::Check::new(
        "SSH_007",
        "sshd is configured with `MaxAuthTries` <= 4",
        Severity::Medium,
        vec!["openssh-server", "CIS", "server"],
        |ctx| {
            const VAL: i32 = 4;
            match openssh_server::get_sshd_config_value(ctx, "MaxAuthTries") {
                Ok(str_value) => match str_value.parse::<i32>() {
                    Ok(value) => {
                        if value <= VAL {
                            (check::CheckState::Pass, Some(format!("{}", value)))
                        } else {
                            (
                                check::CheckState::Fail,
                                Some(format!("{} > {}", value, VAL)),
                            )
                        }
                    }
                    Err(err) => (check::CheckState::Warning, Some(err.to_string())),
                },
                Err(err) => (check::CheckState::Warning, Some(err)),
            }
        },
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Capping authentication attempts per TCP connection, increasing the protection against brute-force attacks.")
    .with_fix("In `/etc/ssh/sshd_config` add: `MaxAuthTries 4`")
    .register(r);

    check::Check::new(
        "SSH_008",
        "sshd is configured with `MaxSessions` <= 5",
        Severity::Low,
        vec!["openssh-server", "CIS", "server"],
        |ctx| {
            const VAL: i32 = 5;
            match openssh_server::get_sshd_config_value(ctx, "MaxSessions") {
                Ok(str_value) => match str_value.parse::<i32>() {
                    Ok(value) => {
                        if value <= VAL {
                            (check::CheckState::Pass, Some(format!("{}", value)))
                        } else {
                            (
                                check::CheckState::Fail,
                                Some(format!("{} > {}", value, VAL)),
                            )
                        }
                    }
                    Err(err) => (check::CheckState::Warning, Some(err.to_string())),
                },
                Err(err) => (check::CheckState::Warning, Some(err)),
            }
        },
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Limiting multiplexed sessions per connection caps the damage from a single stolen socket: an attacker who hijacks one authenticated channel cannot fan out to dozens of shells, exec channels, or port forwards. Users relying on SSH multiplexing (e.g. `ControlMaster`) to run many parallel sessions (CI/CD pipelines, mass deployments) may hit the limit.")
    .with_fix("In `/etc/ssh/sshd_config` add: `MaxSessions 5`")
    .register(r);

    check::Check::new(
        "SSH_009",
        "sshd is configured with `HostbasedAuthentication no`",
        Severity::High,
        vec!["openssh-server", "CIS", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "HostbasedAuthentication", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`HostbasedAuthentication` trusts the client host's identity rather than a user credential, an attacker who compromises any trusted client can hop into the server as any user without further authentication.")
    .with_fix("In `/etc/ssh/sshd_config` add: `HostbasedAuthentication no`")
    .register(r);

    // TODO: removed configuration
    // check::Check::new(
    //     "SSH_010",
    //     "sshd is configured with `ignorerhosts` = `yes`",
    //     vec!["sshd", "CIS", "server"],
    //     || openssh_server::check_sshd_config("ignorerhosts", "yes"),
    //     vec![openssh_server::init_sshd_config],
    // )
    // .register(r);

    check::Check::new(
        "SSH_011",
        "sshd is configured with `IgnoreUserKnownHosts yes`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "IgnoreUserKnownHosts", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`IgnoreUserKnownHosts` forces sshd to trust only the system-wide `known_hosts` during host-based authentication, preventing a user from whitelisting a rogue host and bypassing the admin's trust anchors. Even if host-based authentication is disable this is a better default in case it ever is.")
    .with_fix("In `/etc/ssh/sshd_config` add: `IgnoreUserKnownHosts yes`")
    .register(r);

    check::Check::new(
        "SSH_012",
        "sshd is configured with `PubkeyAuthentication yes`",
        Severity::Critical,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PubkeyAuthentication", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Requiring public-key authentication eliminates password-based logins, blocking online brute-force and credential-stuffing attacks that exploit weak or reused passwords.")
    .with_fix("In `/etc/ssh/sshd_config` add: `PubkeyAuthentication yes`")
    .register(r);

    check::Check::new(
        "SSH_013",
        "sshd is configured with `PasswordAuthentication no`",
        Severity::Critical,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PasswordAuthentication", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Use key authentication instead of password based.")
    .with_fix("In `/etc/ssh/sshd_config` add: `PasswordAuthentication no`")
    .register(r);

    check::Check::new(
        "SSH_014",
        "sshd is configured with `KbdInteractiveAuthentication no`",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "KbdInteractiveAuthentication", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Keyboard-interactive authentication can fall back to PAM password prompts, re-opening the exact brute-force path that public-key-only mode is meant to close. Disable it unless a specific PAM two-factor module requires it.")
    .with_fix("In `/etc/ssh/sshd_config` add: `KbdInteractiveAuthentication no`")
    .register(r);

    check::Check::new(
        "SSH_015",
        "sshd is configured with `PermitEmptyPasswords no`",
        Severity::Critical,
        vec!["openssh-server", "CIS", "STIG", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PermitEmptyPasswords", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`PermitEmptyPasswords` yes lets accounts with empty password fields log in over SSH with no password. Use as security in depth if password authentication must be enabled.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `PermitEmptyPasswords yes`")
    .register(r);

    check::Check::new(
        "SSH_016",
        "sshd is configured with `KerberosAuthentication no`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "KerberosAuthentication", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Unless the host is on a Kerberos realm, `KerberosAuthentication` just adds attack surface and a parser exposed to network input. Disabling it removes that surface entirely.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `KerberosAuthentication yes`")
    .register(r);

    check::Check::new(
        "SSH_017",
        "sshd is configured with `KerberosOrLocalPasswd no`",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "KerberosOrLocalPasswd", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`KerberosOrLocalPasswd` yes lets sshd silently fall back to `/etc/passwd-style` authentication when Kerberos fails, defeating the intent to require Kerberos and re-exposing local password attacks. Defence-in-depth in case Kerberos is used.")
    .with_fix("In `/etc/ssh/sshd_config` add: `KerberosOrLocalPasswd no`")
    .register(r);

    check::Check::new(
        "SSH_018",
        "sshd is configured with `KerberosTicketCleanup yes`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "KerberosTicketCleanup", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Without ticket cleanup, Kerberos credentials linger after the SSH session ends, a later attacker who reaches the host can reuse them to access other Kerberized services as the ticket's principal. Defence-in-depth in case Kerberos is used.")
    .with_fix("In `/etc/ssh/sshd_config` add: `KerberosTicketCleanup yes`")
    .register(r);

    check::Check::new(
        "SSH_019",
        "sshd is configured with `GSSAPIAuthentication no`",
        Severity::Medium,
        vec!["openssh-server", "CIS", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "GSSAPIAuthentication", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("GSSAPI exposes additional code and parsers to remote attackers before authentication completes, on hosts not on a GSSAPI/Kerberos realm it is pure attack surface.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `GSSAPIAuthentication yes`")
    .register(r);

    check::Check::new(
        "SSH_020",
        "sshd is configured with `GSSAPICleanupCredentials yes`",
        Severity::Low,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "GSSAPICleanupCredentials", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Leftover GSSAPI credentials after a session ends are reusable by anyone who later reaches the host as that user. Security in depth in case Kerberos is used.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `GSSAPICleanupCredentials no`")
    .register(r);

    check::Check::new(
        "SSH_044",
        "sshd is configured with `UsePAM yes`",
        Severity::Critical,
        vec!["openssh-server", "CIS", "STIG", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "UsePAM", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`UsePAM yes` routes sshd through PAM, picking up account-lockout, faillock, lecturing, and other PAM-stack hardening. Without it, those controls are bypassed entirely on the SSH path.")
    .with_fix("In `/etc/ssh/sshd_config` add: `UsePAM yes`")
    .register(r);

    check::Check::new(
        "SSH_025",
        "sshd is configured with `DisableForwarding yes`",
        Severity::Medium,
        vec!["openssh-server", "CIS", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "DisableForwarding", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`DisableForwarding` blocks all forwarding types (tunnel, agent, X11) in one switch. An attacker with a shell cannot pivot through the SSH session to reach internal services or expose the agent socket.")
    .with_fix("In `/etc/ssh/sshd_config` add: `DisableForwarding yes`")
    .register(r);

    check::Check::new(
        "SSH_021",
        "sshd is configured with `X11Forwarding no`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "X11Forwarding", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("X11 forwarding exposes the X server to the remote host, which can inject keystrokes, capture screenshots, or exploit X11 vulnerabilities. Disable it unless graphical applications are required.")
    .with_fix("In `/etc/ssh/sshd_config` add: `X11Forwarding no`")
    .register(r);

    check::Check::new(
        "SSH_026",
        "sshd is configured with `GatewayPorts no`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "GatewayPorts", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`GatewayPorts` allows remote hosts to connect to ports forwarded for the user, turning the SSH server into an open relay. Attackers can expose internal services to the network.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `GatewayPorts yes`")
    .register(r);

    check::Check::new(
        "SSH_027",
        "sshd is configured with `X11UseLocalhost yes`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "X11UseLocalhost", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Binding forwarded X11 displays to localhost-only prevents remote hosts from connecting to the X socket. Without it, any host that can reach the server can grab the X session.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `X11UseLocalhost no`")
    .register(r);

    check::Check::new(
        "SSH_028",
        "sshd is configured with `PrintMotd no`",
        Severity::Low,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PrintMotd", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("The message-of-the-day can reveal OS version, hostname, or infrastructure details useful for targeting. Disable it if PAM already prints a vetted banner, to avoid leaking information.")
    .with_fix("In `/etc/ssh/sshd_config` add: `PrintMotd no`")
    .register(r);

    check::Check::new(
        "SSH_029",
        "sshd is configured with `PermitUserEnvironment no`",
        Severity::High,
        vec!["openssh-server", "CIS", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PermitUserEnvironment", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`PermitUserEnvironment` lets users set arbitrary environment variables via `~/.ssh/environment`, including `LD_PRELOAD` to hijack libraries loaded by sshd child processes. This bypasses `env_reset` and other sshd security controls.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `PermitUserEnvironment yes`")
    .register(r);

    check::Check::new(
        "SSH_030",
        "sshd is configured with `ClientAliveInterval` <= 15",
        Severity::Medium,
        vec!["openssh-server", "CIS", "server"],
        |ctx| {
            const VAL: i32 = 15;
            match openssh_server::get_sshd_config_value(ctx, "ClientAliveInterval") {
                Ok(str_value) => match str_value.parse::<i32>() {
                    Ok(value) => {
                        if value <= VAL {
                            (check::CheckState::Pass, Some(format!("{}", value)))
                        } else {
                            (
                                check::CheckState::Fail,
                                Some(format!("{} > {}", value, VAL)),
                            )
                        }
                    }
                    Err(err) => (check::CheckState::Warning, Some(err.to_string())),
                },
                Err(err) => (check::CheckState::Warning, Some(err)),
            }
        },
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`ClientAliveInterval` sends encrypted keep-alives at this interval. Setting it to 15s or less ensures dead or hijacked sessions are reaped quickly, reducing the window for session hijacking.")
    .with_fix("In `/etc/ssh/sshd_config` add: `ClientAliveInterval 15`")
    .register(r);

    check::Check::new(
        "SSH_031",
        "sshd is configured with `ClientAliveCountMax 3`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "ClientAliveCountMax", "3"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Together with `ClientAliveInterval`, this caps how many missed keepalives a session can survive before sshd terminates it, closing dead sessions denies attackers a parked authenticated channel to reuse.")
    .with_fix("In `/etc/ssh/sshd_config` set: `ClientAliveCountMax 3`")
    .register(r);

    check::Check::new(
        "SSH_032",
        "sshd is configured with `TCPKeepAlive no`",
        Severity::Low,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "TCPKeepAlive", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("TCPKeepAlive sends unencrypted keep-alives that can be spoofed, making sshd believe a dead connection is still alive. Disable it and rely on `ClientAliveInterval` for encrypted keep-alives instead.")
    .with_fix("In `/etc/ssh/sshd_config` add: `TCPKeepAlive no`")
    .register(r);

    check::Check::new(
        "SSH_033",
        "sshd is configured with `UseDNS no`",
        Severity::Low,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "UseDNS", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`UseDNS` triggers reverse-DNS lookups on every connection, leaking client IPs to the configured resolver and adding latency. Disable it unless hostnames are required in logs.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `UseDNS yes`")
    .register(r);

    check::Check::new(
        "SSH_034",
        "sshd is configured with `PermitTunnel no`",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PermitTunnel", "no"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Prevent SSH session from creating a tun/tap device, making it a bit harder for an attacker to bridge networks. Breaks SSH VPN tunneling (ssh -w) for users who rely on it for secure remote network access.")
    .with_fix("In `/etc/ssh/sshd_config` remove: `PermitTunnel yes`")
    .register(r);

    check::Check::new(
        "SSH_035",
        "sshd is configured with `MaxStartups 10:30:60`",
        Severity::Medium,
        vec!["openssh-server", "CIS", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "MaxStartups", "10:30:60"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`MaxStartups` rate-limits unauthenticated connections: after 10 pending, new connections are dropped with 30% probability, rising to 100% at 60 pending. This thwarts connection-slurping DoS and slows password-spray campaigns. Legitimate bulk SSH connections (CI/CD, mass deployments) may be dropped during peak auth times; increase the threshold on busy bastion hosts.")
    .with_fix("In `/etc/ssh/sshd_config` add: `MaxStartups 10:30:60`")
    .register(r);

    check::Check::new(
        "SSH_036",
        "sshd is configured with `PrintLastLog yes`",
        Severity::Low,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "PrintLastLog", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description(
        "Could help detect an unauthorized connection if the last login is not recognized.",
    )
    .with_fix("In `/etc/ssh/sshd_config` add: `PrintLastLog yes`")
    .register(r);

    check::Check::new(
        "SSH_037",
        "sshd is configured with `AllowGroups sshusers`",
        Severity::High,
        vec!["openssh-server", "server"],
        // TODO: ensure the group also exist
        // TODO: ability to customize the group name, or maybe do not even check group name?
        |ctx| openssh_server::check_sshd_config(ctx, "AllowGroups", "sshusers"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("SSH access should be restricted to a group of users. Users not in the specified group will be denied SSH access, including system administrators not added to the group.")
    .with_fix("In `/etc/ssh/sshd_config` add: `AllowGroups sshusers`")
    .register(r);

    check::Check::new(
        "SSH_038",
        format!("sshd is configured with `KexAlgorithms {KEX_ALGORITHMS}` (OpenSSH >= 9.9) or `KexAlgorithms {KEX_ALGORITHMS_LEGACY}` (older)"),
        Severity::High,
        vec!["openssh-server", "mozilla", "server", "crypto"],
        |ctx| {
            // the default variant must cover every version: pick the allowed
            // list from the running sshd, OpenSSH < 9.9 has no mlkem
            let allowed = match openssh_server::is_sshd_version_before(ctx, (9, 9, 0)) {
                Ok(true) => KEX_ALGORITHMS_LEGACY,
                Ok(false) => KEX_ALGORITHMS,
                Err(err) => return (check::CheckState::Warning, Some(err)),
            };
            openssh_server::check_sshd_config_algos(ctx, "KexAlgorithms", allowed)
        },
        vec![openssh_server::init_sshd_config],
    )
    .variant("standard")
    .skip_when(openssh_server::skip_no_sshd)
    .skip_when(|ctx| openssh_server::skip_sshd_before(ctx, (6, 7, 0)))
    .with_description("Pinning key-exchange algorithms to a vetted modern set blocks downgrade to weak/legacy KEX (e.g. SHA-1-based DH groups) and includes post-quantum hybrids (mlkem, sntrup) so today's recorded sessions cannot be decrypted by future quantum-capable adversaries. Before OpenSSH 9.9, which has no mlkem, the set is curve25519/ECDH, sntrup and the SHA-256 group exchange. Older SSH clients that only support legacy algorithms will be unable to connect.")
    .with_fix(format!("In `/etc/ssh/sshd_config` add: `KexAlgorithms {KEX_ALGORITHMS}` (OpenSSH >= 9.9) or `KexAlgorithms {KEX_ALGORITHMS_LEGACY}` (older)"))
    .register(r);

    check::Check::new(
        "SSH_038",
        format!("sshd is configured with `KexAlgorithms {KEX_ALGORITHMS_PQC}`"),
        Severity::High,
        vec!["openssh-server", "mozilla", "server", "crypto", "pqc"],
        |ctx| {
            openssh_server::check_sshd_config_algos(ctx,
                "KexAlgorithms",
                KEX_ALGORITHMS_PQC,
            )
        },
        vec![openssh_server::init_sshd_config],
    )
    .variant("pqc")
    .skip_when(openssh_server::skip_no_sshd)
    .skip_when(|ctx| openssh_server::skip_sshd_before(ctx, (9, 9, 0)))
    .with_description("Pinning key-exchange algorithms to a vetted post-quantum cryptography modern set blocks downgrade to non-quantum safe algorithms so today's recorded sessions cannot be decrypted by future quantum-capable adversaries. Older SSH clients that only support legacy algorithms will be unable to connect.")
    .with_fix(format!("In `/etc/ssh/sshd_config` add: `KexAlgorithms {KEX_ALGORITHMS_PQC}`"))
    .register(r);

    check::Check::new(
        "SSH_039",
        format!("sshd is configured with `Ciphers {CIPHERS}`"),
        Severity::High,
        vec!["openssh-server", "mozilla", "server", "crypto"],
        |ctx| {
            openssh_server::check_sshd_config_algos(ctx,
                "Ciphers",
                CIPHERS,
            )
        },
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Pinning ciphers to authenticated-encryption (AEAD) and CTR-with-MAC modes blocks downgrade to CBC, RC4, and 3DES, historically broken to recover plaintext from captured SSH traffic. Older SSH clients that only support legacy ciphers will be unable to connect. Also only accept AES-256 to protect from quantum attacks.")
    .with_fix(format!("In `/etc/ssh/sshd_config` add: `Ciphers {CIPHERS}`"))
    .register(r);

    check::Check::new(
        "SSH_040",
        format!("sshd is configured with `MACs {MACS}`"),
        Severity::Medium,
        vec!["openssh-server", "mozilla", "server", "crypto"],
        |ctx| {
            openssh_server::check_sshd_config_algos(ctx,
                "MACs",
                MACS,
            )
        },
        vec![openssh_server::init_sshd_config],
    )
    .variant("standard")
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Pinning MACs to the SHA-2 family blocks the MD5, SHA-1 and 64-bit tag MACs. Encrypt-then-MAC (`-etm`) MACs are preferred, the encrypt-and-MAC ones are still accepted for compatibility with older clients. MACs are only used with CTR ciphers, AEAD ciphers (`chacha20-poly1305`, `aes*-gcm`) have built-in integrity. Older SSH clients that only support legacy MACs will be unable to connect.")
    .with_fix(format!("In `/etc/ssh/sshd_config` add: `MACs {MACS}`"))
    .register(r);

    check::Check::new(
        "SSH_040",
        format!("sshd is configured with `MACs {MACS_PQC}`"),
        Severity::Medium,
        vec!["openssh-server", "server", "crypto", "pqc"],
        |ctx| openssh_server::check_sshd_config_algos(ctx, "MACs", MACS_PQC),
        vec![openssh_server::init_sshd_config],
    )
    .variant("pqc")
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Pinning MACs to encrypt-then-MAC HMAC-SHA-2 only, in line with CNSA 2.0, drops the encrypt-and-MAC ordering and UMAC. HMAC-SHA-2 keeps at least 128-bit security against quantum (Grover) attacks, and a MAC can only be forged during the live session, so recorded traffic is not at risk. MACs are only used with CTR ciphers, AEAD ciphers have built-in integrity. Older SSH clients that only support legacy MACs will be unable to connect.")
    .with_fix(format!("In `/etc/ssh/sshd_config` add: `MACs {MACS_PQC}`"))
    .register(r);

    check::Check::new(
        "SSH_041",
        "sshd is configured with `AuthenticationMethods publickey`",
        Severity::Critical,
        vec!["openssh-server", "mozilla", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "AuthenticationMethods", "publickey"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Enforces the use of publickey for authentication, eliminating fall-back paths to credential auth.")
    .with_fix("In `/etc/ssh/sshd_config` add: `AuthenticationMethods publickey`")
    .register(r);

    check::Check::new(
        "SSH_042",
        "sshd is configured with `Subsystem sftp <ftp-server> -f AUTHPRIV -l INFO`",
        Severity::Low,
        vec!["openssh-server", "mozilla", "server"],
        |ctx| openssh_server::check_sshd_sftp_subsystem(ctx, "AUTHPRIV", "INFO"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Configure SFTP to log to AUTHPRIV at INFO, every file transfer over SFTP appears in the auth log, turning otherwise-silent file exfil over SSH into something that can be detected and audited.")
    .with_fix("In `/etc/ssh/sshd_config` add: `Subsystem sftp <path to sftp-server> -f AUTHPRIV -l INFO`")
    .register(r);

    check::Check::new(
        "SSH_045",
        "sshd service file is owned by root",
        Severity::High,
        vec!["openssh-server", "systemd", "server"],
        |ctx| match systemd::get_service_file(ctx, "sshd") {
            Some(path) => base::check_file_owner_id(ctx, &path, 0, 0),
            None => (
                check::CheckState::Warning,
                Some("systemd sshd service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .skip_when(systemd::skip_no_systemd)
    .with_description("If a non-root user owns the sshd systemd unit file, they can edit it and have that wrapper run as root the next time sshd is started, would allow for full local privilege escalation.")
    .with_fix("`chown root:root /etc/systemd/system/sshd.service`")
    .register(r);

    check::Check::new(
        "SSH_046",
        "sshd service file has permissions 644 or stricter",
        Severity::High,
        vec!["openssh-server", "systemd", "server"],
        |ctx| match systemd::get_service_file(ctx, "sshd") {
            Some(path) => base::check_file_permission_or_stricter(ctx, &path, 0o644),
            None => (
                check::CheckState::Warning,
                Some("systemd sshd service file not found".to_string()),
            ),
        },
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .skip_when(systemd::skip_no_systemd)
    .with_description("If a non-root user as permissions on the sshd systemd unit file, they can edit it and have that wrapper run as root the next time sshd is started, would allow for full local privilege escalation.")
    .with_fix("`chmod 644 /etc/systemd/system/sshd.service`")
    .register(r);

    check::Check::new(
        "SSH_047",
        "`/etc/ssh` directory is owned by root",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_dir_owner_id(ctx, "/etc/ssh", 0, 0),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`/etc/ssh` holds host private keys and `sshd_config`, non-root ownership lets that user steal host keys or rewrite `sshd_config` to weaken the security policy.")
    .with_fix("`chown root:root /etc/ssh`")
    .register(r);

    check::Check::new(
        "SSH_048",
        "`/etc/ssh` directory has permissions 755",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_dir_permission(ctx, "/etc/ssh", 0o755),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("`/etc/ssh` holds host private keys and `sshd_config`, open permissions lets users steal host keys or rewrite `sshd_config` to weaken the security policy.")
    .with_fix("`chmod 755 /etc/ssh`")
    .register(r);

    check::Check::new(
        "SSH_049",
        "`/etc/ssh/sshd_config` file is owned by root",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_file_owner_id(ctx, "/etc/ssh/sshd_config", 0, 0),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Could allow an attacker to reconfigure sshd.")
    .with_fix("`chown root:root /etc/ssh/sshd_config`")
    .register(r);

    check::Check::new(
        "SSH_050",
        "`/etc/ssh/sshd_config` file has permissions 644 or stricter",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_file_permission_or_stricter(ctx, "/etc/ssh/sshd_config", 0o644),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Could allow an attacker to reconfigure sshd.")
    .with_fix("`chmod 644 /etc/ssh/sshd_config`")
    .register(r);

    check::Check::new(
        "SSH_051",
        "`/etc/ssh/sshd_config.d/` directory is owned by root",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_dir_owner_id(ctx, "/etc/ssh/sshd_config.d", 0, 0),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Could allow an attacker to reconfigure sshd.")
    .with_fix("`chown root:root /etc/ssh/sshd_config.d`")
    .register(r);

    check::Check::new(
        "SSH_052",
        "`/etc/ssh/sshd_config.d/` files are owned by root",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_dir_files_owner_id(ctx, "/etc/ssh/sshd_config.d/", 0, 0),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Could allow an attacker to reconfigure sshd.")
    .with_fix("`chown -R root:root /etc/ssh/sshd_config.d/*`")
    .register(r);

    check::Check::new(
        "SSH_053",
        "`/etc/ssh/sshd_config.d/` files have permissions 644 or stricter",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| base::check_dir_files_permission_or_stricter(ctx, "/etc/ssh/sshd_config.d/", 0o644),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("Could allow an attacker to reconfigure sshd.")
    .with_fix("`chmod -R 644 /etc/ssh/sshd_config.d/*`")
    .register(r);

    // TODO: get the path of server's keys from the configuration
    check::Check::new(
        "SSH_054",
        "SSH private host key files have permissions 600 or stricter (640 for the `ssh_keys` group)",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| openssh_server::check_host_private_keys(ctx, true),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("SSH private host keys must have restrictive permissions. If they are world-readable, an attacker can steal them and impersonate the server, enabling man-in-the-middle attacks.")
    .with_fix("`chmod 600 /etc/ssh/ssh_host_*_key`")
    .register(r);

    // TODO: get the path of server's keys from the configuration
    check::Check::new(
        "SSH_055",
        "SSH public host key files have permissions 644 or stricter",
        Severity::Medium,
        vec!["openssh-server", "server"],
        |ctx| {
            let keys = [
                "/etc/ssh/ssh_host_rsa_key.pub",
                "/etc/ssh/ssh_host_ecdsa_key.pub",
                "/etc/ssh/ssh_host_ed25519_key.pub",
                "/etc/ssh/ssh_host_dsa_key.pub",
                "/etc/ssh/ssh_host_mldsa44_ed25519_key.pub",
            ];
            for key in &keys {
                let result = base::check_file_permission_or_stricter_ignore_missing(ctx, key, 0o644);
                if result.0 != check::CheckState::Pass {
                    return result;
                }
            }
            (check::CheckState::Pass, None)
        },
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("SSH public host keys should have correct permissions. Overly permissive public keys could be tampered with, leading to trust-on-first-use poisoning.")
    .with_fix("`chmod 644 /etc/ssh/ssh_host_*_key.pub`")
    .register(r);

    // TODO: get the path of server's keys from the configuration
    check::Check::new(
        "SSH_056",
        "SSH host key files are owned by root (private keys may use the `ssh_keys` group)",
        Severity::High,
        vec!["openssh-server", "server"],
        |ctx| {
            let owner = openssh_server::check_host_private_keys(ctx, false);
            if owner.0 != check::CheckState::Pass {
                return owner;
            }
            for key in openssh_server::HOST_PRIVATE_KEYS {
                let result = base::check_file_owner_id_ignore_missing(ctx, &format!("{key}.pub"), 0, 0);
                if result.0 != check::CheckState::Pass {
                    return result;
                }
            }
            (check::CheckState::Pass, None)
        },
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("SSH host key files must be owned by root to prevent unauthorized users from modifying them. Non-root ownership could allow an attacker to replace host keys and impersonate the server.")
    .with_fix("`chown root:root /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub`")
    .register(r);

    check::Check::new(
        "SSH_201",
        "sshd version supports post-quantum key exchange (OpenSSH >= 9.9)",
        Severity::High,
        vec!["openssh-server", "server", "crypto", "pqc"],
        |ctx| openssh_server::check_sshd_version_since(ctx, (9, 9, 0)),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("OpenSSH 9.9 adds the post-quantum hybrid `mlkem768x25519-sha256` key exchange, the default since 10.0. Older servers cannot negotiate it, and the post-quantum `KexAlgorithms` check is skipped on them, so sessions recorded today could be decrypted by a future quantum-capable adversary (harvest now, decrypt later) without any other check failing.")
    .with_fix("Upgrade the OpenSSH server to version 9.9 or newer.")
    .register(r);

    check::Check::new(
        "SSH_202",
        "sshd version supports post-quantum signatures (OpenSSH >= 10.6)",
        Severity::Medium,
        vec!["openssh-server", "server", "crypto", "pqc"],
        |ctx| openssh_server::check_sshd_version_since(ctx, (10, 6, 0)),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("OpenSSH 10.6 enables the post-quantum hybrid `ssh-mldsa44-ed25519` signature algorithm for host and user keys. Older servers cannot use it, so a future quantum-capable adversary could forge host key signatures to impersonate the server, or user key signatures to log in, without any other check failing. Requires an active attack once quantum computers exist.")
    .with_fix("Upgrade the OpenSSH server to version 10.6 or newer.")
    .register(r);

    check::Check::new(
        "SSH_203",
        "sshd version supports strict key exchange against Terrapin (OpenSSH >= 9.6)",
        Severity::High,
        vec!["openssh-server", "server", "crypto"],
        |ctx| openssh_server::check_sshd_version_since(ctx, (9, 6, 0)),
        vec![],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("The Terrapin attack (CVE-2023-48795) lets an attacker in the middle silently drop messages at the start of the session, for example to downgrade the extensions negotiation, with `chacha20-poly1305` and encrypt-then-MAC (`-etm`) MACs. OpenSSH 9.6 adds strict key exchange (`kex-strict`), which prevents it when both server and client support it. No algorithm configuration fully mitigates it short of disabling these modes.")
    .with_fix("Upgrade the OpenSSH server to version 9.6 or newer.")
    .with_link("https://terrapin-attack.com")
    .register(r);

    // TODO: check the content of File: /etc/ssh/moduli from: https://infosec.mozilla.org/guidelines/openssh
    //
    // removed rules
    //
    // Note that disabling agent forwarding does not improve security unless
    // users are also denied shell access, as they can always install their
    // own forwarders.
    // check::Check::new(
    //     "SSH_022",
    //     "sshd is configured with `allowagentforwarding` = `no`",
    //     vec!["sshd", "server"],
    //     || openssh_server::check_sshd_config("allowagentforwarding", "no"),
    //     vec![openssh_server::init_sshd_config],
    // ).register(r);
    // Note that disabling StreamLocal forwarding does not improve security
    // unless users are also denied shell access, as they  can  always install
    // their own forwarders.
    // check::Check::new(
    //     "SSH_023",
    //     "sshd is configured with `allowstreamlocalforwarding` = `no`",
    //     vec!["sshd", "server"],
    //     || openssh_server::check_sshd_config("allowstreamlocalforwarding", "no"),
    //     vec![openssh_server::init_sshd_config],
    // ).register(r);
    // Note that disabling TCP forwarding does not improve security unless users
    // arealso denied shell access, as they can always install their own
    // forwarders.
    // check::Check::new(
    //     "SSH_024",
    //     "sshd is configured with `allowtcpforwarding` = `no`",
    //     vec!["sshd", "server"],
    //     || openssh_server::check_sshd_config("allowtcpforwarding", "no"),
    //     vec![openssh_server::init_sshd_config],
    // ).register(r);

    check::Check::new(
        "SSH_057",
        "sshd is configured with `IgnoreRhosts yes`",
        Severity::High,
        vec!["openssh-server", "CIS", "server"],
        |ctx| openssh_server::check_sshd_config(ctx, "IgnoreRhosts", "yes"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("With `IgnoreRhosts no`, sshd reads the `~/.rhosts` and `~/.shosts` files of the target account during host-based authentication, letting any user trust a remote host on their own and log in from it without a password. The default is `yes`.")
    .with_fix("In `/etc/ssh/sshd_config` remove `IgnoreRhosts no`, or set: `IgnoreRhosts yes`")
    .register(r);

    check::Check::new(
        "SSH_058",
        "sshd is configured with a `Banner` file",
        Severity::Low,
        vec!["openssh-server", "CIS", "server"],
        openssh_server::check_sshd_banner,
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("The banner is shown before authentication. A legal notice stating that access is restricted and monitored can be required to prosecute an intrusion, and makes the policy explicit to every user. The default `Banner none` shows nothing. Keep the file free of system details, see `BNR_002`.")
    .with_fix("In `/etc/ssh/sshd_config` add: `Banner /etc/issue.net`, with a site policy text in `/etc/issue.net`.")
    .register(r);

    check::Check::new(
        "SSH_059",
        "sshd is configured with `PubkeyAuthOptions touch-required`",
        Severity::Medium,
        vec!["openssh-server", "fido2", "server"],
        |ctx| openssh_server::check_sshd_pubkey_auth_option(ctx, "touch-required"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(|ctx| openssh_server::skip_no_sshd(ctx) || openssh_server::skip_sshd_before(ctx, (8, 2, 0)))
    .with_description("A FIDO security key (`ecdsa-sk`, `ed25519-sk`, e.g. a YubiKey) signs an authentication with a user presence flag set when the key was touched. sshd requires this flag by default, but a `no-touch-required` option in an `authorized_keys` file lifts the requirement for that key, letting malware on the client sign logins silently while the key stays plugged in. `touch-required` makes sshd ignore that override and always require the touch. It has no effect on the keys that are not FIDO keys.")
    .with_fix("In `/etc/ssh/sshd_config` add: `PubkeyAuthOptions touch-required` (or `PubkeyAuthOptions touch-required verify-required`, see `SSH_060`).")
    .with_link("https://man.openbsd.org/sshd_config#PubkeyAuthOptions")
    .register(r);

    check::Check::new(
        "SSH_060",
        "sshd is configured with `PubkeyAuthOptions verify-required`",
        Severity::Low,
        vec!["openssh-server", "fido2", "server"],
        |ctx| openssh_server::check_sshd_pubkey_auth_option(ctx, "verify-required"),
        vec![openssh_server::init_sshd_config],
    )
    .skip_when(|ctx| openssh_server::skip_no_sshd(ctx) || openssh_server::skip_sshd_before(ctx, (8, 9, 0)))
    .with_description("`verify-required` makes sshd require FIDO key signatures attesting that the user was verified by the key, with its PIN or a biometric, on top of the touch. A stolen key is then useless without its PIN. Impact: every FIDO key used to log in must have been generated with `ssh-keygen -O verify-required`, and keys without a PIN can no longer log in. It has no effect on the keys that are not FIDO keys.")
    .with_fix("Generate the FIDO keys with `ssh-keygen -t ed25519-sk -O verify-required`, then in `/etc/ssh/sshd_config` add: `PubkeyAuthOptions touch-required verify-required`.")
    .with_link("https://man.openbsd.org/sshd_config#PubkeyAuthOptions")
    .register(r);

    check::Check::new(
        "SSH_061",
        "`authorized_keys` files do not use the `no-touch-required` option",
        Severity::Medium,
        vec!["openssh-server", "fido2", "server"],
        openssh_server::check_authorized_keys_no_touch_required,
        vec![openssh_server::init_sshd_config, raudit_modules::users::init_passwd],
    )
    .skip_when(openssh_server::skip_no_sshd)
    .with_description("The `no-touch-required` option of an `authorized_keys` line lets the FIDO key (`ecdsa-sk`, `ed25519-sk`, e.g. a YubiKey) of that line log in without being touched, so any process on the client can use the plugged key without the user knowing. The `authorized_keys` files of root and the regular users are read, from `AuthorizedKeysFile` (sshd's default `.ssh/authorized_keys` and `.ssh/authorized_keys2` with `--root`). `PubkeyAuthOptions touch-required` (`SSH_059`) makes sshd ignore the option.")
    .with_fix("Remove the `no-touch-required` option from the reported `authorized_keys` lines, and set `PubkeyAuthOptions touch-required` in `/etc/ssh/sshd_config`.")
    .with_link("https://man.openbsd.org/sshd#no-touch-required")
    .register(r);
}
