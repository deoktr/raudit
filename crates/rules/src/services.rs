//! Unneeded services.
//!
//! Checks that network services rarely needed on a hardened host are not
//! enabled at boot. Each service is checked as a systemd service, a systemd
//! socket and an OpenRC service. Ignore the check of a service the host is
//! meant to provide.

use raudit_core::check;
use raudit_core::check::Registry;
use raudit_core::check::Severity;
use raudit_modules::services;

/// Register a check that none of the units is enabled.
macro_rules! service {
    ($r:ident, $id:literal, $title:literal, $severity:ident, [$($tag:literal),*], [$($unit:literal),+], $description:literal $(,)?) => {
        check::Check::new(
            $id,
            $title,
            Severity::$severity,
            vec!["services", $($tag),*],
            |ctx| services::check_disabled(ctx, &[$($unit),+]),
            vec![],
        )
        .with_description($description)
        .with_fix(&fix(&[$($unit),+]))
        .register($r);
    };
}

fn fix(units: &[&str]) -> String {
    let names: Vec<String> = units.iter().map(|u| format!("`{}`", u)).collect();
    format!(
        "Disable the units with `systemctl disable --now <unit>.service <unit>.socket`, or `rc-update del <unit>` on OpenRC, or remove the package. Units: {}.",
        names.join(", ")
    )
}

pub fn add_checks(r: &mut Registry) {
    service!(
        r,
        "SVC_001",
        "Avahi daemon is not enabled",
        Medium,
        ["server"],
        ["avahi-daemon"],
        "Avahi announces the host and its services with Multicast DNS on the local network and resolves `.local` names from answers any host can spoof. It is only needed to discover printers and shares on a desktop LAN.",
    );

    service!(
        r,
        "SVC_002",
        "CUPS print server is not enabled",
        Medium,
        ["server"],
        ["cups", "cups-browsed"],
        "The CUPS scheduler and `cups-browsed` parse print jobs and printer announcements from the network, a recurring source of remote code execution (CVE-2024-47176 chain). A server that does not print does not need them.",
    );

    service!(
        r,
        "SVC_003",
        "rpcbind is not enabled",
        Medium,
        ["server", "workstation"],
        ["rpcbind", "portmap"],
        "rpcbind maps RPC programs to ports for NFSv3 and NIS. It lists the RPC services to anyone who asks and has been used for DDoS amplification. NFSv4 does not need it.",
    );

    service!(
        r,
        "SVC_004",
        "NFS server is not enabled",
        Medium,
        ["server", "workstation"],
        ["nfs-server", "nfs-kernel-server", "nfs"],
        "An NFS server exports file systems to the network, NFSv3 trusts the client to report the user identity. Only file servers need it.",
    );

    service!(
        r,
        "SVC_005",
        "Samba server is not enabled",
        Medium,
        ["server", "workstation"],
        ["smb", "smbd", "nmb", "nmbd", "samba"],
        "Samba shares files and printers with SMB, a large attack surface (SambaCry CVE-2017-7494), and `nmbd` answers NetBIOS name queries. Only file servers need it.",
    );

    service!(
        r,
        "SVC_006",
        "SNMP daemon is not enabled",
        Medium,
        ["server", "workstation"],
        ["snmpd"],
        "SNMP v1 and v2c authenticate with a community string sent in clear text, often the default `public`, and expose the host configuration, processes and network interfaces. Only hosts monitored with SNMP need it, with v3 and authentication.",
    );

    service!(
        r,
        "SVC_007",
        "Telnet, rsh, rlogin and rexec servers are not enabled",
        High,
        ["server", "workstation"],
        [
            "telnet",
            "telnetd",
            "rsh",
            "rlogin",
            "rexec",
            "inetutils-inetd",
            "xinetd"
        ],
        "These remote shells send the session and the password in clear text, rsh and rlogin trust the client host name. `xinetd` and `inetd` usually start them. SSH replaces them all.",
    );

    service!(
        r,
        "SVC_008",
        "TFTP server is not enabled",
        Medium,
        ["server", "workstation"],
        ["tftp", "tftpd-hpa", "atftpd"],
        "TFTP serves files without any authentication. Only network boot servers need it.",
    );

    service!(
        r,
        "SVC_009",
        "DHCP server is not enabled",
        Low,
        ["server", "workstation"],
        [
            "dhcpd",
            "dhcpd6",
            "isc-dhcp-server",
            "isc-dhcp-server6",
            "kea-dhcp4-server",
            "kea-dhcp6-server"
        ],
        "A rogue or misconfigured DHCP server hands out addresses, gateways and DNS servers to the hosts of the network. Only the DHCP servers of the network need it.",
    );

    service!(
        r,
        "SVC_010",
        "DNS server is not enabled",
        Low,
        ["server", "workstation"],
        ["named", "bind9", "unbound", "dnsmasq"],
        "A DNS server open to the network can be used for amplification attacks and cache poisoning. Only DNS servers need it, systemd-resolved covers the local cache.",
    );

    service!(
        r,
        "SVC_011",
        "FTP server is not enabled",
        Medium,
        ["server", "workstation"],
        ["vsftpd", "proftpd", "pure-ftpd"],
        "FTP sends the credentials and the files in clear text unless TLS is enforced. SFTP over SSH replaces it.",
    );

    service!(
        r,
        "SVC_012",
        "LDAP server is not enabled",
        Low,
        ["server", "workstation"],
        ["slapd"],
        "An LDAP server holds the directory of users and their credentials. Only directory servers need it.",
    );

    service!(
        r,
        "SVC_013",
        "Mail delivery server is not enabled",
        Low,
        ["server", "workstation"],
        ["dovecot", "cyrus-imapd"],
        "IMAP and POP3 servers expose mailboxes and an authentication service to the network. Only mail servers need them.",
    );

    service!(
        r,
        "SVC_014",
        "NIS server is not enabled",
        High,
        ["server", "workstation"],
        ["ypserv", "ypbind"],
        "NIS distributes the password hashes and user accounts in clear text to any host asking, without authentication. LDAP with TLS or SSSD replace it.",
    );

    service!(
        r,
        "SVC_015",
        "Bluetooth service is not enabled",
        Low,
        ["server"],
        ["bluetooth"],
        "The Bluetooth stack parses frames from any device in radio range, a recurring source of remote code execution (BlueBorne, BleedingTooth). Servers do not need it.",
    );
}
