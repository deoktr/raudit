//! Security checks, grouped by the subsystem they verify.

use raudit_core::check::Registry;

pub mod apache;
pub mod apparmor;
pub mod apt;
pub mod audit;
pub mod banner;
pub mod bind;
pub mod chrony;
pub mod clamav;
pub mod coredump;
pub mod cron;
pub mod crypto_policies;
pub mod dnf;
pub mod docker;
pub mod dovecot;
pub mod gdm;
pub mod group;
pub mod grub;
pub mod haproxy;
pub mod hosts;
pub mod ipsec;
pub mod journald;
pub mod kconfig;
pub mod kernel;
pub mod logfiles;
pub mod login_defs;
pub mod luks;
pub mod malloc;
pub mod modprobe;
pub mod mount;
pub mod mysql;
pub mod networkmanager;
pub mod nftables;
pub mod nginx;
pub mod openssh_client;
pub mod openssh_server;
pub mod openvpn;
pub mod pam;
pub mod podman;
pub mod postfix;
pub mod postgresql;
pub mod proftpd;
pub mod redis;
pub mod resolved;
pub mod rsyslog;
pub mod secureboot;
pub mod selinux;
pub mod services;
pub mod shell;
pub mod squid;
pub mod sudo;
pub mod sysctl;
pub mod system;
pub mod systemd;
pub mod timesyncd;
pub mod unbound;
pub mod uptime;
pub mod usbguard;
pub mod user;
pub mod vsftpd;
pub mod wireguard;

/// Registration function of a category.
pub type AddChecks = fn(&mut Registry);

/// Every category of checks, by module name, with its registration function.
pub const CATEGORIES: &[(&str, AddChecks)] = &[
    ("apache", apache::add_checks),
    ("apparmor", apparmor::add_checks),
    ("apt", apt::add_checks),
    ("audit", audit::add_checks),
    ("banner", banner::add_checks),
    ("bind", bind::add_checks),
    ("chrony", chrony::add_checks),
    ("clamav", clamav::add_checks),
    ("coredump", coredump::add_checks),
    ("cron", cron::add_checks),
    ("crypto_policies", crypto_policies::add_checks),
    ("dnf", dnf::add_checks),
    ("docker", docker::add_checks),
    ("dovecot", dovecot::add_checks),
    ("gdm", gdm::add_checks),
    ("group", group::add_checks),
    ("grub", grub::add_checks),
    ("haproxy", haproxy::add_checks),
    ("hosts", hosts::add_checks),
    ("ipsec", ipsec::add_checks),
    ("journald", journald::add_checks),
    ("kconfig", kconfig::add_checks),
    ("kernel", kernel::add_checks),
    ("logfiles", logfiles::add_checks),
    ("luks", luks::add_checks),
    ("login_defs", login_defs::add_checks),
    ("malloc", malloc::add_checks),
    ("modprobe", modprobe::add_checks),
    ("mount", mount::add_checks),
    ("mysql", mysql::add_checks),
    ("networkmanager", networkmanager::add_checks),
    ("nftables", nftables::add_checks),
    ("nginx", nginx::add_checks),
    ("openssh_client", openssh_client::add_checks),
    ("openssh_server", openssh_server::add_checks),
    ("openvpn", openvpn::add_checks),
    ("pam", pam::add_checks),
    ("podman", podman::add_checks),
    ("postfix", postfix::add_checks),
    ("postgresql", postgresql::add_checks),
    ("proftpd", proftpd::add_checks),
    ("redis", redis::add_checks),
    ("resolved", resolved::add_checks),
    ("rsyslog", rsyslog::add_checks),
    ("secureboot", secureboot::add_checks),
    ("selinux", selinux::add_checks),
    ("services", services::add_checks),
    ("shell", shell::add_checks),
    ("squid", squid::add_checks),
    ("sudo", sudo::add_checks),
    ("sysctl", sysctl::add_checks),
    ("system", system::add_checks),
    ("systemd", systemd::add_checks),
    ("timesyncd", timesyncd::add_checks),
    ("unbound", unbound::add_checks),
    ("uptime", uptime::add_checks),
    ("usbguard", usbguard::add_checks),
    ("user", user::add_checks),
    ("vsftpd", vsftpd::add_checks),
    ("wireguard", wireguard::add_checks),
];

/// Register every check of the toolkit into `registry`.
pub fn register_all(registry: &mut Registry) {
    for (_, add_checks) in CATEGORIES {
        add_checks(registry);
    }
}

/// A new registry holding every check of the toolkit.
pub fn registry() -> Registry {
    let mut registry = Registry::new();
    register_all(&mut registry);
    registry
}
