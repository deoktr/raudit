# Changelog

All notable changes to this project will be documented in this file.

This project adheres to [Semantic Versioning](https://semver.org).

<!--
Note: In this file, do not use the hard wrap in the middle of a sentence for compatibility with GitHub comment style markdown rendering.
-->

## [Unreleased]

### Added

- `--fail-on LEVEL` (`FAIL_ON`) exits with code 3 when a check of `LEVEL` or above failed, after the report is written
- User guide (`docs/USAGE.md`) with automation examples: systemd timer and service (`extras/systemd`), AppArmor, auditing backups and images with `--root`
- Add NetworkManager check `NMG_004`: Wi-Fi connection profiles do not connect automatically (`autoconnect=false` in the `[connection]` section)
- Add FIDO2 security key checks, tagged `fido2`

### Changed

- An invalid `--severity` or `--severity-exact` level exits with code 2 (invalid arguments) instead of 1

## [0.45.0] - 2026-12-16

### Added

- `raudit` library crate (`crates/raudit`), the only crate of the workspace with a semver promise: `Audit::builder()` configures an audit (root, users, variants, tag, ID and severity selection, parallelism, skip rules), `build()` selects the checks and `run()` returns a `Report` of typed `Finding`s with `Stats`, rendered with `Report::to_ocsf_json` (same output as `--format json`) and `Report::to_html`. Audits hold no global state: they can run any number of times in the same process, one after the other or concurrently. `available_tags()`, `available_id_prefixes()` and `available_variants()` list the selection vocabulary, see the `embed` example
- `SOURCE_DATE_EPOCH` sets the start and end time of the audit in the JSON and HTML reports, for reproducible output

### Changed

- Replace the global state of the engine (check registry, `--root`, `--user`, collected host state) with a per-run context passed to every check, dependency and skip rule
- `--root /` audits the running host, commands are no longer disabled
- `DCK_` containerd shim audit rules and `SYK_015` look for their file under `--root` instead of on the running host
- Library crates no longer print: they log through the `log` facade, and the colored output moved to the CLI. `raudit-core` no longer depends on `clap`
- The OCSF `audit.end_time` is when the checks finished running instead of when the report was serialized
- Run each check as soon as its own dependencies are collected, instead of collecting every dependency first: a slow dependency only delays the checks using it, and dependencies start before the checks so slow ones overlap with the rest of the run
- Read `PDM_004` storage root from `storage.conf` (`graphroot`, `rootless_storage_path` and the podman defaults) and `PDM_005` AppArmor state from `/sys/module/apparmor/parameters/enabled` (always disabled for rootless podman, like `podman info`), instead of running `podman info`. `PDM_004` and `PDM_005` now also work with `--root`
- Read sysctl values from `/proc/sys` on the running host too, instead of running `sysctl -a`
- Read the running Podman containers (`PDM_001` to `PDM_003`, `PDM_006`, `PDM_007`) from the OCI runtime spec (`<bundle>/config.json`) of each `conmon` process, instead of running `podman ps` and `podman inspect`. As root the containers of every user are audited, not only root's
- Read the running Docker containers (`DCK_001` to `DCK_003`, `DCK_032` to `DCK_041`) from `config.v2.json` and `hostconfig.json` of the Docker root directory, and derive the `docker info` fields (`DCK_004`, `DCK_009`, `DCK_011` to `DCK_015`, `DCK_030`, `DCK_042`, `DCK_043`, `DCK_113`) from the `dockerd` options (command line and `daemon.json`), instead of running `docker info`, `docker ps` and `docker inspect`. The container checks now need read access to the Docker root directory (root), membership of the `docker` group is not enough
- Docker and Podman container checks now also work with `--root`
- AppArmor profile: remove the `docker` and `podman` child profiles, the CLIs are no longer run, and allow reading the Docker daemon config, the container files and the `dockerd` environment (rootless data root)
- Reduce raudit memory usage (peak RSS from ~13 MB to ~8.5 MB): stream the text report to the output, keep check texts static instead of copying them, stream and filter the kernel build config to the options the checks query, read `modules.dep` line by line

### Removed

- Remove `APT_021` (no pending APT security update), running `apt-get --simulate dist-upgrade` took most of the audit time
- Remove `BIN_001` (SUID/SGID executables in `/usr/bin`), the scan was slow and always failed without an allowlist

## [0.44.1] - 2026-12-14

### Added

- Add Postfix checks `PFX_001` to `PFX_012`: not an open relay (`reject_unauth_destination` or `defer_unauth_destination` before any `permit` in `smtpd_relay_restrictions` or `smtpd_recipient_restrictions`), no `0.0.0.0/0` nor `::/0` in `mynetworks`, no `$mail_version` in `smtpd_banner`, `disable_vrfy_command = yes`, STARTTLS offered by every `smtpd` service, `smtp_tls_security_level` not `none`, no protocol older than TLS 1.2 in `smtpd_tls_protocols` and `smtpd_tls_mandatory_protocols` (both default to `>=TLSv1`), no `export`, `low` nor `null` cipher grade, SASL only over TLS, configuration and private key permissions, and `smtpd` linked against a TLS library with ML-KEM. The configuration is read from `/etc/postfix/main.cf` with `$name` expansion and the `-o` overrides of the `smtpd` services of `/etc/postfix/master.cf`
- Add Unbound checks `UNB_001` to `UNB_010`: no `access-control` allowing `/0`, `hide-version` and `hide-identity`, DNSSEC validation (`validator` module, a trust anchor, no `val-permissive-mode`), `harden-glue`, `harden-dnssec-stripped`, `harden-below-nxdomain` and `qname-minimisation` not disabled, `private-address` set against DNS rebinding, remote control without certificates only on loopback or a Unix socket, `username` not empty, configuration file permissions, and remote control keys not accessible to others. The configuration is read from `/etc/unbound/unbound.conf` with its `include:` and `include-toplevel:` files
- Add systemd-timesyncd checks `TSD_001` to `TSD_003`: `NTP=` set, no other time synchronization service (chrony, ntpd, NTPsec, OpenNTPD) enabled, and `RootDistanceMaxSec` not above 5 seconds. The configuration is read from `timesyncd.conf` and its drop-ins
- Add NetworkManager checks `NMG_001` to `NMG_003`: connection profiles owned by root with mode 600, no open nor WEP Wi-Fi profile, and 802.1X profiles with a TLS based EAP method validating the server certificate (`ca-cert` or `system-ca-certs`) and name (`domain-suffix-match`...). The profiles are read from the `*.nmconnection` files of `/etc/NetworkManager/system-connections` and `/run/NetworkManager/system-connections`
- Add WireGuard checks `WRG_001` to `WRG_008`: configuration files owned by root, configuration files holding an inline key not accessible to others (600 for `wg-quick`, 640 for `.netdev`), key files (`PrivateKeyFile=`, `PresharedKeyFile=`, `wg set ... private-key|preshared-key` in the `wg-quick` hooks) present, owned by root and not readable by others, `/etc/wireguard` only accessible to root, a pre-shared key on every peer for post-quantum resistance, no pre-shared key reused across peers of an interface, no `SaveConfig = true`, and no private key shared between interfaces. The configuration is read from `/etc/wireguard/*.conf` and the `Kind=wireguard` `.netdev` files of `/etc/systemd/network` and `/run/systemd/network`

### Fixed

- Fix `KNP_212` (`clearcpuid`), `KNP_213` (`setcpuid`) and `KNP_222` (`slab_common.usercopy_fallback`) passing when the parameter is set with a value, as it always is: absent parameter checks now match `name=value` too

## [0.44.0] - 2026-12-12

### Added

- Add IPsec checks `IPS_001` to `IPS_010` for strongSwan and Libreswan: no connection initiating IKEv1 (`keyexchange=ikev1`, Libreswan `ikev2=no|never|permit`, swanctl `version = 1`), no aggressive mode, no weak algorithm (DES, 3DES, Blowfish, CAST, MD5, MODP groups under 2048 bits, NULL encryption) in the IKE and ESP/AH proposals, perfect forward secrecy for IPsec SA rekeying (a key exchange group in every strongSwan ESP proposal, no Libreswan `pfs=no`), no NULL authentication, pre-shared keys of at least 20 bytes, configuration files owned by root and not writable by others, secrets and private keys (`ipsec.secrets`, swanctl `secrets`, `ipsec.d/private`, `swanctl/private`, Libreswan NSS `key4.db`) not accessible to others, and an ML-KEM additional key exchange in the IKE proposals. The configuration is read from `ipsec.conf` (with `include`, `also` and `%default`, templates and shunts skipped) and `swanctl.conf` (with `include` and section references), `/etc/ipsec.conf` belonging to strongSwan when `strongswan.conf` exists
- Add Dovecot checks `DOV_001` to `DOV_013`: TLS not disabled, no cleartext authentication without TLS (`disable_plaintext_auth` on 2.3, `auth_allow_cleartext` on 2.4), no protocol older than TLS 1.2, no weak cipher in `ssl_cipher_list`, no `anonymous` nor legacy (`CRAM-MD5`, `DIGEST-MD5`, `NTLM`...) mechanism, `auth_failure_delay` not 0, `auth_verbose=yes`, `first_valid_uid` not 0, configuration and private key permissions, Dovecot linked against a TLS library with ML-KEM, and an ML-KEM hybrid group offered. The configuration is read from `/etc/dovecot/dovecot.conf` and its `!include` files
- Add BIND checks `BND_001` to `BND_010`: `version` and `hostname` hidden, no recursion nor cache access open to any client (`any`, `0.0.0.0/0`, `::/0`, directly or through an `acl`) where recursion is enabled, `allow-transfer` set and not open for every primary and secondary zone (the default is `any` before BIND 9.20), no `allow-update` nor `allow-update-forwarding` open to any client, `dnssec-validation` not disabled, configuration files owned by root and not writable by group or others, files holding a TSIG or `rndc` secret not accessible to others, no running `named` process with UID 0, and `rate-limit` set in `options` or every view. The configuration is read from `/etc/bind/named.conf` or `/etc/named.conf` and its `include` files, settings resolved per zone, view and `options`
- Add vsftpd checks `VSF_001` to `VSF_015`: `ssl_enable=YES`, TLS forced for local users, no protocol older than TLS 1.2, `ssl_ciphers` set with no weak cipher (the default is `DES-CBC3-SHA`), no anonymous login nor anonymous write, `root` denied by `userlist_file` or `pam_listfile`, `chroot_local_user=YES`, a banner not showing the version, `xferlog_enable=YES`, no `pasv_promiscuous` or `port_promiscuous`, `local_umask` with the `022` bits, configuration file permissions, TLS 1.3 not disabled, and vsftpd linked against a TLS library offering an ML-KEM hybrid group by default. The configuration is read from `/etc/vsftpd.conf` or `/etc/vsftpd/vsftpd.conf`
- Add LUKS checks `LUK_002` to `LUK_009`: swap encrypted (dm-crypt, zram, or a swap file on an encrypted filesystem), every disk filesystem on LUKS except `/boot` and the EFI partition, LUKS2 format, Argon2id keyslots, an Argon2 memory cost of at least 1 GiB, a strong cipher (AES, Serpent or Twofish in `xts-plain64` with a 512-bit key) for the data and the keyslots, no discards passed through dm-crypt, and `/etc/crypttab` key files only accessible by their owner. The LUKS1 and LUKS2 headers are read from the block device, `cryptsetup` is not needed. Keyslots unlocked by a token (TPM2, FIDO2, PKCS#11) are not required to use Argon2id
- Add kernel module checks `KMF_113` to `KMF_116`: `overlay`, `fuse`, `fscache` and `smbfs_common` disabled, tagged `conditional` as they break containers, sshfs, Flatpak or the SMB client
- Add GRUB checks `GRB_002` and `GRB_003`: `grub.cfg` and `user.cfg`, plus `grubenv` in `/boot/grub2` (RHEL), have permissions 600 or stricter and are owned by root
- Add APT checks `APT_020` to `APT_022`: every enabled source restricted to existing keyrings with `signed-by` (one-line and deb822 sources, inline keys and fingerprints accepted), no pending update from a `*-security` archive (`apt-get --simulate dist-upgrade`, running host only), and unattended-upgrades installed, enabled with `APT::Periodic::Update-Package-Lists` and `APT::Periodic::Unattended-Upgrade`, and scheduled by `apt-daily-upgrade.timer` or `/etc/cron.daily/apt-compat`
- Add DNF checks `DNF_005` to `DNF_008`: `gpgkey` set on every enabled repository with its local `file://` keys present, `repo_gpgcheck` enabled for every enabled repository (the repository value, else the `[main]` one), no pending security update (`dnf check-update --security`, running host only), and `dnf-automatic` installing updates (`dnf-automatic-install.timer`, or `dnf-automatic.timer`/`dnf5-automatic.timer` with `apply_updates = yes`)
- Add AppArmor checks `AAR_002` to `AAR_005`: `apparmor` and `apparmor-utils` installed, profiles loaded in enforce or complain mode, all profiles in enforce mode, and no process running unconfined while a profile is loaded for its executable. The profiles are read from `/sys/kernel/security/apparmor/profiles`, the ones declared `flags=(unconfined)` are ignored
- Add SELinux checks `SEL_004` to `SEL_007`: no process in the `unconfined_service_t` domain, `setroubleshoot` and `mcstrans` not installed, and `libselinux` installed (RHEL family only)
- Add GDM checks `GDM_002` to `GDM_011`: GDM not installed (server), login banner configured, user list disabled, screen locked after at most 15 minutes idle with a lock delay of at most 5 seconds, automount and autorun of removable media disabled, each of these GNOME settings locked against user override, and XDMCP disabled. The GNOME settings are read from the dconf system databases keyfiles `/etc/dconf/db/<db>.d/*` and their `locks/`
- Add login banner checks `BNR_001` to `BNR_003` and `BNR_101` to `BNR_103`: `/etc/issue`, `/etc/issue.net` and `/etc/motd` do not contain the `\m`, `\r`, `\s`, `\v` agetty escapes nor the OS name (`ID` of `/etc/os-release`), and are owned by `root:root` with permissions 644 or stricter, a missing file passing
- Add sshd checks `SSH_057` and `SSH_058`: `IgnoreRhosts yes`, and `Banner` set to a file
- Add auditd checks `AUD_011` to `AUD_015`: `max_log_file_action = keep_logs`, `space_left_action` set to `email`, `exec`, `single` or `halt`, `admin_space_left_action` set to `single` or `halt` (tagged `paranoid`), `action_mail_acct = root`, and `disk_error_action` set to `syslog`, `single` or `halt`. An unset key is evaluated with the auditd default. These checks and `AUD_010` are skipped when auditd is not installed (no `auditd` binary nor `auditd.conf`)
- Add kernel boot parameter checks `KNP_070` and `KNP_071`: `audit=1`, and `audit_backlog_limit` at least 8192 (the last occurrence winning)
- Add user checks `USR_019` to `USR_023` and `USR_108`, `USR_109`: only root (and the historical `sync`, `shutdown`, `halt`, `operator` accounts) has GID 0, every account with a usable password has a maximum age of at most 365 days, a minimum age of at least 1 day, a warning period of at least 7 days and a last change date in the past (read from `/etc/shadow`, unlike the `login.defs` defaults), and `/etc/passwd-` owned by `root:root` with permissions 644 or stricter
- Add group checks `GRP_106` and `GRP_107`: `/etc/group-` permissions 644 or stricter, owned by `root:root`
- Add shell checks `SHL_002` and `SHL_003`: `nologin` not listed in `/etc/shells`, and `/etc/shells` owned by `root:root` with permissions 644 or stricter
- Add systemd-journald check `JRN_004`: `systemd-journal-remote` socket and service not enabled
- Add core dump check `CDM_003`: `* hard core 0` set by `pam_limits` in `/etc/security/limits.conf` or `limits.d/*.conf`, the last line winning

### Changed

- `GDM_001` reads `/etc/gdm3/custom.conf` (Ubuntu) and `/etc/gdm3/daemon.conf` (Debian) besides `/etc/gdm/custom.conf`, and only accepts `AutomaticLoginEnable` in the `[daemon]` section, as any boolean spelling
- Rename the LUKS root check `MNT_100` to `LUK_001`, in the new `luks` category with the `luks` tag instead of `mount`

## [0.43.2] - 2026-12-09

### Added

- Add systemd-journald checks `JRN_001` to `JRN_003`: journal stored on disk (`Storage=persistent`, or `auto` with `/var/log/journal`), compression not disabled, and logs forwarded to syslog or uploaded with `systemd-journal-upload`
- Add rsyslog checks `RSL_001` to `RSL_004`: service enabled, `$FileCreateMode`/`fileCreateMode` 0640 or stricter, logs forwarded to a remote server, and no `imtcp`, `imudp` or `imrelp` network input. The configuration is read from `/etc/rsyslog.conf` and `/etc/rsyslog.d/*.conf`, legacy and RainerScript syntax (statements spanning several lines included). `RSL_002` only counts the `fileCreateMode` of the `builtin:omfile` module and `omfile` actions, not the one of other modules like `imjournal`
- Add log files checks `LOG_001` and `LOG_002`: files under `/var/log` not readable by other users nor writable by the group (login records excepted), and logrotate configured
- Add systemd-coredump checks `CDM_001` and `CDM_002`: `Storage=none` and `ProcessSizeMax=0`, read from `coredump.conf` and its drop-ins
- Add unneeded services checks `SVC_001` to `SVC_015`: Avahi, CUPS, rpcbind, NFS, Samba, SNMP, telnet/rsh/rlogin, TFTP, DHCP, DNS, FTP, LDAP, IMAP/POP3, NIS and Bluetooth not enabled at boot, as a systemd service, a systemd socket or an OpenRC service
- Add DNF and YUM checks `DNF_001` to `DNF_004`: `gpgcheck=1`, no enabled repository with `gpgcheck=0`, `sslverify` not disabled, and `localpkg_gpgcheck=1`. The configuration is read from `/etc/dnf/dnf.conf` (or `/etc/yum.conf`) and `/etc/yum.repos.d/*.repo`
- Add SELinux checks `SEL_001` to `SEL_003`: `SELINUX=enforcing`, `SELINUXTYPE` `targeted` or `mls`, and no `selinux=0` or `enforcing=0` in `/etc/default/grub` or the `/boot/loader/entries` boot entries
- Add crypto-policies check `CRP_001`: the system-wide policy is not `LEGACY` and does not enable the `SHA1` sub-policy
- Add chrony checks `CHR_001` to `CHR_006`: a time source configured, `server`, `pool` and `peer` authenticated with `nts` or a `key`, no `allow` serving NTP clients, command port not reachable from the network (`bindcmdaddress`, `cmdallow`), not running as `user root`, and configuration files and `keyfile` permissions. The configuration is read from `/etc/chrony.conf` or `/etc/chrony/chrony.conf` with its `include`, `confdir` and `sourcedir` files
- Add post-quantum key exchange checks: Apache `APA_017` (TLS library of `mod_ssl`) and `APA_018` (`SSLOpenSSLConfCmd Groups` offers an ML-KEM hybrid group), MySQL `MYS_012` (TLS library offering ML-KEM by default), PostgreSQL `PGS_013` (TLS library), ProFTPD `PFT_010` to `PFT_012` (TLS 1.3, TLS library of `mod_tls`, `TLSECDHCurve`), crypto-policies `CRP_002` and `CRP_003` (OpenSSL `Groups` and OpenSSH `KexAlgorithms` back-ends), and Docker `DCK_044` (daemon TLS socket built with Go 1.24+)
- Add a `modes` file to the `--root` fixtures, setting file modes git does not store
- Add systemd-resolved checks `RSV_001` to `RSV_006`: `DNSSEC=yes`, `DNSOverTLS=yes`, LLMNR and Multicast DNS disabled, `FallbackDNS` set so the compiled-in public servers are not used, and no `DNSStubListenerExtra` on a non-loopback address. The configuration is read from `resolved.conf` and its `resolved.conf.d` drop-ins, the checks are skipped when the service is not enabled. `RSV_002` warns on systemd 255 and 256 when `net.ipv4.tcp_fastopen` disables client TCP Fast Open, which their DNS over TLS needs
- Add ProFTPD checks `PFT_001` to `PFT_009`: `TLSEngine on`, `TLSRequired on`, no protocol older than TLS 1.2, no weak cipher in `TLSCipherSuite`, `RootLogin` off, no `<Anonymous>` block, `DefaultRoot` set, `ServerIdent` not showing the version, and configuration files permissions. The configuration is read from `proftpd.conf` and its `Include` files, server settings are checked on the main server and each `<VirtualHost>` with the `<Global>` directives
- Add USBGuard checks `USB_001` to `USB_008`: installed, service enabled at boot, `ImplicitPolicyTarget`, `PresentDevicePolicy` and `PresentControllerPolicy` not allowing devices, no rule allowing every device, IPC access restricted, and configuration and rule files permissions. The rules are read from `RuleFile` and `RuleFolder`

### Changed

- Read the systemd-resolved configuration with a shared systemd configuration parser, also used by journald and coredump

## [0.43.1] - 2026-12-09

### Added

- Add nftables checks `NFT_001` to `NFT_008`: service enabled at boot, default deny `input`, `forward` and `output` chains for IPv4 and IPv6, loopback traffic accepted and spoofed loopback addresses dropped, configuration file permissions, and no other firewall service enabled. The loaded ruleset is read with `nft list ruleset`, the boot configuration and its includes with `--root`

## [0.43.0] - 2026-12-08

### Added

- Add `--root DIR` (env `ROOT`) to audit the filesystem under `DIR` instead of the running host: every file read by the modules is resolved under `DIR`, sysctl values are read from `DIR/proc/sys`, and checks needing the running host (commands such as `sshd -T`, `systemctl`, `docker`, and `adjtimex`) report an error
- Add fixture tests of `--root` in `crates/modules/tests/fixtures/root/`: each fixture tree lists the expected state of its checks in an `expected` file. 81 fixtures cover 1855 checks; the modprobe, kconfig and sysctl ones are generated from the rules with `just gen_root_fixtures`. Symlinks are listed in a per-fixture `symlinks` file and created at test time, not stored in git
- Add Apache checks `APA_001` to `APA_016`: information disclosure, directory listing, security headers, HTTPS redirection, TLS settings, backend certificate verification, and configuration and private key file permissions
- Add HAProxy checks `HAP_001` to `HAP_013`: client side (`bind`) and backend side (`server`) TLS including post-quantum key exchange, statistics page and runtime API exposure, HTTPS headers, and configuration and private key file permissions
- Add MySQL and MariaDB checks `MYS_001` to `MYS_011`: authentication bypass, file access, TLS, password hashing, and option file permissions
- Add PostgreSQL checks `PGS_001` to `PGS_012`: TLS, post-quantum key exchange, password hashing, `pg_hba.conf` authentication methods, connection settings, and file permissions
- Add OpenVPN checks `OVP_001` to `OVP_019`: control and data channel cryptography, certificate verification, post-quantum key exchange, privileges, compression, management interface exposure, and configuration and key file permissions
- Add APT checks `APT_012` to `APT_017` (`Check-Valid-Until`, `Check-Date`, `AllowWeakRepositories`, HTTPS peer and host verification, sources disabling authentication or freshness checks) and `APT_108` to `APT_117` (keyring directories and files permissions and ownership)
- Add Docker checks `DCK_033` to `DCK_043` (TCP socket TLS, mounted Docker socket, unconfined AppArmor and seccomp, published port address, memory, CPU and PIDs limits, host cgroup namespace, user namespace remapping, rootless daemon) and audit rule checks `DCK_104` to `DCK_106` and `DCK_116`
- Add Nginx checks `NGX_010` (configuration file ownership and permissions) and `NGX_011` (TLS private key permissions)
- Add Redis checks `RDS_012` to `RDS_016`: configuration file and TLS private key permissions, protected mode, listening on every interface, authentication
- Add Squid checks `SQD_001` to `SQD_016`: `http_access` rules (open proxy, final `deny all`, `CONNECT` and unsafe ports, cache manager), version and client address leaks, configuration file permissions, and TLS (minimum protocol of listeners and origin connections, certificate verification, weak ciphers, post-quantum key exchange)

### Changed

- Move the linked TLS library detection (`ldd`) from the Redis module to the shared `tls` module
- Removed `Ensure ` from every check titles
- `SYK_041` passes when the kernel has no `kernel.hotplug` key (built without `CONFIG_UEVENT_HELPER`)
- `PDM_003` fails for containers without `--user` (empty user, the image default root) and with user `root`, not only `0`
- Binary lookups in `$PATH` skip files without an execute bit, so checks relying on a missing tool are skipped instead of reporting an error
- Renumber `APT_010` and `APT_011` (unattended-upgrade cleanup of unused dependencies and kernel packages) to `APT_018` and `APT_019`: update any ignore list using the old IDs
- `AUD_001` messages name the process (`` `auditd` pid 1234 ``, `` no `auditd` process ``) instead of a bare pid list
- Nginx checks name the catch-all `server_name _` server `default`, and `NGX_009` reports each server with the reason, like the other post-quantum group checks
- Lower the post-quantum key exchange version requirement of `SSH_201` and `SSC_201` (and the skips of the post-quantum checks) from OpenSSH 10.0 to 9.9, which adds `mlkem768x25519-sha256`
- `CRN_009`, `CRN_013`, `CRN_017`, `CRN_021` and `CRN_025` (`/etc/cron.{hourly,daily,weekly,monthly,yearly}/` files) accept executable files: they fail only on group or world writable files, and pass when the directory is missing
- `DCK_004` and `PDM_004` check that the Docker root directory and the Podman storage are separate mount points, located with `docker info` (`DockerRootDir`) and `podman info` (`GraphRoot`) instead of assuming `/var/lib/docker` and `/var/lib/containers`
- Docker daemon option checks read both the `dockerd` command line and `daemon.json`
- `LDF_001` warns instead of failing on `ENCRYPT_METHOD SHA512` when shadow-utils has no yescrypt support
- `PAM_024` accepts a `deny` between 1 and 5, `PAM_030` checks the `pam_faildelay` delay, and `PAM_003` accepts any control for the `pam_unix` yescrypt rule
- `SYK_015` (`kernel.unprivileged_userns_clone`) is skipped on kernels without the Debian patch, `SYK_029` only runs on Ubuntu kernels 6.6 or later, and `SYK_029` and `SYK_030` are skipped without AppArmor
- Sysctl checks on keys newer than the running kernel (such as `kernel.warn_limit`, 6.2) fail with a message naming the missing kernel feature instead of a read error
- `PAM_024` and `PAM_030` passing messages quote the setting like the failing ones (`` `pam_faillock` rule: `unlock_time=900` ``)
- Build, test and lint the whole workspace in CI, and fail when `docs/rules` is out of date; rules documentation is generated with `cargo xtask gen-docs` (`just docs`)

### Removed

- Removed rule `EXP_001` (CopyFail): the vulnerable kernel range cannot be checked reliably with distribution backports

## [0.42.0] - 2026-12-07

Cleaned OpenSSH server checks, added OpenSSH client checks, and support scanning a user's configuration.

### Added

- Add OpenSSH client checks `SSC_001` to `SSC_005`
- Add `pqc` variant of `SSC_003`
- Add OpenSSH client version detection (`ssh -V`) and a `skip_ssh_before` helper
- Add `pqc` variants of `SSH_040` and `SSC_004`
- Add `--user` flag (`AUDIT_USERS`): OpenSSH client checks `SSC_001` to `SSC_005` audit the effective configuration of users (`~/.ssh/config` and its `Include`, then `/etc/ssh/ssh_config`), resolved by running `ssh -G` as that user, so a weak system default fixed in the user configuration passes; defaults to `$SUDO_USER` under sudo, or the current user when not root
- Add `SSH_059` and `SSC_008`

### Changed

- Lower `SSH_040` and `SSC_004` (`MACs`) severity to Medium, and fix their description: encrypt-and-MAC MACs are accepted, and MACs are unused with AEAD ciphers
- Add the `crypto` tag to `SSH_039` and `SSH_040`
- Add the `openssh-server` tag to sshd checks, client checks use `openssh-client` instead of `client`
- Allow post-quantum `ssh-mldsa44-ed25519` host keys (and certificates) in `SSC_002`
- Add `pqc` variant of `SSC_002`, pinning the client `HostKeyAlgorithms` to post-quantum ML-DSA-44 + Ed25519 only (`--variant pqc`), skipped before OpenSSH 10.6

### Fixed

- Fix sshd options unsupported by the build (Kerberos, GSSAPI, `UsePAM`, `PrintLastLog`) failing without a message when absent from `sshd -T` (Alpine), they now warn, other absent options fail with a message (`SSH_037`)
- Fix `SSH_054` and `SSH_056` rejecting RHEL private host keys in the `ssh_keys` group (the earlier entry was not implemented)
- Fix `SSH_055` failing on public host keys stricter than `0644`

## [0.41.0] - 2026-12-04

### Added

- Add `--output` support for every format, including the human readable text report (written without colors)
- Add check variants: mutually exclusive alternatives sharing one ID, the first registered being the default, selected with `--variant` (env `VARIANT`, no value lists them)
- Add `pqc` variant of `SSH_038`, pinning `KexAlgorithms` to post-quantum algorithms only (`--variant pqc`)
- Add `SYT_010` check to ensure the system clock is synchronized with NTP, using the kernel `adjtimex` state so it works with any NTP client

### Changed

- Add disk encryption results on check
- Replace `--json` and `--html` with `--format text|json|html` (env `FORMAT`), default `text`

### Fixed

- Fix apt boolean checks rejecting values apt accepts (`yes`/`no`, `on`/`off`, `with`/`without`, `enable`/`disable`, any case)
- Fix `APT_103` and `APT_107` tagged `cron` instead of `apt`
- Fix `USR_101`, `USR_103`, `GRP_103` and `GRP_105` failing on stricter modes
- Fix shadow file checks (`USR_100`..`USR_103`, `GRP_102`..`GRP_105`) to expect the distro family default: Debian `root:shadow` `0640`, RHEL `root:root` `0000`, others `root:root` `0600`
- Fix `GRP_102`..`GRP_105` titles promising `root:root` on Debian
- Fix `GRP_006` and `DCK_031` warning when the group does not exist, a missing group is empty and passes
- Fix `GRB_001` only reading `/boot/grub/grub.cfg`, now also reads `/boot/grub2/grub.cfg` and accepts a `GRUB2_PASSWORD` in `user.cfg` (RHEL `grub2-setpassword`)
- Fix `SYT_001` reboot detection being Debian-only, now also asks `needs-restarting -r` (or `dnf needs-restarting -r`) on RHEL and Fedora
- Fix `AUD_010` never passing, `auditd.conf` is now parsed as `key = value` (spaces optional) and values are compared case-insensitively like auditd
- Fix `CRN_001` and `CRN_002` only looking for `cron.service`, now also `crond.service` (cronie, RHEL)
- Fix systemd unit file lookup returning an empty path for a unit that does not exist, the unit checks warned `No such file or directory` instead of `service file not found`
- Fix `SSH_054` and `SSH_056` rejecting RHEL private host keys in the `ssh_keys` group, now `root:ssh_keys` with `0640` or stricter is accepted
- Skip apt checks when apt is not installed (no `apt-config` binary or no `/etc/apt`)
- Skip `CRN_200` and `CRN_201` when there is no `anacron.service`, ex: cronie-anacron starts anacron from `/etc/cron.hourly/0anacron`

## [0.40.1] - 2026-11-15

### Added

- Add per-host checks and failed-by-severity statistics to the HTML host list

### Changed

- Update source organization, place crates inside `crates/` dir
- Update JSON output to OCSF schema 1.9.0, with finding `type_name` and affected `resources`
- Move audit details out of the OCSF metadata object and use `metadata.reporter` for the hostname

## [0.40.0] - 2026-11-15

### Added

- Add HTML report generator written in Rust, with `--html` to output it directly
- Add `--convert` to combine OCSF JSON reports from multiple hosts into one HTML report
- Add audit `hostname`, `start_time`, `end_time`, `elapsed`, and `username` to report metadata and the HTML report

### Removed

- Remove the Python HTML report generator

## [0.39.0] - 2026-11-15

### Added

- Add AppArmor profile
- Add OpenSSH version detection and version based `skip_when` helpers for sshd checks
- Add pam checks `PAM_003` to `PAM_005`
- Add sudo checks `SUD_017` and `SUD_018`

### Changed

- Update source to split into crates

### Fixed

- Fix pam module bugs
- Fix pam rules

## [0.38.0] - 2026-10-28

### Added

- Add tag intersection to `--tags` and `--tags-exclude`, `+` joins the tags of a group
- Add an extended guide to `raudit --help`
- Add sudo checks `SUD_012`, `SUD_204`, and `SUD_205`
- Add kconfig checks `KNC_206` and `KNC_364`
- Add kernel checks `KNP_200` and `KNP_228`
- Add cron checks `CRN_027` and `CRN_028`
- Add anacron checks `CRN_200` and `CRN_201`

### Changed

- Update IDs for some sudo file-system checks
- Update the human readable output to highlight commands and files
- Add helper function to kconfig for fixes
- Update all kconfig checks descriptions
- Update all kconfig checks IDs

### Fixed

- Ignore some kconfig checks based on arch or kernel version instead of a warning or fail

## [0.37.0] - 2026-10-24

### Added

- Add `check::State` for host state collected as dependency that keeps the reason of its failure to add to warnings in checks

### Changed

- Update init error messages to be more accurate

## [0.36.1] - 2026-10-22

### Added

- Add sysctl checks `SYS_106` to `SYS_217`

### Changed

- Update ID, description, and severity of some existing sysctl rules

### Fixed

- Fix error in sysctl rules where some max values did not have min, add range

## [0.36.0] - 2026-10-21

### Added

- Add modprobe checks `KMD_001` to `KMD_004` for `/etc/modprobe.d` directory and files ownership and permissions
- Add warning on modprobe rules when a module is compiled in the kernel, and thus cannot be blacklisted or disabled
- Add kernel build config fallback sources `/boot/config-$(uname -r)` and `/proc/config.gz`

### Changed

- Update all the rules of modprobe, don't use a macro to generate them so they have consistent IDs
- Small refactor, removed `pub` from struct in modules

### Fixed

- Fix modprobe module, complete refactor, now work the way modprobe parses the config files, including glob pattern (?/*)
- Fix the kernel boot params `/proc/cmdline` parser

## [0.35.3] - 2026-10-20

### Added

- Add `base` helpers form permission checks with `_or_stricter` suffix to allow for stricter permissions

### Fixed

- Fixed permission checks on some rules

## [0.35.2] - 2026-10-19

### Added

- Add release CI support for musl
- Add release CI support for ARM

### Changed

- Update CI to pin actions version with commit hash

## [0.35.1] - 2026-10-19

### Added

- Add user checks `USR_017` and `USR_018`
- Add login_defs checks `LDF_013`

### Changed

- Changed the format for the human readable output
- Change `SHL_001` timeout script
- Optimized the release build for size

### Fixed

- Fixed a bug where mount file was missing character escaping
- Fixed a parsing error on hosts file

## [0.35.0] - 2026-10-14

### Added

- Add Systemd check `systemd_unit_active`
- Add Secure Boot module
- Add Secure Boot check `SCB_001`
- Add LUKS check `MNT_100`
- Add descriptions to kernel params checks

### Changed

- Updated severity level of some checks
- Skip systemd checks when not used

### Fixed

- Fixed apt checks for boolean values
- Fixed status on some checks with valid defaults instead of error

## [0.34.0] - 2026-10-10

### Added

- Add SSH checks `SSH_054` to `SSH_056`
- Add user checks `USR_012` to `USR_016`
- Add system checks `SYT_002` to `SYT_009`
- Add audit checks `AUD_101` to `AUD_108`
- Add skip condition for `EXP_001`

### Fixed

- Fixed end-to-end tests
- Fixed checks `APT_100` to `APT_103`
- Fixed duplicate check ID `KNP_063`

## [0.33.0] - 2026-09-17

- Add checks `CNT_032` and `CNT_507`
- Add or improve checks descriptions
- Add KSPP tags
- Update some severity levels
- Remove duplicate checks

## [0.32.3] - 2026-05-08

- Update Docker checks to verify from `docker info` directly
- Fix check for socket files permissions and owner not working
- Internal refactoring, update checks

## [0.32.2] - 2026-05-06

- Add rules `HST_003` to `HST_007`
- Add rule `EXP_001`
- Add exploit mitigation rules
- Add descriptions to rules
- Update some rules levels
- Add UID/GID resolution helper function
- Internal refactoring, update project layout

## [0.32.1] - 2026-05-01

- Add `--no-skip` CLI flag to disable automatic check skipping

[0.45.0]: https://github.com/deoktr/raudit/releases/tag/v0.45.0
[0.44.1]: https://github.com/deoktr/raudit/releases/tag/v0.44.1
[0.44.0]: https://github.com/deoktr/raudit/releases/tag/v0.44.0
[0.43.2]: https://github.com/deoktr/raudit/releases/tag/v0.43.2
[0.43.1]: https://github.com/deoktr/raudit/releases/tag/v0.43.1
[0.43.0]: https://github.com/deoktr/raudit/releases/tag/v0.43.0
[0.42.0]: https://github.com/deoktr/raudit/releases/tag/v0.42.0
[0.41.0]: https://github.com/deoktr/raudit/releases/tag/v0.41.0
[0.40.1]: https://github.com/deoktr/raudit/releases/tag/v0.40.1
[0.40.0]: https://github.com/deoktr/raudit/releases/tag/v0.40.0
[0.39.0]: https://github.com/deoktr/raudit/releases/tag/v0.39.0
[0.38.0]: https://github.com/deoktr/raudit/releases/tag/v0.38.0
[0.37.0]: https://github.com/deoktr/raudit/releases/tag/v0.37.0
[0.36.1]: https://github.com/deoktr/raudit/releases/tag/v0.36.1
[0.36.0]: https://github.com/deoktr/raudit/releases/tag/v0.36.0
[0.35.3]: https://github.com/deoktr/raudit/releases/tag/v0.35.3
[0.35.2]: https://github.com/deoktr/raudit/releases/tag/v0.35.2
[0.35.1]: https://github.com/deoktr/raudit/releases/tag/v0.35.1
[0.35.0]: https://github.com/deoktr/raudit/releases/tag/v0.35.0
[0.34.0]: https://github.com/deoktr/raudit/releases/tag/v0.34.0
[0.33.0]: https://github.com/deoktr/raudit/releases/tag/v0.33.0
[0.32.3]: https://github.com/deoktr/raudit/releases/tag/v0.32.3
[0.32.2]: https://github.com/deoktr/raudit/releases/tag/v0.32.2
[0.32.1]: https://github.com/deoktr/raudit/releases/tag/v0.32.1
