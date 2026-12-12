# CIS coverage gaps

Checks recommended by the CIS Linux benchmarks (Ubuntu 24.04, Debian 12,
RHEL/AlmaLinux 9 and 10 — the distros the e2e VMs run) that rAudit does not
implement yet, or only implements partially. The list was built by comparing the
full rule catalogue (`cargo xtask gen-docs`, 2430 rules) to every recommendation
of the benchmarks, chapter by chapter.

Already covered and not repeated here: kernel module blacklisting (filesystems,
network protocols, USB storage, Bluetooth, wireless), all CIS sysctl keys,
`/tmp` `/var` `/var/tmp` `/var/log` `/var/log/audit` `/home` `/dev/shm`
partitions and their options, GRUB password, ASLR, ptrace scope, systemd
coredump, `fs.suid_dumpable`, SELinux mode, policy, unconfined services and
packages, AppArmor enabled (runtime, so the bootloader parameters are implied),
installed and its profile modes, the GDM and GNOME dconf settings, `/tmp`
mounted (includes `tmp.mount`), journald forwarding (JRN_003), PAM includes
(`common-*`, `system-auth` are followed), the listed server services (xinetd
included), chrony, time synchronization running (SYT_010, any NTP client), cron
file permissions, nftables policies and single firewall, most sshd options,
sudo, `login.defs` ageing, faillock, pwhistory, `/etc/passwd` `/etc/shadow`
`/etc/group` `/etc/gshadow` permissions, UID/GID duplicates and the audit log
permissions.

Each entry gives the CIS chapter, what is missing, and the module it fits in.
`Partial` marks a check that exists but is weaker than the benchmark.

## 1. Initial setup

### Filesystem

- [ ] Removable media partitions have `nodev`, `nosuid`, `noexec` (L1, manual in
      CIS, can be checked from `/etc/fstab` entries on `/media`, `/mnt`) —
      `mount`

### Bootloader

- [ ] `/boot/efi` FAT mount options `fmask=0077` (the `grub.cfg`, `grubenv`,
      `user.cfg` permissions are covered by GRB_002 and GRB_003) — `mount`

### Additional process hardening

- [ ] `prelink` is not installed — new `packages` check
- [ ] Automatic error reporting is disabled (`apport` on Ubuntu: service
      disabled and `enabled=0` in `/etc/default/apport`) — `services`

### Command line warning banners

- [ ] `/etc/issue`, `/etc/issue.net` are configured (non empty, approved text)

## 2. Services

### Server services

- [ ] `autofs` is not enabled — `services`
- [ ] `rsync` daemon (`rsync.service` / `rsyncd`) is not enabled — `services`
- [ ] Web proxy (`squid`) is not enabled — `services`
- [ ] Web server (`apache2`, `httpd`, `nginx`) is not enabled — `services`
- [ ] `xinetd` is not enabled — `services`
- [ ] X Window server packages are not installed (`xserver-common`,
      `xorg-x11-server-common`; server L2) — `services` / `packages`
- [ ] Mail transfer agent is configured for local-only mode (postfix
      `inet_interfaces = loopback-only`, nothing listening on 25/465/587 except
      loopback) — new `postfix` / `mta` module
- [ ] Only approved services are listening on a network interface (list of
      listening sockets, warning for manual review) — new `listening` check

### Client services

- [ ] NIS client (`nis`, `ypbind`) is not installed — `services` / `packages`
- [ ] rsh client (`rsh-client`, `rsh`) is not installed
- [ ] talk client (`talk`) is not installed
- [ ] telnet client (`telnet`, `inetutils-telnet`) is not installed
- [ ] LDAP client (`ldap-utils`, `openldap-clients`) is not installed
- [ ] FTP client (`ftp`, `tnftp`) is not installed

These need a package query module (dpkg status / rpmdb, both readable with
`--root`).

### Time synchronization

- [ ] A single time synchronization daemon is in use (chrony xor
      systemd-timesyncd) — `chrony` / new `timesyncd`
- [ ] systemd-timesyncd is configured with an authorized server (`NTP=` /
      `FallbackNTP=` in `timesyncd.conf{,.d}`) — new `timesyncd`

### Job schedulers

- [ ] cron daemon is enabled and active — `cron`
- [ ] `/etc/cron.allow` exists, owned by root, mode 0640 or stricter;
      `/etc/cron.deny` absent or same restrictions — `cron`
- [ ] `/etc/at.allow` exists, owned by `root:root` or `root:daemon`, mode 0640
      or stricter; `/etc/at.deny` absent or same restrictions — `cron`

## 3. Network

- [ ] IPv6 status is identified (manual in CIS; KNP_028 and `disable_ipv6`
      already cover the disable path, nothing to add unless a warning is wanted)
- [ ] Wireless interfaces are disabled (no interface under
      `/sys/class/net/*/wireless`, or their driver modules blacklisted; the
      `cfg80211` check only covers the stack module) — `modprobe` / new
      `network` check
- [ ] Bluetooth packages are not installed (`bluez`, server L1) — SVC_015 only
      checks the service

## 4. Host based firewall

- [ ] Partial: a single firewall utility is in use — NFT_008 detects firewalld,
      ufw and iptables next to nftables, but is skipped when nftables is not
      installed (ufw + firewalld, ufw + iptables are not detected)
- [ ] nftables: a table exists, base chains exist for `input`, `forward`,
      `output` hooks — `nftables` (NFT_002–004 test the policies, verify they
      fail when no base chain exists)
- [ ] nftables: established/related connections are accepted, outbound
      configured — `nftables`
- [ ] nftables rules are permanent (`/etc/nftables.conf` or
      `/etc/sysconfig/nftables.conf` includes the rule set loaded by the unit) —
      `nftables`
- [ ] ufw (Ubuntu default): installed, `iptables-persistent` absent, service
      enabled, `ENABLED=yes`, default deny incoming/outgoing/routed, loopback
      configured, rules exist for all open ports — new `ufw` module
- [ ] firewalld (RHEL default): installed, service enabled, default zone set,
      network interfaces assigned to a zone, unnecessary services and ports
      removed — new `firewalld` module
- [ ] iptables/ip6tables: default deny policy, loopback configured, rules saved
      — new `iptables` module (lowest priority, CIS treats it as legacy)

## 5. Access control

### SSH server

- [ ] sshd does not override the system-wide crypto policy (RHEL: no
      `CRYPTO_POLICY=` in `/etc/sysconfig/sshd`) — `openssh_server` /
      `crypto_policies`
- [ ] Partial: SSH_030 requires `ClientAliveInterval <= 15`, CIS only requires a
      value > 0 with `ClientAliveCountMax` > 0; fine as stricter, note only

### Privilege escalation

- [ ] sudo is installed (CIS 5.2.1) — `sudo`
- [ ] Partial: PAM_015 checks `pam_wheel use_uid` on `su`; CIS requires
      `group=<name>` pointing to an **empty** group so `su` is denied to
      everybody — `pam` / `group`

### PAM

- [ ] `libpam-pwquality` / `libpwquality` is installed — `pam`
- [ ] PAM packages are the latest version (manual) — skip
- [ ] pwquality `difok >= 2` — `pam`
- [ ] pwquality complexity: `minclass >= 3` or the `*credit` options — `pam`
- [ ] pwquality `maxrepeat` between 1 and 3 — `pam`
- [ ] pwquality `maxsequence` between 1 and 3 — `pam`
- [ ] pwquality `dictcheck` is not 0 — `pam`
- [ ] pwquality `enforce_for_root` is set — `pam`
- [ ] pwquality settings are not overridden on the module line with weaker
      values (CIS 5.3.3.2.x "not overridden" audits) — `pam`
- [ ] faillock `even_deny_root` or `root_unlock_time >= 60` — `pam`
- [ ] pwhistory `enforce_for_root` and `use_authtok` — `pam`
- [ ] pam_unix does not have `remember=` (history moved to pwhistory) and uses
      `use_authtok` on the password stack — `pam`
- [ ] pam_unix `nullok` absent from the **password** lines too (PAM_004 covers
      `auth` only) — `pam`

### User accounts and environment

- [ ] root account access is controlled: root password set **or** locked
      (USR_016 requires disabled, stricter; note only)
- [ ] root `PATH` integrity: no empty entry, no `.`, no trailing `:`, every
      directory owned by root and not group/world writable — new check
- [ ] root user umask is 0027 or stricter (`/root/.bash_profile`,
      `/root/.bashrc`) — `shell`
- [ ] Default user umask 027 or stricter in `/etc/profile`, `/etc/profile.d/*`,
      `/etc/bash.bashrc`, `/etc/login.defs`, `pam_umask` (LDF_008 checks
      `login.defs` only) — `shell`
- [ ] Partial: SHL_001 only accepts the exact `TMOUT=…\nreadonly TMOUT\nexport
      TMOUT` layout; CIS requires `TMOUT <= 900` and accepts `readonly
      TMOUT=900 ; export TMOUT` forms and `/etc/bash.bashrc` — `shell`
- [ ] Accounts without a valid login shell are locked (`passwd -S` = `L`) —
      `user`
- [ ] All groups in `/etc/passwd` exist in `/etc/group` — `user` / `group`

## 6. Logging and auditing

### journald

- [ ] Partial: JRN_003 passes when `systemd-journal-upload` is enabled, but does
      not check that `URL=` is set in `journal-upload.conf` — `journald`
- [ ] journald `ForwardToSyslog=no` when journald is the only logger (JRN_003
      checks one or the other) — `journald`
- [ ] journald log rotation is configured (`SystemMaxUse`, `SystemKeepFree`,
      `RuntimeMaxUse`, `MaxFileSec`) — `journald`
- [ ] journald service is enabled and active — `journald`
- [ ] Only one logging system is in use (rsyslog xor journald-only) — `rsyslog`
      / `journald`

### rsyslog

- [ ] rsyslog is installed — `rsyslog`
- [ ] rsyslog logging rules are configured (`auth,authpriv.*`, `*.emerg`,
      `mail.*`, `cron.*` … destinations exist) — `rsyslog`

### Log files

- [ ] Partial: LOG_001 checks the modes (with the `wtmp`/`btmp`/`lastlog`
      exceptions) but not the owner and group of the CIS per-file table
      (`root`/`syslog` owners, `adm`/`utmp`/`systemd-journal` groups) —
      `logfiles`

### auditd configuration

- [ ] `auditd` and `audispd-plugins` packages are installed — `audit`
- [ ] `max_log_file` is configured (site value, warn when default) — `audit`
- [ ] Partial: AUD_010 requires `disk_full_action = HALT`; CIS also accepts
      `single` (`disk_error_action` is AUD_015) — `audit`

### audit rules

None of the CIS audit rules are checked (only AUD_100 immutable and SUD_900).
They should be read from `/etc/audit/rules.d/*.rules` (works with `--root`) and,
on a live host, from `auditctl -l` (running config). Both `b64` and `b32` arches
must be present.

- [ ] Changes to `/etc/sudoers` and `/etc/sudoers.d` are collected (`-w … -p
      wa`)
- [ ] Actions as another user are logged (`execve` with `euid!=uid`,
      `-C euid!=uid`)
- [ ] Events that modify date and time (`adjtimex`, `settimeofday`,
      `clock_settime`, `-w /etc/localtime`)
- [ ] Events that modify the network environment (`sethostname`,
      `setdomainname`, `/etc/issue*`, `/etc/hosts`, `/etc/hostname`,
      `/etc/network/`, `/etc/netplan/`, `/etc/NetworkManager/`,
      `/etc/sysconfig/network*`)
- [ ] Use of privileged commands (one `-a always,exit -F path=<suid binary>` per
      SUID/SGID file on each partition, can reuse the BIN_001 scan)
- [ ] Unsuccessful file access attempts (`creat`, `open`, `openat`, `truncate`,
      `ftruncate` with `-F exit=-EACCES` / `-EPERM`)
- [ ] Events that modify user/group information (`/etc/group`, `/etc/passwd`,
      `/etc/gshadow`, `/etc/shadow`, `/etc/security/opasswd`,
      `/etc/nsswitch.conf`, `/etc/pam.conf`, `/etc/pam.d`)
- [ ] DAC permission modification events (`chmod`, `fchmod`, `fchmodat`,
      `chown`, `fchown`, `lchown`, `fchownat`, `setxattr` family)
- [ ] Successful file system mounts (`mount`)
- [ ] Session initiation information (`/var/run/utmp`, `/var/log/wtmp`,
      `/var/log/btmp`)
- [ ] Login and logout events (`/var/log/lastlog`, `/var/run/faillock`)
- [ ] File deletion events by users (`unlink`, `unlinkat`, `rename`, `renameat`)
- [ ] Events that modify the MAC policy (`/etc/apparmor/`, `/etc/apparmor.d/`,
      `/etc/selinux/`, `/usr/share/selinux/`)
- [ ] `chcon` use is recorded
- [ ] `setfacl` use is recorded
- [ ] `chacl` use is recorded
- [ ] `usermod` use is recorded
- [ ] Kernel module loading/unloading (`init_module`, `finit_module`,
      `delete_module`, `create_module`, `query_module`, `kmod` path)
- [ ] The running and on-disk configuration are the same (`augenrules
      --check`, host only)

### audit file access

- [ ] Partial: AUD_101–104 check `auditd.conf` and `audit.rules`; CIS covers
      every file under `/etc/audit/` (`*.conf`, `rules.d/*.rules`) at 640 or
      stricter, owned by root — `audit`
- [ ] Audit log files group owner is `root` or the `log_group` from
      `auditd.conf` — `audit`
- [ ] Audit tools (`auditctl`, `aureport`, `ausearch`, `autrace`, `auditd`,
      `augenrules`) are mode 0755 or stricter and owned by `root:root` — `audit`

### Integrity checking (AIDE)

- [ ] AIDE is installed (`aide`, `aide-common`) — new `aide` module
- [ ] AIDE database is initialized (`/var/lib/aide/aide.db*`)
- [ ] Filesystem integrity is regularly checked (`dailyaidecheck.timer`,
      `aidecheck.timer` or a cron entry running `aide --check`)
- [ ] Cryptographic mechanisms protect the integrity of audit tools (AIDE rules
      with `p+i+n+u+g+s+b+acl+xattrs+sha512` on the audit binaries)

## 7. System maintenance

### System file permissions

- [ ] World writable files and directories are secured: no world-writable file
      outside `/proc`, `/sys`, `/run`, and every world-writable directory has
      the sticky bit — new `files` module (expensive full scan, tag `paranoid`
      or run on local filesystems only)
- [ ] No unowned or ungrouped files or directories exist — new `files` module
      (same scan)
- [ ] Partial: BIN_001 covers SUID/SGID review against an allowlist (CIS: manual
      review); nothing to add

### Local user and group settings

- [ ] Local interactive user dot files access is configured: no `.forward`, no
      `.netrc` (or mode 0600), `.bash_history` 0600 or stricter, dot files not
      group or world writable, owned by the user — `user` (USR_012 covers
      `.rhosts`/`.shosts` only)
- [ ] Partial: USR_014 requires home directories 0750 or stricter; matches CIS.
      USR_013 owner check matches.

## Out of scope or manual

Manual recommendations without a scriptable pass/fail, left out on purpose:

- Bootloader and package manager "ensure updates, patches and security software
  are installed" (beyond the pending-updates warning above)
- "Ensure IPv6 status is identified", "Ensure the PAM packages are the latest
  version", "Ensure the audit configuration is loaded" (manual, host only)
- Firewall "ensure rules exist for all open ports" beyond a warning that lists
  them
- Site-specific values: `max_log_file` size, `AllowUsers`/`AllowGroups` names,
  banner text wording
