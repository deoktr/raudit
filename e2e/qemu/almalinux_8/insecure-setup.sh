#!/bin/bash
# rAudit "insecure" e2e profile for AlmaLinux (RHEL rebuild), shared by every
# supported major release (8, 9 and 10). Derives from the Debian profile, with
# the RHEL equivalents: dnf, cronie, SELinux, `nobody` instead of `nogroup`.
set -euo pipefail

dnf install -y --setopt=install_weak_deps=False \
    openssh-server \
    sudo \
    cronie
# packages of the chrony, logging, DNS, ProFTPD and USBGuard block at the
# end of the script, installed before the package manager is reconfigured
if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        chrony rsyslog systemd-coredump systemd-resolved usbguard \
        proftpd-core
else
    dnf install -y rsyslog systemd-udev usbguard
    dnf install -y systemd-resolved || true
    dnf install -y epel-release dnf-plugins-core
    dnf config-manager --set-enabled crb 2>/dev/null ||
        dnf config-manager --set-enabled powertools || true
    dnf install -y proftpd || true
fi

# no `nogroup` on RHEL, the overflow group is `nobody`
NOGROUP=nobody

# SELinux off (permissive), the counterpart of the unconfined Debian profile
sed -i -E 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config
setenforce 0 || true

cat >/etc/sysctl.d/99-insecure.conf <<'SYSCTL_EOF'
kernel.randomize_va_space = 0
kernel.dmesg_restrict = 0
kernel.yama.ptrace_scope = 0
kernel.warn_limit = 10000
vm.unprivileged_userfaultfd = 1
vm.mmap_rnd_bits = 28
vm.mmap_rnd_compat_bits = 8
vm.mmap_min_addr = 0
vm.max_map_count = 65530
dev.tty.legacy_tiocsti = 1
fs.suid_dumpable = 2
user.max_user_namespaces = 2147483647
net.ipv4.ip_forward = 1
net.ipv4.conf.all.forwarding = 1
net.ipv4.conf.default.forwarding = 1
net.ipv4.conf.all.accept_source_route = 1
net.ipv4.conf.default.accept_source_route = 1
net.ipv4.conf.all.accept_local = 1
net.ipv4.conf.all.route_localnet = 1
net.ipv4.icmp_echo_ignore_broadcasts = 0
net.ipv4.icmp_ignore_bogus_error_responses = 0
net.ipv4.tcp_syncookies = 0
net.ipv4.tcp_synack_retries = 10
net.ipv6.conf.all.forwarding = 1
net.ipv6.conf.default.forwarding = 1
net.ipv6.conf.all.accept_source_route = 1
net.ipv6.conf.default.accept_source_route = 1
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.conf.default.accept_redirects = 1
net.ipv4.conf.all.secure_redirects = 1
net.ipv4.conf.default.secure_redirects = 1
net.ipv4.conf.all.send_redirects = 1
net.ipv4.conf.default.send_redirects = 1
SYSCTL_EOF

cat >/etc/sysctl.d/99-protect-links.conf <<'SYSCTL_EOF'
fs.protected_hardlinks = 0
fs.protected_regular = 0
fs.protected_symlinks = 0
fs.protected_fifos = 0
SYSCTL_EOF
# -e: keys missing from the running kernel (EL8 runs 4.18) must not abort the
# setup
sysctl -e --system >/dev/null

# the stock RHEL login.defs only carries part of these keys: replace or append
login_defs_set() {
    if grep -qE "^$1[[:space:]]" /etc/login.defs; then
        sed -i -E "s/^$1[[:space:]].*/$1\t$2/" /etc/login.defs
    else
        printf '%s\t%s\n' "$1" "$2" >>/etc/login.defs
    fi
}
login_defs_set UMASK 000
login_defs_set HOME_MODE 0777
login_defs_set PASS_WARN_AGE 0
login_defs_set LOGIN_RETRIES 99
login_defs_set LOGIN_TIMEOUT 999
login_defs_set SYSLOG_SU_ENAB no
login_defs_set SYSLOG_SG_ENAB no
login_defs_set FAILLOG_ENAB no
login_defs_set LOG_OK_LOGINS no
cat >/etc/profile.d/umask.sh <<'UMASK_EOF'
umask 000
UMASK_EOF

# the dnf counterpart of the insecure apt configuration
dnf_set() {
    if grep -q "^$1=" /etc/dnf/dnf.conf; then
        sed -i "s/^$1=.*/$1=$2/" /etc/dnf/dnf.conf
    else
        sed -i "/^\[main\]/a $1=$2" /etc/dnf/dnf.conf
    fi
}
dnf_set gpgcheck 0
dnf_set localpkg_gpgcheck 0
dnf_set repo_gpgcheck 0
dnf_set sslverify 0
dnf_set install_weak_deps True
dnf_set clean_requirements_on_remove False
sed -i -E 's/^gpgcheck=.*/gpgcheck=0/' /etc/yum.repos.d/*.repo

# OpenSSH client (SSC_*): legacy algorithms re-enabled system-wide, host names
# kept in clear in known_hosts
mkdir -p /etc/ssh/ssh_config.d
cat >/etc/ssh/ssh_config.d/00-insecure.conf <<'SSH_CLIENT_EOF'
Host *
    HashKnownHosts no
    HostKeyAlgorithms +ssh-rsa
    KexAlgorithms +diffie-hellman-group14-sha1
    MACs +hmac-sha1
    Ciphers +aes128-cbc
SSH_CLIENT_EOF
chmod 0644 /etc/ssh/ssh_config.d/00-insecure.conf
if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/ssh_config\.d/' /etc/ssh/ssh_config; then
    ssh_merged=$(cat /etc/ssh/ssh_config.d/00-insecure.conf /etc/ssh/ssh_config)
    printf '%s\n' "${ssh_merged}" >/etc/ssh/ssh_config
    rm -f /etc/ssh/ssh_config.d/00-insecure.conf
fi
ssh -G localhost >/dev/null

mkdir -p /etc/ssh/sshd_config.d
cat >/etc/ssh/sshd_config.d/00-insecure.conf <<'SSH_EOF'
FingerprintHash md5
SyslogFacility LOCAL0
LogLevel QUIET
LoginGraceTime 600
PermitRootLogin yes
StrictModes no
MaxAuthTries 20
MaxSessions 50
MaxStartups 100:30:200
HostbasedAuthentication yes
IgnoreRhosts no
PubkeyAuthentication yes
PasswordAuthentication yes
PermitEmptyPasswords yes
KbdInteractiveAuthentication yes
KerberosAuthentication yes
KerberosTicketCleanup no
GSSAPIAuthentication yes
GSSAPICleanupCredentials no
UsePAM no
AllowAgentForwarding yes
AllowTcpForwarding yes
GatewayPorts yes
PermitTunnel yes
X11Forwarding yes
X11UseLocalhost no
PrintMotd yes
PrintLastLog no
PermitUserEnvironment yes
Compression yes
UseDNS yes
ClientAliveInterval 30
ClientAliveCountMax 9
SSH_EOF
# EL8 ships openssh 8.0, `Include` only exists since 8.2: put the drop-in at the
# top of sshd_config instead (the first value of a keyword wins)
if ! grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    sshd_merged=$(cat /etc/ssh/sshd_config.d/00-insecure.conf /etc/ssh/sshd_config)
    printf '%s\n' "${sshd_merged}" >/etc/ssh/sshd_config
    rm -f /etc/ssh/sshd_config.d/00-insecure.conf
fi
sshd -t
systemctl enable --now sshd
systemctl restart sshd
systemctl is-active --quiet sshd

sed -i -E 's/^Defaults[[:space:]]+(use_pty|env_reset|mail_badpass)[[:space:]]*$/#insecure &/' /etc/sudoers
cat >/etc/sudoers.d/99-insecure <<'SUDO_EOF'
Defaults !authenticate
Defaults umask_override
Defaults umask=0000
Defaults timestamp_timeout=60
Defaults passwd_timeout=60
SUDO_EOF
chown root:"${NOGROUP}" /etc/sudoers.d/99-insecure
chmod 0400 /etc/sudoers.d/99-insecure
visudo -cf /etc/sudoers >/dev/null

rm -f /etc/modprobe.d/disable-algif_aead.conf /etc/modprobe.d/blacklist-ath_pci.conf

sed -i -E '\#[[:space:]]/boot(/efi)?[[:space:]]#d' /etc/fstab
for m in /boot/efi /boot; do
    if mountpoint -q "${m}"; then
        umount "${m}"
    fi
done
mount -o remount,dev,suid,exec /proc
mount -o remount,dev,suid,exec /dev
mount -o remount,dev,suid,exec /dev/shm

useradd --non-unique --uid 0 --gid 0 --no-create-home --shell /usr/sbin/nologin root2
useradd --no-create-home --shell /usr/sbin/nologin nopass
useradd --no-create-home --uid 1500 --shell /bin/bash ghost
useradd --create-home --uid 1501 --shell /bin/bash expired
useradd --create-home --uid 1502 --shell /bin/bash weakhash
passwd --delete nopass
usermod --expiredate 2020-01-01 expired
usermod --password '$6$insecuretest$HFEDZNjcAXdDA2Q2YQFWyY5Ol0fCb4q9otDVXCHLyWUyyoqLbTWb1BGUjLuE0MFkfcNGRLuxy1yWMFxlq5PFr1' weakhash
usermod --password '$6$7c789be6c382bc33$.K0YIkbMy56EsNFDRhC0USQsQqsNIu0GD64o21aYOfyiQMk5LEi/.OUNDc0p0IJYeocus3NhpdaKxkANbnzj81' root
# the `games` account and group are not on every EL release
if ! id games >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin games
fi
if ! getent group games >/dev/null; then
    groupadd --system games
fi
usermod --shell /bin/bash games
groupadd --non-unique --gid 0 root2
# no `shadow` group on RHEL (the shadow files are root-only), the closest
# privileged group a regular user can be wrongly added to is `wheel`
gpasswd -a test wheel

chown root:root /home/test
chmod 0777 /home/test
printf '+ +\n' >/home/test/.rhosts
printf '+ +\n' >/home/test/.shosts
install -m 0666 -o test -g test /dev/null /home/test/world-writable

cat >/etc/systemd/system/insecure.service <<'SYSD_EOF'
[Unit]
Description=World writable unit file

[Service]
Type=oneshot
ExecStart=/bin/true
SYSD_EOF
chown nobody:"${NOGROUP}" /etc/systemd/system/insecure.service
chmod 0666 /etc/systemd/system/insecure.service

printf 'kernel-core\n' >/var/run/reboot-required.pkgs
printf '*** System restart required ***\n' >/var/run/reboot-required

sed -i '/^127\.0\.0\.1[[:space:]]\+localhost/d' /etc/hosts
sed -i 's/^ghost:x:/ghost::/' /etc/passwd
printf 'test:x:1000:1000::/home/test:/bin/bash\n' >>/etc/passwd
sed -i 's#^games:x:#games:$6$insecuretest$HFEDZNjcAXdDA2Q2YQFWyY5Ol0fCb4q9otDVXCHLyWUyyoqLbTWb1BGUjLuE0MFkfcNGRLuxy1yWMFxlq5PFr1:#' /etc/group
# a usable group password in gshadow too (GRP_001)
sed -i 's#^games:[^:]*:#games:$6$insecuretest$HFEDZNjcAXdDA2Q2YQFWyY5Ol0fCb4q9otDVXCHLyWUyyoqLbTWb1BGUjLuE0MFkfcNGRLuxy1yWMFxlq5PFr1:#' /etc/gshadow
printf 'games:x:60001:\n' >>/etc/group
printf 'tty1\nttyS0\nconsole\n' >/etc/securetty
install -m 0666 -o nobody -g "${NOGROUP}" /dev/null /etc/shadow-
install -m 0666 -o nobody -g "${NOGROUP}" /dev/null /etc/gshadow-
install -m 0666 -o nobody -g "${NOGROUP}" /dev/null /etc/security/opasswd

# cronie ships no cron.yearly
install -d -m 0755 /etc/cron.yearly
chmod 0777 /etc/cron.d /etc/cron.hourly /etc/cron.daily
chmod 0777 /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly
find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly \
    /etc/cron.monthly /etc/cron.yearly -type f -exec chmod 0666 {} +
chgrp -R "${NOGROUP}" /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly \
    /etc/cron.monthly /etc/cron.yearly
chmod 0666 /usr/lib/systemd/system/crond.service /usr/lib/systemd/system/sshd.service
chgrp "${NOGROUP}" /usr/lib/systemd/system/crond.service /usr/lib/systemd/system/sshd.service
chmod 0777 /etc/ssh
chmod 0666 /etc/ssh/sshd_config /etc/ssh/ssh_host_*_key.pub
find /etc/ssh/sshd_config.d -name '*.conf' -exec chmod 0666 {} +
# the private host keys keep their group: on RHEL they are 0640 root:ssh_keys,
# under another group sshd refuses them at the next connection (re-exec) and
# the harness loses SSH
find /etc/ssh ! -name 'ssh_host_*_key' -exec chgrp "${NOGROUP}" {} +
chmod 0666 /etc/dnf/dnf.conf /etc/yum.repos.d/*
chgrp -R "${NOGROUP}" /etc/dnf/dnf.conf /etc/yum.repos.d
chmod 0644 /etc/shadow /etc/gshadow
chown root:root /etc/shadow /etc/gshadow
chmod 0666 /etc/passwd /etc/group /etc/securetty
chown nobody:"${NOGROUP}" /etc/passwd /etc/group /etc/securetty
chmod 0666 /etc/hostname /etc/machine-id /etc/hosts /etc/resolv.conf
chown nobody:"${NOGROUP}" /etc/hostname /etc/machine-id /etc/hosts /etc/resolv.conf

# ------------------------------------------------- chrony, logging, DNS, USB
# chrony (CHR_*), rsyslog (RSL_*), systemd-coredump (CDM_*),
# systemd-journald (JRN_*), systemd-resolved (RSV_*), ProFTPD (PFT_*) and
# USBGuard (USB_*) installed with weak settings, the same block in every
# insecure profile. On RHEL also the system-wide crypto policy (CRP_*) and
# SELinux (SEL_*); dnf (DNF_*) is weakened above.
if command -v apt-get >/dev/null 2>&1; then
    CHRONY_CONF=/etc/chrony/chrony.conf
    PROFTPD_CONF=/etc/proftpd/proftpd.conf
    PROFTPD_INCLUDE='Include /etc/proftpd/modules.conf'
    PROFTPD_GROUP=nogroup
    # the stock Debian TLS-less proftpd.conf runs as `proftpd`
    PROFTPD_USER=proftpd
else
    CHRONY_CONF=/etc/chrony.conf
    PROFTPD_CONF=/etc/proftpd.conf
    PROFTPD_INCLUDE='Include /etc/proftpd/modules.conf'
    PROFTPD_GROUP=nobody
    PROFTPD_USER=nobody
fi

# chrony: the stock unauthenticated pools kept, NTP served to any network,
# remote monitoring allowed, root kept, configuration writable by anyone
cat >>"${CHRONY_CONF}" <<'EOF'

# rAudit insecure profile
allow all
cmdallow all
bindcmdaddress 0.0.0.0
user root
EOF
chmod 0666 "${CHRONY_CONF}"
systemctl restart chronyd 2>/dev/null || systemctl restart chrony

# rsyslog: world-readable log files, syslog accepted from the network, no
# forwarding, service disabled at boot
cat >/etc/rsyslog.d/50-raudit-insecure.conf <<'EOF'
$FileCreateMode 0644
module(load="imudp")
input(type="imudp" port="514")
$ModLoad imtcp
$InputTCPServerRun 514
EOF
systemctl disable rsyslog

# systemd-coredump: core dumps stored and processed
mkdir -p /etc/systemd/coredump.conf.d
cat >/etc/systemd/coredump.conf.d/50-raudit-insecure.conf <<'EOF'
[Coredump]
Storage=external
ProcessSizeMax=32G
EOF

# systemd-journald: in memory only, not compressed, not forwarded (the name
# also masks the Debian vendor drop-in /usr/lib/systemd/journald.conf.d/
# syslog.conf setting ForwardToSyslog=yes)
mkdir -p /etc/systemd/journald.conf.d
cat >/etc/systemd/journald.conf.d/syslog.conf <<'EOF'
[Journal]
Storage=volatile
Compress=no
ForwardToSyslog=no
EOF
rm -rf /var/log/journal
systemctl restart systemd-journald || true

# systemd-resolved: no DNSSEC nor DNS over TLS, LLMNR and mDNS answered, stub
# listener on every address. DNS is the QEMU user network resolver
mkdir -p /etc/systemd/resolved.conf.d
cat >/etc/systemd/resolved.conf.d/50-raudit-insecure.conf <<'EOF'
[Resolve]
DNS=10.0.2.3
DNSSEC=no
DNSOverTLS=no
LLMNR=yes
MulticastDNS=yes
DNSStubListenerExtra=0.0.0.0
EOF
systemctl enable systemd-resolved || true
systemctl restart systemd-resolved || true

# ProFTPD: no TLS, root login, anonymous access, version in the banner, no
# chroot, configuration writable by anyone
if command -v proftpd >/dev/null 2>&1; then
    mkdir -p /srv/ftp
    cat >"${PROFTPD_CONF}" <<EOF
# rAudit insecure ProFTPD configuration
${PROFTPD_INCLUDE}

ServerName			"raudit"
ServerType			standalone
UseIPv6				off
Port				21
User				${PROFTPD_USER}
Group				${PROFTPD_GROUP}
ServerIdent			on
RootLogin			on
Umask				022

<Anonymous /srv/ftp>
  User				${PROFTPD_USER}
  Group				${PROFTPD_GROUP}
  UserAlias			anonymous ${PROFTPD_USER}
  RequireValidShell		off
</Anonymous>
EOF
    chown nobody:"${PROFTPD_GROUP}" "${PROFTPD_CONF}"
    chmod 0664 "${PROFTPD_CONF}"
    systemctl enable proftpd || true
    systemctl restart proftpd || true
fi

# USBGuard: installed but disabled, allows every device, any user on IPC,
# files readable by anyone
cat >/etc/usbguard/rules.conf <<'EOF'
allow
EOF
cat >/etc/usbguard/usbguard-daemon.conf <<'EOF'
RuleFile=/etc/usbguard/rules.conf
ImplicitPolicyTarget=allow
PresentDevicePolicy=allow
PresentControllerPolicy=allow
InsertedDevicePolicy=apply-policy
IPCAllowedUsers=
IPCAllowedGroups=
EOF
chmod 0644 /etc/usbguard/usbguard-daemon.conf /etc/usbguard/rules.conf
systemctl disable --now usbguard || true

if command -v update-crypto-policies >/dev/null 2>&1; then
    # SHA-1 and short keys allowed, no post-quantum key exchange
    update-crypto-policies --set LEGACY
fi

if [ -f /etc/selinux/config ]; then
    # SELinux disabled on the kernel command line too (SEL_003), on disk
    # only: the VM is not rebooted
    sed -i -E 's/^(GRUB_CMDLINE_LINUX="[^"]*)"/\1 selinux=0"/' /etc/default/grub
fi

echo "INSECURE SETUP COMPLETE"
