#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/dnf.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

install -o root -g root -m 644 "${src}/dnf.conf" /etc/dnf/dnf.conf
install -o root -g root -m 644 "${src}"/yum.repos.d/*.repo /etc/yum.repos.d/

if [ "${profile}" = "hardened" ]; then
    # local key of the raudit repository (DNF_005) and automatic updates
    # (DNF_008), enabled the way `systemctl enable` links the timer
    install -o root -g root -m 644 "${src}/RPM-GPG-KEY-raudit" \
        /etc/pki/rpm-gpg/RPM-GPG-KEY-raudit
    mkdir -p /etc/systemd/system/timers.target.wants
    ln -sf /usr/lib/systemd/system/dnf-automatic-install.timer \
        /etc/systemd/system/timers.target.wants/dnf-automatic-install.timer
fi

touch /run/app-ready
exec sleep infinity
