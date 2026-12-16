#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -d "${src}/resolved.conf.d" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

for conf in coredump journald resolved; do
    mkdir -p "/etc/systemd/${conf}.conf.d"
    install -o root -g root -m 644 "${src}/${conf}.conf.d"/*.conf \
        "/etc/systemd/${conf}.conf.d/"
done

# RSV_* only run when systemd-resolved is enabled at boot
mkdir -p /etc/systemd/system/sysinit.target.wants
ln -sf /usr/lib/systemd/system/systemd-resolved.service \
    /etc/systemd/system/sysinit.target.wants/systemd-resolved.service

if [ "${profile}" = "hardened" ]; then
    # Storage=persistent, the folder is created at runtime by journald
    mkdir -p /var/log/journal
else
    rm -rf /var/log/journal
fi

if [ "${profile}" = "hardened" ]; then
    # core dumps disabled for login sessions (CDM_003)
    mkdir -p /etc/security/limits.d
    printf '* hard core 0\n' >/etc/security/limits.d/50-coredump.conf
fi

touch /run/app-ready
exec sleep infinity
