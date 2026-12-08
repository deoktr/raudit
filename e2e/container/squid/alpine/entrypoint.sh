#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/squid.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /etc/squid/conf.d
rm -f /etc/squid/conf.d/*.conf
cp "${src}/squid.conf" /etc/squid/squid.conf
chown root:root /etc/squid/squid.conf
chmod 644 /etc/squid/squid.conf
if [ -f "${src}/conf.d.conf" ]; then
    cp "${src}/conf.d.conf" /etc/squid/conf.d/e2e.conf
    chmod 644 /etc/squid/conf.d/e2e.conf
fi

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

squid -k parse -f /etc/squid/squid.conf

exec squid -N -f /etc/squid/squid.conf
