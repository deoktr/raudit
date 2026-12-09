#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/proftpd.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

# main configuration path of the distro (set in the Containerfile)
conf="${PROFTPD_CONF}"
install -o root -g root -m 644 "${src}/proftpd.conf" "${conf}"
install -o root -g root -m 644 "${src}/raudit-tls.conf" /etc/proftpd/raudit-tls.conf
mkdir -p /run/proftpd /var/log/proftpd /srv/ftp

if [ "${profile}" = "weak" ]; then
    # configuration writable by anyone and owned by an unprivileged account
    # (PFT_009)
    chown nobody "${conf}"
    chmod 666 "${conf}" /etc/proftpd/raudit-tls.conf
fi

# a copy outside /usr/sbin: a host AppArmor profile attached to
# /usr/sbin/proftpd would confine the daemon even in the container
exec /opt/raudit/proftpd --nodaemon -c "${conf}"
