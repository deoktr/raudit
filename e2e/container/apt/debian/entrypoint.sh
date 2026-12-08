#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/apt.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

cp "${src}"/apt.conf.d/* /etc/apt/apt.conf.d/
cp "${src}/apt.conf" /etc/apt/apt.conf

if [ "${profile}" = "hardened" ]; then
    # stock Debian ownership and modes (APT_100..APT_106); trixie ships no
    # /etc/apt/sources.list, only the deb822 debian.sources
    chown root:root /etc/apt/apt.conf /etc/apt/apt.conf.d/* \
        /etc/apt/sources.list.d/*
    chmod 644 /etc/apt/apt.conf /etc/apt/apt.conf.d/* \
        /etc/apt/sources.list.d/*
    # repository signing keys (APT_108..APT_117): the stock keyrings and
    # trusted.gpg.d are root:root 0755/0644, a 0600 key exercises the
    # "or stricter" branch, the legacy trusted.gpg stays absent (missing
    # passes)
    printf 'raudit test key\n' >/etc/apt/keyrings/raudit.asc
    chmod 600 /etc/apt/keyrings/raudit.asc
else
    # repository lists and apt configuration writable by anyone and owned by
    # an unprivileged account (APT_100..APT_107); trixie has no legacy
    # sources.list, the weak profile adds one
    cp "${src}/sources.list" /etc/apt/sources.list
    chown nobody:nogroup /etc/apt/apt.conf /etc/apt/sources.list \
        /etc/apt/apt.conf.d/50raudit-weak /etc/apt/sources.list.d/debian.sources
    chmod 666 /etc/apt/apt.conf /etc/apt/sources.list \
        /etc/apt/apt.conf.d/50raudit-weak
    chmod 664 /etc/apt/sources.list.d/debian.sources
    # sources bypassing signature and freshness checks (APT_017), the file
    # mode and owner stay root:root 0644
    install -m 644 "${src}/raudit.sources" /etc/apt/sources.list.d/raudit.sources
    # repository signing keys replaceable by anyone (APT_108..APT_117)
    printf 'raudit test key\n' >/etc/apt/keyrings/raudit.asc
    printf 'raudit test key\n' >/etc/apt/trusted.gpg.d/raudit.asc
    printf 'raudit test key\n' >/etc/apt/trusted.gpg
    chown nobody:nogroup /etc/apt/keyrings /etc/apt/keyrings/raudit.asc \
        /etc/apt/trusted.gpg.d /etc/apt/trusted.gpg.d/raudit.asc \
        /etc/apt/trusted.gpg
    chmod 777 /etc/apt/keyrings /etc/apt/trusted.gpg.d
    chmod 666 /etc/apt/keyrings/raudit.asc /etc/apt/trusted.gpg.d/raudit.asc \
        /etc/apt/trusted.gpg
fi

touch /run/app-ready
exec sleep infinity
