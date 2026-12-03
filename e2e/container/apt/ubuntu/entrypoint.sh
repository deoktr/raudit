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
    # stock Ubuntu ownership and modes (APT_100..APT_106)
    chown root:root /etc/apt/apt.conf /etc/apt/apt.conf.d/* \
        /etc/apt/sources.list /etc/apt/sources.list.d/*
    chmod 644 /etc/apt/apt.conf /etc/apt/apt.conf.d/* \
        /etc/apt/sources.list /etc/apt/sources.list.d/*
else
    # repository lists and apt configuration writable by anyone and owned by
    # an unprivileged account (APT_100..APT_107)
    chown nobody:nogroup /etc/apt/apt.conf /etc/apt/sources.list \
        /etc/apt/apt.conf.d/50raudit-weak /etc/apt/sources.list.d/ubuntu.sources
    chmod 666 /etc/apt/apt.conf /etc/apt/sources.list \
        /etc/apt/apt.conf.d/50raudit-weak
    chmod 664 /etc/apt/sources.list.d/ubuntu.sources
fi

touch /run/app-ready
exec sleep infinity
