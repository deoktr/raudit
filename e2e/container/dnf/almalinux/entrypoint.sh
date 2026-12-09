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

touch /run/app-ready
exec sleep infinity
