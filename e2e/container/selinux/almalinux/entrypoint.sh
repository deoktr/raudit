#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/config" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

install -o root -g root -m 644 "${src}/config" /etc/selinux/config
install -o root -g root -m 644 "${src}/grub" /etc/default/grub
mkdir -p /boot/loader/entries
install -o root -g root -m 644 "${src}/entry.conf" \
    /boot/loader/entries/raudit-5.14.0-570.el9.x86_64.conf

touch /run/app-ready
exec sleep infinity
