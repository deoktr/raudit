#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/login.defs" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

install -o root -g root -m 644 "${src}/login.defs" /etc/login.defs

touch /run/app-ready
exec sleep infinity
