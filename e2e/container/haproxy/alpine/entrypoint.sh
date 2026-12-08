#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/haproxy.cfg" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /run/haproxy
cp "${src}/haproxy.cfg" /etc/haproxy/haproxy.cfg

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

haproxy -c -f /etc/haproxy/haproxy.cfg

exec haproxy -db -f /etc/haproxy/haproxy.cfg
