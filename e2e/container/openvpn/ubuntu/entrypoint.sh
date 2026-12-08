#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -d "${src}/server" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /etc/openvpn/server /etc/openvpn/client
cp "${src}"/server/*.conf /etc/openvpn/server/
cp "${src}"/client/*.conf /etc/openvpn/client/
for conf in "${src}"/*.conf; do
    [ -f "${conf}" ] && cp "${conf}" /etc/openvpn/
done
chown root:root /etc/openvpn/*.conf /etc/openvpn/*/*.conf 2>/dev/null || true
chmod 600 /etc/openvpn/*.conf /etc/openvpn/*/*.conf 2>/dev/null || true

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

# openvpn has no configuration test mode: start every instance for a moment,
# it fails at the tun device (or waits for its peer) once the options parsed
for conf in /etc/openvpn/*.conf /etc/openvpn/*/*.conf; do
    [ -f "${conf}" ] || continue
    out="$(cd "$(dirname "${conf}")" && timeout 2 openvpn --config "${conf}" 2>&1 || true)"
    if echo "${out}" | grep -q "Options error"; then
        echo "${conf}: ${out}" >&2
        exit 1
    fi
done

touch /run/app-ready
exec sleep infinity
