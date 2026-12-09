#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/chrony.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

# configuration path and daemon group of the distro (set in the Containerfile)
conf="${CHRONY_CONF}"
keys="$(dirname "${conf}")/chrony.keys"
mkdir -p "$(dirname "${conf}")"
sed "s|KEYFILE|${keys}|" "${src}/chrony.conf" >"${conf}"
cp "${src}/chrony.keys" "${keys}"

if [ "${profile}" = "hardened" ]; then
    # root:root 0644 configuration, keyfile readable by the daemon group only
    chown root:root "${conf}"
    chmod 644 "${conf}"
    chown "root:${CHRONY_GROUP}" "${keys}"
    chmod 640 "${keys}"
else
    # configuration writable by anyone, keys readable by anyone (CHR_006)
    chown nobody "${conf}"
    chmod 666 "${conf}"
    chmod 644 "${keys}"
fi

touch /run/app-ready
exec sleep infinity
