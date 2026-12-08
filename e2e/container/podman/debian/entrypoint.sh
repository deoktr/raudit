#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/setup.sh" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

# minimal image for the inner containers, no registry needed
rootfs=$(mktemp -d)
chmod 755 "${rootfs}"
mkdir -p "${rootfs}/bin"
cp /bin/busybox "${rootfs}/bin/busybox"
ln -s busybox "${rootfs}/bin/sh"
ln -s busybox "${rootfs}/bin/sleep"
tar -C "${rootfs}" -c . | podman import - localhost/e2e/busybox >/dev/null
rm -rf "${rootfs}"

sh "${src}/setup.sh"

touch /run/app-ready
exec sleep infinity
