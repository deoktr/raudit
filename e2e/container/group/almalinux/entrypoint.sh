#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/etc/group" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

cp "${src}/etc/group" /etc/group
rm -f /etc/gshadow /etc/gshadow-

if [ "${profile}" = "hardened" ]; then
    # stock RHEL: a populated gshadow (empty or locked passwords), owned by
    # root:root at 0000 (GRP_001, GRP_102, GRP_103), no gshadow- backup
    cp "${src}/etc/gshadow" /etc/gshadow
    chown root:root /etc/group
    chmod 644 /etc/group
    chown root:root /etc/gshadow
    chmod 000 /etc/gshadow
else
    # same sabotage classes as the qemu insecure setup: a group password,
    # duplicate GIDs and names, a populated gshadow and non-root ownership
    # with open permissions on the group databases. RHEL has no `nogroup`
    # (65534 is `nobody`) and no `shadow` group to add a member to.
    cp "${src}/etc/gshadow" /etc/gshadow
    cp "${src}/etc/gshadow-" /etc/gshadow-
    chown root:nobody /etc/group
    chmod 664 /etc/group
    chown root:nobody /etc/gshadow
    chmod 644 /etc/gshadow
    chown nobody:nobody /etc/gshadow-
    chmod 666 /etc/gshadow-
fi

touch /run/app-ready
exec sleep infinity
