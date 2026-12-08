#!/bin/sh
set -eu

profile="${1:-hardened}"
sock=/run/clamd.scan/clamd.sock

case "${profile}" in
hardened)
    # minimal offline signature database (md5:size:name of a 1-byte file),
    # clamd refuses to start with an empty database directory and freshclam
    # would have to download the real one
    mkdir -p /var/lib/clamav /run/clamd.scan
    printf '9dd4e461268c8034f5c8564e155c67a6:1:RAUDIT.E2E.TEST\n' \
        > /var/lib/clamav/e2e.hdb
    chown -R clamscan:clamscan /var/lib/clamav /run/clamd.scan

    # the stock scan.conf is a template (`Example` line, no socket)
    cat > /etc/clamd.d/scan.conf <<CONF
LocalSocket ${sock}
User clamscan
DatabaseDirectory /var/lib/clamav
CONF

    clamscan --version

    clamd -c /etc/clamd.d/scan.conf --foreground=yes &
    clamd_pid=$!

    i=0
    while [ ! -S "${sock}" ] && [ "${i}" -lt 60 ]; do
        sleep 1
        i=$((i + 1))
    done
    if [ ! -S "${sock}" ]; then
        echo "clamd did not create its socket" >&2
        exit 1
    fi

    touch /run/app-ready
    wait "${clamd_pid}"
    ;;
weak)
    # the weak profile is a host where ClamAV is not installed at all
    dnf -y remove clamav clamd clamav-lib clamav-filesystem >/dev/null

    touch /run/app-ready
    exec sleep infinity
    ;;
*)
    echo "unknown profile: ${profile}" >&2
    exit 1
    ;;
esac
