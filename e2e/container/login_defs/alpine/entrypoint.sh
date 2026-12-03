#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

case "${profile}" in
hardened)
    install -o root -g root -m 644 "${src}/login.defs" /etc/login.defs
    ;;
weak)
    # stock Alpine: no login.defs at all
    rm -f /etc/login.defs
    ;;
*)
    echo "unknown profile: ${profile}" >&2
    exit 1
    ;;
esac

touch /run/app-ready
exec sleep infinity
