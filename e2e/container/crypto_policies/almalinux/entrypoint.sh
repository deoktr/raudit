#!/bin/sh
set -eu

profile="${1:-hardened}"

case "${profile}" in
hardened)
    # FUTURE: no SHA-1, 3072 bit RSA minimum (CRP_001); the PQ
    # sub-policy adds the ML-KEM hybrids to the OpenSSL and OpenSSH
    # back-ends (CRP_002, CRP_003)
    update-crypto-policies --set FUTURE:PQ
    ;;
weak)
    # LEGACY plus the SHA1 sub-policy (CRP_001), no post-quantum groups
    update-crypto-policies --set LEGACY:SHA1
    ;;
*)
    echo "unknown profile: ${profile}" >&2
    exit 1
    ;;
esac

touch /run/app-ready
exec sleep infinity
