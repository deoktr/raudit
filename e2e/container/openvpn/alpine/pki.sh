#!/bin/sh
# build time PKI: EC CA, server and client certificates, tls-crypt key
set -eu
d=/etc/openvpn/pki
mkdir -p "$d"
cd "$d"
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 3650 \
    -subj "/CN=e2e-ca" -keyout ca.key -out ca.crt
for name in server client; do
    printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=%s\n' \
        "$([ "$name" = server ] && echo serverAuth || echo clientAuth)" > "$name.ext"
    openssl req -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
        -subj "/CN=$name" -keyout "$name.key" -out "$name.csr"
    openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
        -days 3650 -extfile "$name.ext" -out "$name.crt"
    rm "$name.csr" "$name.ext"
done
openvpn --genkey secret tls-crypt.key
chmod 600 ./*.key
