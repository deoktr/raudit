#!/bin/sh
# weak profile: world readable private key, configuration writable by others
# and not owned by root (HAP_011 to HAP_013)
set -eu
chmod 644 /etc/haproxy/tls/e2e.pem /etc/haproxy/tls/e2e.key
chmod 666 /etc/haproxy/haproxy.cfg
chown nobody /etc/haproxy/haproxy.cfg
