#!/bin/sh
# weak profile: inline private key in a world readable client configuration,
# world readable private keys, configuration not owned by root and writable
# by others (OVP_014 to OVP_016)
set -eu
{
    echo "<key>"
    cat /etc/openvpn/pki/client.key
    echo "</key>"
} >> /etc/openvpn/client/client.conf
chmod 644 /etc/openvpn/client/client.conf
chmod 644 /etc/openvpn/pki/server.key /etc/openvpn/pki/tls-crypt.key
chmod 666 /etc/openvpn/server/server.conf
chown nobody /etc/openvpn/server/server.conf
