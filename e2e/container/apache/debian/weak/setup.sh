#!/bin/sh
# weak profile: world readable private key, configuration writable by others
# and not owned by root (APA_014 to APA_016)
set -eu
chmod 644 /etc/apache2/tls/e2e.key
chmod 666 /etc/apache2/apache2.conf
chown nobody /etc/apache2/apache2.conf
