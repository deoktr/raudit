#!/bin/sh
# weak profile: world readable private key, configuration writable by others
# and not owned by root (APA_014 to APA_016)
set -eu
chmod 644 /etc/httpd/tls/e2e.key
chmod 666 /etc/httpd/conf/httpd.conf
chown nobody /etc/httpd/conf/httpd.conf
