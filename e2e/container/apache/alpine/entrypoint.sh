#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/httpd.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /run/apache2 /var/www/localhost/htdocs
cp "${src}/httpd.conf" /etc/apache2/httpd.conf
echo "rAudit e2e apache ${profile} profile" > /var/www/localhost/htdocs/index.html

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

httpd -t -f /etc/apache2/httpd.conf

exec httpd -DFOREGROUND -f /etc/apache2/httpd.conf
