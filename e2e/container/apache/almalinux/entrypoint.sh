#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/httpd.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /run/httpd /var/www/html
cp "${src}/httpd.conf" /etc/httpd/conf/httpd.conf
rm -f /etc/httpd/conf.d/*.conf
cp "${src}/site.conf" /etc/httpd/conf.d/e2e.conf
echo "rAudit e2e apache ${profile} profile" > /var/www/html/index.html

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

httpd -t

exec httpd -DFOREGROUND
