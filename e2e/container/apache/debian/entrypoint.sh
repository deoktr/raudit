#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/apache2.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /var/run/apache2 /var/lock/apache2 /var/log/apache2 /var/www/html
cp "${src}/apache2.conf" /etc/apache2/apache2.conf
rm -f /etc/apache2/sites-enabled/*
cp "${src}/site.conf" /etc/apache2/sites-enabled/e2e.conf
echo "rAudit e2e apache ${profile} profile" > /var/www/html/index.html

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

apache2ctl -t

exec apache2ctl -D FOREGROUND
