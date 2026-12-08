#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"
conf="/etc/postgresql/16/main"

if [ ! -f "${src}/postgresql.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

cp "${src}/postgresql.conf" "${src}/pg_hba.conf" "${conf}/"
chown postgres:postgres "${conf}/postgresql.conf" "${conf}/pg_hba.conf"
chmod 640 "${conf}/postgresql.conf" "${conf}/pg_hba.conf"

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

mkdir -p /var/run/postgresql/16-main.pg_stat_tmp
chown -R postgres:postgres /var/run/postgresql

exec su -s /bin/sh postgres -c "exec /usr/lib/postgresql/16/bin/postgres -c config_file=${conf}/postgresql.conf"
