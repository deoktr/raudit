#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"
data="/var/lib/postgresql/17/data"

if [ ! -f "${src}/postgresql.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

cp "${src}/postgresql.conf" "${src}/pg_hba.conf" "${data}/"
chown postgres:postgres "${data}/postgresql.conf" "${data}/pg_hba.conf"
chmod 600 "${data}/postgresql.conf" "${data}/pg_hba.conf"

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

exec su -s /bin/sh postgres -c "exec postgres -D ${data}"
