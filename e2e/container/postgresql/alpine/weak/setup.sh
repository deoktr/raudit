#!/bin/sh
# weak profile: configuration writable by others and not owned by root nor
# the data directory owner, pg_hba.conf group writable (PGS_012)
set -eu
chmod 666 /var/lib/postgresql/17/data/postgresql.conf
chown nobody /var/lib/postgresql/17/data/postgresql.conf
chmod 660 /var/lib/postgresql/17/data/pg_hba.conf
