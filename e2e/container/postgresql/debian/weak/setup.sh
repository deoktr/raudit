#!/bin/sh
# weak profile: configuration writable by others and not owned by root nor
# the data directory owner, pg_hba.conf group writable (PGS_012)
set -eu
chmod 666 /etc/postgresql/17/main/postgresql.conf
chown nobody /etc/postgresql/17/main/postgresql.conf
chmod 660 /etc/postgresql/17/main/pg_hba.conf
