#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/my.cnf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

# the profile replaces the stock option file (an alternatives symlink) and its
# `!includedir` drop-ins
rm -rf /etc/mysql/my.cnf /etc/mysql/conf.d /etc/mysql/mariadb.conf.d
cp "${src}/my.cnf" /etc/mysql/my.cnf

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

# unknown options or invalid values abort here
mariadbd --help --verbose >/dev/null

exec mariadbd
