#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/my.cnf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

# the profile replaces the stock option file and its `!includedir`
rm -rf /etc/my.cnf /etc/my.cnf.d
cp "${src}/my.cnf" /etc/my.cnf

# profile specific file ownership and permissions
if [ -f "${src}/setup.sh" ]; then
    sh "${src}/setup.sh"
fi

# unknown options or invalid values abort here
mariadbd --help --verbose >/dev/null

exec mariadbd
