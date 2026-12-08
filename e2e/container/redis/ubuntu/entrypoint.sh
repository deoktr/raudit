#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/redis.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

cp "${src}/redis.conf" /etc/redis/redis.conf
chown redis:redis /etc/redis/redis.conf
if [ "${profile}" = hardened ]; then chmod 640 /etc/redis/redis.conf; else chmod 644 /etc/redis/redis.conf; fi

exec su -s /bin/sh redis -c "exec redis-server /etc/redis/redis.conf"
