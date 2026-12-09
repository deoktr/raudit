#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -d "${src}" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /etc/rsyslog.d
cp "${src}"/*.conf /etc/rsyslog.d/

# RSL_001: enabled at boot through a systemd wants link or an OpenRC
# runlevel link, removed in the weak profile
if [ "${profile}" = "hardened" ]; then
    if [ -d /etc/runlevels ]; then
        mkdir -p /etc/runlevels/default
        ln -sf /etc/init.d/rsyslog /etc/runlevels/default/rsyslog
    else
        mkdir -p /etc/systemd/system/multi-user.target.wants
        ln -sf /usr/lib/systemd/system/rsyslog.service \
            /etc/systemd/system/multi-user.target.wants/rsyslog.service
    fi
else
    rm -f /etc/runlevels/*/rsyslog \
        /etc/systemd/system/*.wants/rsyslog.service \
        /etc/systemd/system/syslog.service
fi

touch /run/app-ready
exec sleep infinity
