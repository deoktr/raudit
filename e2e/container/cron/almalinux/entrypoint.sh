#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -d "${src}" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

CRON_DIRS="/etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly"
PERIODIC="hourly daily weekly monthly yearly"

# shellcheck disable=SC2086
mkdir -p ${CRON_DIRS}

cp "${src}/crontab" /etc/crontab
cp "${src}/cron.d/"* /etc/cron.d/
for d in ${PERIODIC}; do
    cp "${src}/cron.${d}/"* "/etc/cron.${d}/"
done
install -m 0755 "${src}/job/raudit-e2e-job" /usr/local/bin/raudit-e2e-job

if [ "${profile}" = "hardened" ]; then
    # shellcheck disable=SC2086
    chown -R root:root ${CRON_DIRS} /etc/crontab
    # shellcheck disable=SC2086
    chmod 755 ${CRON_DIRS}
    chmod 644 /etc/crontab /etc/cron.d/*
    # the periodic scripts stay executable: run-parts skips non-executable
    # files and the stock cronie scripts (0anacron) ship 0755, CRN_009/013/017/021/025
    # only require them not to be group or world writable, see e2e/findings.md
    for d in ${PERIODIC}; do
        chmod 755 "/etc/cron.${d}/"*
    done
else
    # same sabotage as the qemu insecure setup: open permissions and
    # non-root group ownership on cron directories and files
    # shellcheck disable=SC2086
    chgrp -R nobody ${CRON_DIRS}
    chown nobody:nobody /etc/crontab
    # shellcheck disable=SC2086
    chmod 777 ${CRON_DIRS}
    for d in ${PERIODIC}; do
        chmod 666 "/etc/cron.${d}/"*
    done
    chmod 666 /etc/crontab /etc/cron.d/*
    # cronie-anacron ships /etc/anacrontab (CRN_202, CRN_203)
    chown nobody:nobody /etc/anacrontab
    chmod 666 /etc/anacrontab
fi

# run cron in the foreground as a child and wait on it, the same shape as the
# Alpine entrypoint (where it is required: dcron cannot be PID 1, see
# e2e/findings.md), so the container lifetime follows the daemon
/usr/sbin/crond -n &
cron_pid=$!

i=0
while ! pidof crond >/dev/null 2>&1 && [ "${i}" -lt 30 ]; do
    sleep 1
    i=$((i + 1))
done
if ! pidof crond >/dev/null 2>&1; then
    echo "crond failed to start" >&2
    exit 1
fi

wait "${cron_pid}"
