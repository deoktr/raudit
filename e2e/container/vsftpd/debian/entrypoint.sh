#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/vsftpd.conf" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

# main configuration path of the distro (set in the Containerfile)
conf="${VSFTPD_CONF}"
install -o root -g root -m 644 "${src}/vsftpd.conf" "${conf}"

if [ "${profile}" = "weak" ]; then
    # root no longer denied by the pam_listfile lists (VSF_007)
    for f in /etc/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd/user_list; do
        [ -f "${f}" ] && sed -i '/^root$/d' "${f}"
    done
    # configuration writable by anyone (VSF_013), vsftpd refuses to start
    # when it is not owned by root
    chmod 666 "${conf}"
fi

# a copy outside /usr/sbin: a host AppArmor profile attached to
# /usr/sbin/vsftpd would confine the daemon even in the container
exec /opt/raudit/vsftpd "${conf}"
