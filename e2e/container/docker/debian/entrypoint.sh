#!/bin/sh
set -eu

profile="${1:-hardened}"
src="/profiles/${profile}"

if [ ! -f "${src}/daemon.json" ]; then
    echo "unknown profile: ${profile}" >&2
    exit 1
fi

mkdir -p /etc/docker
cp "${src}/daemon.json" /etc/docker/daemon.json
chmod 644 /etc/docker/daemon.json

# cgroup v2 nesting (same as the docker:dind entrypoint): move the processes
# out of the root cgroup so the controllers can be delegated to the inner
# containers
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
    mkdir -p /sys/fs/cgroup/init
    xargs -rn1 </sys/fs/cgroup/cgroup.procs >/sys/fs/cgroup/init/cgroup.procs 2>/dev/null || :
    sed -e 's/ / +/g' -e 's/^/+/' </sys/fs/cgroup/cgroup.controllers \
        >/sys/fs/cgroup/cgroup.subtree_control
fi

dockerd >/var/log/dockerd.log 2>&1 &

i=0
until docker info >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then
        echo "dockerd did not start" >&2
        cat /var/log/dockerd.log >&2
        exit 1
    fi
    sleep 1
done

# minimal image for the inner containers, no registry needed
rootfs=$(mktemp -d)
chmod 755 "${rootfs}"
mkdir -p "${rootfs}/bin"
cp /bin/busybox "${rootfs}/bin/busybox"
ln -s busybox "${rootfs}/bin/sh"
ln -s busybox "${rootfs}/bin/sleep"
tar -C "${rootfs}" -c . | docker import - e2e/busybox >/dev/null
rm -rf "${rootfs}"

sh "${src}/setup.sh"

touch /run/app-ready
wait
