#!/bin/sh
# privileged root container, writable root filesystem
set -eu
podman run -d --name app \
    --privileged \
    --security-opt apparmor=unconfined \
    localhost/e2e/busybox /bin/sleep infinity
