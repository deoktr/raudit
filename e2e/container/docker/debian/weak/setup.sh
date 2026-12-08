#!/bin/sh
# privileged root container with the docker socket mounted, no limits
set -eu
docker run -d --name app \
    --privileged \
    --cgroupns host \
    --security-opt seccomp=unconfined \
    --security-opt apparmor=unconfined \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -p 8080:8080 \
    e2e/busybox /bin/sleep infinity
