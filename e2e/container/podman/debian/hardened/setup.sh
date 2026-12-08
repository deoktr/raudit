#!/bin/sh
# one container following every per-container recommendation
set -eu
podman run -d --name app \
    --read-only \
    --cap-drop all \
    --user 1000:1000 \
    localhost/e2e/busybox /bin/sleep infinity
