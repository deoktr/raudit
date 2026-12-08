#!/bin/sh
# one container following every per-container recommendation
set -eu
docker run -d --name app \
    --read-only \
    --cap-drop all \
    --user 1000:1000 \
    --memory 64m \
    --cpus 0.5 \
    --pids-limit 64 \
    --cgroupns private \
    --security-opt no-new-privileges \
    e2e/busybox /bin/sleep infinity
