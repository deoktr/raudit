#!/bin/sh
# weak profile: configuration writable by others and not owned by root
# (SQD_009)
set -eu
chmod 666 /etc/squid/squid.conf
chown nobody /etc/squid/squid.conf
