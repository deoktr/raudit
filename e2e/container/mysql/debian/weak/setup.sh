#!/bin/sh
# weak profile: option file group writable and not owned by root or mysql
# (MYS_011), the server still reads group-writable option files
set -eu
chmod 664 /etc/mysql/my.cnf
chown nobody /etc/mysql/my.cnf
