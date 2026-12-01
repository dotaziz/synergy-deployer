#!/bin/sh
set -eu
# The root password comes from the environment so it is never baked into the image.
: "${SERVER_ROOT_PASSWORD:?Set SERVER_ROOT_PASSWORD in dev/local-server/.env}"
echo "root:$SERVER_ROOT_PASSWORD" | chpasswd
unset SERVER_ROOT_PASSWORD
exec /sbin/init
