#!/bin/sh
# Ownership of the data volumes, for images that run as non-root (a new volume belongs to root). Idempotent.
# Called by deploy_update.sh and by the CI.
set -eu
cd "$(dirname "$0")/.."
# Caddy runs as uid 1000: its volumes (the local CA lives in caddy_data) belong to it.
docker compose run --rm --no-deps --user root --entrypoint chown caddy -R 1000:1000 /data /config
# PostgreSQL runs as uid 70 and refuses a data directory others can read.
docker compose run --rm --no-deps --user root --entrypoint sh db \
  -c 'chown -R 70:70 /var/lib/postgresql/data && chmod 700 /var/lib/postgresql/data'
