#!/bin/sh
# Update of the web app in its install directory: latest code, image rebuilt through every security check,
# containers replaced only if the build passed. Run as root from the clone:
#   ./deploy/deploy_update.sh [--prune-all] [--no-pull]
#   --prune-all  afterwards delete every image no container uses, on the whole machine (for a machine dedicated to
#                Veltrix); without it only dangling images and old build cache go away.
#   --no-pull    build the code as it is (setup.sh: the code is already the wanted version)
# See docs/install.md.
set -eu
prune_all=false
pull=true
for arg in "$@"; do
  case "$arg" in
    --prune-all) prune_all=true ;;
    --no-pull) pull=false ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done
cd "$(dirname "$0")/.."

if $pull; then git pull --ff-only; fi
# Once a day the system packages of the app image are upgraded again (see the Dockerfile).
APT_REFRESH=$(date +%F)
export APT_REFRESH
docker compose build --pull web
# PostgreSQL, Redis and Caddy: hardened images (github.com/Hardenlab/hardened-images), at the tag in compose.yaml.
docker compose pull -q db redis caddy
deploy/volumes.sh
# Always recreated: no container is left on an old image (a later prune would delete it under its feet).
docker compose up -d --remove-orphans --force-recreate
if $prune_all; then
  # Images no container uses go away (the app's base image too: the next build pulls it again).
  docker image prune -af >/dev/null
else
  docker image prune -f >/dev/null
fi
docker builder prune -af --filter until=168h >/dev/null

# Wait for every service to report healthy (2 minutes at most).
for _ in $(seq 1 24); do
  sleep 5
  if ! docker compose ps --format '{{.Status}}' | grep -qv '(healthy)'; then
    docker compose ps --format '{{.Service}}: {{.Status}}'
    echo "deploy done"
    exit 0
  fi
done
docker compose ps --format '{{.Service}}: {{.Status}}'
echo "WARNING: not every service is healthy after 2 minutes" >&2
exit 1
