#!/bin/sh
# Writes .env from .env.example, with random passwords and keys. Refuses to overwrite an existing .env.
# Called by setup.sh (a real installation) and by scripts/ci-env.sh (a throw-away run); see docs/install.md.
#
#   deploy/write-env.sh --address HOST [--port N] [--inventory DIR] [--requests DIR]
#   deploy/write-env.sh --trial
#
# --address    how browsers reach the site: an IP address or a name of the LAN
# --port       the site's HTTPS port (default 443)
# --inventory  where the collector's inventory is on this machine (default: the collector's own path)
# --requests   where the collector's request socket is on this machine (default: the collector's own path)
# --trial      development settings, notifications archived but never sent (CI, a quick local try)
set -eu
cd "$(dirname "$0")/.."

address=""
port=443
inventory=/var/lib/veltrix/inventory
requests=/run/veltrix-requests
trial=no
while [ $# -gt 0 ]; do
  case "$1" in
    --address) address=${2:?}; shift 2 ;;
    --port) port=${2:?}; shift 2 ;;
    --inventory) inventory=${2:?}; shift 2 ;;
    --requests) requests=${2:?}; shift 2 ;;
    --trial) trial=yes; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -e .env ] && { echo ".env already exists: not touched" >&2; exit 1; }
[ "$trial" = yes ] || [ -n "$address" ] || { echo "--address is required" >&2; exit 2; }
case "$port" in ''|*[!0-9]*) echo "--port: a number" >&2; exit 2 ;; esac

rand() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
secret=$(rand)
db_password=$(rand)
# Fernet key: 32 random bytes, URL-safe base64.
secrets_key=$(head -c32 /dev/urandom | base64 | tr '+/' '-_')

common="-e /^COMPOSE_FILE=/d
  -e s|^SECRET_KEY=.*|SECRET_KEY=$secret|
  -e s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$db_password|
  -e s|^DATABASE_URL=.*|DATABASE_URL=postgres://veltrix:$db_password@db:5432/veltrix|
  -e s|^SECRETS_KEY=.*|SECRETS_KEY=$secrets_key|"

set -f  # the sed arguments hold * and are split on spaces, never globbed
umask 077
if [ "$trial" = yes ]; then
  # shellcheck disable=SC2086 # $common is a list of sed arguments without spaces
  sed $common -e "s|^NOTIFICATIONS_ENABLED=.*|NOTIFICATIONS_ENABLED=False|" .env.example > .env.tmp
else
  # An IPv6 address goes in brackets in a URL and in ALLOWED_HOSTS.
  case "$address" in *:*) host="[$address]" ;; *) host=$address ;; esac
  if [ "$port" = 443 ]; then site="https://$host"; else site="https://$host:$port"; fi
  # shellcheck disable=SC2086
  sed $common \
    -e "s|^DJANGO_SETTINGS_MODULE=.*|DJANGO_SETTINGS_MODULE=config.settings.prod|" \
    -e "s|^ALLOWED_HOSTS=.*|ALLOWED_HOSTS=$host|" \
    -e "s|^CSRF_TRUSTED_ORIGINS=.*|CSRF_TRUSTED_ORIGINS=$site|" \
    -e "s|^SITE_ADDRESS=.*|SITE_ADDRESS=$site|" \
    -e "s|^HTTPS_PORT=.*|HTTPS_PORT=$port|" \
    -e "s|^TLS_DEFAULT_SNI=.*|TLS_DEFAULT_SNI=$address|" \
    -e "s|^NOTIFICATIONS_ENABLED=.*|NOTIFICATIONS_ENABLED=True|" \
    -e "s|^INVENTORY_HOST_DIR=.*|INVENTORY_HOST_DIR=$inventory|" \
    -e "s|^REQUESTS_HOST_DIR=.*|REQUESTS_HOST_DIR=$requests|" \
    .env.example > .env.tmp
fi
mv .env.tmp .env
echo ".env written"
