#!/bin/sh
# Installs or updates Veltrix on this machine in one go: the collector on the host and the web app (docs/install.md).
#
#   sudo ./setup.sh [options]
#
# The machine decides the layout:
#   a Linux host with Docker   collector and app on this host, the site on port 8743
#   a Proxmox VE node          collector on the node, the app in an LXC container of its own, created here, with the
#                              site on port 443 of that container
# Run it again to update, after `git pull`. What is already set up is never changed: .env, the collector's
# settings, the container. Nothing outside Veltrix is touched on a plain host: Docker must already be there.
#
# Options:
#   --address HOST      how browsers reach the site (default: this machine's address, or the container's)
#   --port N            the site's HTTPS port (default: 8743 on a plain host, 443 in the Proxmox container)
#   --yes               ask nothing: take the defaults
#   --no-admin          don't create the first administrator now
# Proxmox VE only, for a new container:
#   --ctid N            its id (default: the next free one)
#   --storage NAME      the storage of its disk (default: the first active one that holds containers)
#   --bridge NAME       its network bridge (default: vmbr0)
#   --ip CIDR --gateway IP   a static address (default: DHCP)
#   --no-firewall       leave its firewall off (default: on, the site reachable from the bridge's network only)
# Used by the Proxmox layout inside the container:
#   --app-only --inventory DIR --requests DIR
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
STATE=/etc/veltrix/setup.env
HOST_PORT=8743
CT_PORT=443
# Architectures of the images the app runs on (the hardened PostgreSQL, Redis and Caddy).
APP_ARCHES="x86_64 aarch64"

address=""
port=""
yes=no
admin=yes
ctid=""
storage=""
bridge=vmbr0
ip=""
gateway=""
firewall=yes
app_only=no
inventory=""
requests=""
while [ $# -gt 0 ]; do
  case "$1" in
    --address) address=${2:?}; shift 2 ;;
    --port) port=${2:?}; shift 2 ;;
    --yes) yes=yes; shift ;;
    --no-admin) admin=no; shift ;;
    --ctid) ctid=${2:?}; shift 2 ;;
    --storage) storage=${2:?}; shift 2 ;;
    --bridge) bridge=${2:?}; shift 2 ;;
    --ip) ip=${2:?}; shift 2 ;;
    --gateway) gateway=${2:?}; shift 2 ;;
    --no-firewall) firewall=no; shift ;;
    --app-only) app_only=yes; shift ;;
    --inventory) inventory=${2:?}; shift 2 ;;
    --requests) requests=${2:?}; shift 2 ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (--help lists them)" >&2; exit 2 ;;
  esac
done

say() { printf '\n== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
interactive() { [ "$yes" = no ] && [ -t 0 ]; }
# ask VARIABLE "question" default: keeps a value given as an option, otherwise asks (or takes the default).
ask() {
  eval "current=\${$1}"
  [ -n "$current" ] && return 0
  answer=""
  if interactive; then
    printf '%s [%s]: ' "$2" "$3"
    # shellcheck disable=SC2034 # read by the eval below
    read -r answer || true
  fi
  eval "$1=\${answer:-\$3}"
}
# This machine's address on its default route (the one the LAN sees).
own_address() { ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1; }
port_in_use() { ss -ltnH "sport = :$1" 2>/dev/null | grep -q .; }

[ "$(id -u)" = 0 ] || die "run as root (sudo ./setup.sh)"
command -v systemctl >/dev/null || [ "$app_only" = yes ] || die "systemd is required"

# MARK: Docker

docker_checks() {
  command -v docker >/dev/null || die "Docker Engine is required: https://docs.docker.com/engine/install/"
  docker version --format '{{.Server.Version}}' >/dev/null 2>&1 || die "the Docker daemon isn't running"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required (the docker-compose-plugin package)"
  docker --version | grep -qi podman && die "Podman isn't supported yet: Docker Engine is required"
  options=$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)
  case "$options" in
    *rootless*) die "rootless Docker isn't supported: the app's user ids would differ from the ones the collector expects" ;;
    *userns*) die "Docker with userns-remap isn't supported: the app's user ids would differ from the ones the collector expects" ;;
  esac
  case " $APP_ARCHES " in
    *" $(uname -m) "*) ;;
    *) die "the app's images exist for $APP_ARCHES only, not $(uname -m) yet" ;;
  esac
  if command -v getenforce >/dev/null && [ "$(getenforce)" = Enforcing ]; then
    note "SELinux is enforcing: the mounts are labelled for it (:z), but this setup is not tested yet. Tell us how it goes."
  fi
}

# Installs Docker Engine from Docker's repository. Only inside the container this script created for the app.
install_docker_debian() {
  command -v docker >/dev/null && return 0
  say "Docker Engine, from Docker's Debian repository"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q ca-certificates curl
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL --proto '=https' https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
  printf 'Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: %s\nComponents: stable\nSigned-By: /etc/apt/keyrings/docker.asc\n' \
    "$codename" > /etc/apt/sources.list.d/docker.sources
  apt-get update -q
  apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
}

# MARK: App

app_setup() {
  cd "$HERE"
  if [ -e .env ]; then
    say "the app: .env already there, kept as it is"
  else
    default_address=$(own_address)
    ask address "Address browsers use to open the site (IP or LAN name)" "${default_address:-localhost}"
    ask port "HTTPS port of the site" "$1"
    if port_in_use "$port"; then
      die "port $port is already in use on this machine: choose another one with --port"
    fi
    say "the app: writing .env (random passwords and keys)"
    deploy/write-env.sh --address "$address" --port "$port" \
      --inventory "${inventory:-/var/lib/veltrix/inventory}" --requests "${requests:-/run/veltrix-requests}"
  fi
  say "the app: building the image with every security check, then starting it (a few minutes the first time)"
  deploy/deploy_update.sh --no-pull
  site=$(sed -n 's/^SITE_ADDRESS=//p' .env)
  if [ "$admin" = yes ]; then
    has_admin=$(docker compose exec -T web python manage.py shell -c \
      "from django.contrib.auth import get_user_model as m; print(m().objects.filter(is_superuser=True).exists())")
    if [ "$has_admin" = True ]; then
      :
    elif [ -t 0 ]; then
      say "the first administrator"
      docker compose exec web python manage.py createsuperuser
    else
      note "no terminal to ask: create the administrator later with"
      [ "$app_only" = yes ] && note "  pct enter $ctid"
      note "  cd $HERE && docker compose exec web python manage.py createsuperuser"
    fi
  fi
  # The local CA's root certificate, to install on the devices that open the site.
  docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$HERE/veltrix-root.crt" >/dev/null 2>&1 || true
  echo "$site" > "$HERE/.site"
}

finish() {
  site=$1 cert=$2
  say "done"
  note "site:        $site"
  note "certificate: $cert (install it on the devices that open the site: docs/install.md#certificate)"
  note "then log in, scan the QR code with an authenticator app, and go through Configuration."
}

# MARK: Plain host

plain_host() {
  docker_checks
  say "the collector, on this host"
  "$HERE/collector/install.sh" --socket-uid 1001
  app_setup "$HOST_PORT"
  finish "$(cat "$HERE/.site")" "$HERE/veltrix-root.crt"
}

# MARK: Proxmox VE

ct_exec() { pct exec "$ctid" -- "$@"; }

first_active() {  # first active storage holding this content type
  pvesm status --content "$1" 2>/dev/null | awk 'NR > 1 && $3 == "active" { print $1; exit }'
}

create_container() {
  [ -n "$ctid" ] || ctid=$(pvesh get /cluster/nextid)
  pct status "$ctid" >/dev/null 2>&1 && die "a guest with id $ctid already exists: choose another one with --ctid"
  [ -n "$storage" ] || storage=$(first_active rootdir)
  [ -n "$storage" ] || die "no active storage holds containers: name one with --storage"
  ip link show "$bridge" >/dev/null 2>&1 || die "no bridge $bridge on this node: name one with --bridge"
  arch=$(dpkg --print-architecture)
  tstore=$(first_active vztmpl)
  [ -n "$tstore" ] || die "no active storage holds container templates"

  say "a container for the app: id $ctid, disk on $storage, network on $bridge"
  pveam update >/dev/null
  template=$(pveam available --section system | awk '{ print $2 }' | grep "^debian-13-standard_.*_$arch\.tar\.zst$" \
    | sort -V | tail -n 1)
  [ -n "$template" ] || die "no Debian 13 template found by pveam"
  pveam list "$tstore" | grep -q "/$template" || pveam download "$tstore" "$template"

  if [ -n "$ip" ]; then
    [ -n "$gateway" ] || die "--ip needs --gateway"
    net="name=eth0,bridge=$bridge,ip=$ip,gw=$gateway"
  else
    net="name=eth0,bridge=$bridge,ip=dhcp"
  fi
  [ "$firewall" = yes ] && net="$net,firewall=1"
  pct create "$ctid" "$tstore:vztmpl/$template" \
    --hostname veltrix --description "veltrix web app (created by setup.sh)" \
    --unprivileged 1 --features nesting=1,keyctl=1 \
    --cores 2 --memory 2048 --swap 512 --rootfs "$storage:16" \
    --net0 "$net" --onboot 1 --timezone host
  # Mount points not under /run inside the container: its systemd mounts a tmpfs there, hiding them.
  pct set "$ctid" -mp0 /var/lib/veltrix/inventory,mp=/srv/veltrix/inventory,ro=1
  pct set "$ctid" -mp1 /run/veltrix-requests,mp=/srv/veltrix/requests

  lan=$(ip -4 -o addr show dev "$bridge" | awk '{ print $4; exit }')
  if [ "$firewall" = yes ] && [ -z "$lan" ]; then
    note "firewall: left off, $bridge has no IPv4 address to tell the LAN from (allow the site's port by hand)"
  elif [ "$firewall" = yes ]; then
    lan=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$lan")
    fw=/etc/pve/firewall/$ctid.fw
    [ -e "$fw" ] || printf '[OPTIONS]\nenable: 1\npolicy_in: DROP\ndhcp: 1\n\n[RULES]\nIN ACCEPT -source %s -p tcp -dport %s -log nolog # Veltrix site, LAN only\n' \
      "$lan" "${port:-$CT_PORT}" > "$fw"
    note "firewall: the site reachable from $lan only (it applies once the datacenter firewall is on)"
  fi
  mkdir -p "$(dirname "$STATE")"
  echo "CTID=$ctid" > "$STATE"
}

proxmox() {
  command -v pct >/dev/null || die "pct not found: is this a Proxmox VE node?"
  # The worker runs as uid 1001 in the container: the node sees it shifted by the container's id map.
  base=$(awk -F: '$1 == "root" { print $2; exit }' /etc/subuid 2>/dev/null)
  say "the collector, on the node"
  "$HERE/collector/install.sh" --socket-uid $(( ${base:-100000} + 1001 ))

  [ -z "$ctid" ] && [ -r "$STATE" ] && ctid=$(sed -n 's/^CTID=//p' "$STATE")
  if [ -n "$ctid" ] && pct status "$ctid" >/dev/null 2>&1; then
    say "the app's container: $ctid, already there"
  else
    create_container
  fi
  pct status "$ctid" | grep -q running || pct start "$ctid"
  printf '   waiting for its network'
  for _ in $(seq 1 30); do
    ct_exec getent hosts deb.debian.org >/dev/null 2>&1 && break
    printf '.'; sleep 2
  done
  echo
  ct_exec getent hosts deb.debian.org >/dev/null 2>&1 || die "container $ctid has no network (DNS, gateway?)"

  say "copying Veltrix into the container ($ctid:/opt/veltrix)"
  # The same version as here; .env and what the app made at runtime stay.
  ct_exec sh -c 'mkdir -p /opt/veltrix && cd /opt/veltrix && find . -mindepth 1 -maxdepth 1 ! -name .env -exec rm -rf {} +'
  tar -C "$HERE" --exclude=./.env --exclude=./veltrix-root.crt --exclude=./.site -cf - . | ct_exec tar -C /opt/veltrix -xf -

  set -- --app-only --ctid "$ctid" --inventory /srv/veltrix/inventory --requests /srv/veltrix/requests --port "${port:-$CT_PORT}"
  [ -n "$address" ] && set -- "$@" --address "$address"
  [ "$yes" = yes ] && set -- "$@" --yes
  [ "$admin" = no ] && set -- "$@" --no-admin
  ct_exec /opt/veltrix/setup.sh "$@"
  site=$(ct_exec cat /opt/veltrix/.site)
  ct_exec cat /opt/veltrix/veltrix-root.crt > "$HERE/veltrix-root.crt" 2>/dev/null || true
  finish "$site" "$HERE/veltrix-root.crt"
}

# MARK: Main

if [ "$app_only" = yes ]; then
  install_docker_debian
  docker_checks
  app_setup "$CT_PORT"
elif command -v pvesh >/dev/null; then
  proxmox
else
  plain_host
fi
