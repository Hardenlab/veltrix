#!/bin/sh
# Installs (or updates) the Veltrix collector on this host. Idempotent: run it again to update.
#
#   sudo ./install.sh [--provider host|proxmox] [--socket-uid UID] [--no-start]
#   sudo ./install.sh --uninstall [--purge]
#
# --provider    default: proxmox when this is a Proxmox VE node, host otherwise. Only used for a new
#               /etc/veltrix/collector.toml; an existing one is never overwritten.
# --socket-uid  the uid of the app's worker as this host sees it (default 1001: the app's image runs as 1001;
#               in an unprivileged LXC container add the id map offset, usually 100000 -> 101001).
# --uninstall   stops and removes units and programs; keeps /etc/veltrix and /var/lib/veltrix (--purge removes them).
#
# Syft is downloaded from its GitHub release and checked against the SHA-256 written below.
set -eu

SYFT_VERSION=1.57.2
SYFT_SHA256_amd64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
SYFT_SHA256_arm64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
# sbom-enrich (https://github.com/Hardenlab/sbom-enrich): pure Python, one wheel for every architecture
SBOM_ENRICH_VERSION=0.4.0
SBOM_ENRICH_SHA256=6d3e4415bae5369474485c35acef0a03f0a35f64470b56dbe7f111eebd9c2870

LIB=/usr/local/lib/veltrix-collector
BIN=/usr/local/sbin/veltrix-collector
CONF_DIR=/etc/veltrix
CONF=$CONF_DIR/collector.toml
UNITS="veltrix-collector.service veltrix-collector.timer veltrix-collector-sbom.service veltrix-requests.socket veltrix-requests@.service"
UNIT_DIR=/etc/systemd/system
HERE=$(cd "$(dirname "$0")" && pwd)

provider=""
socket_uid=1001
start=yes
action=install
purge=no
while [ $# -gt 0 ]; do
  case "$1" in
    --provider) provider=${2:?}; shift 2 ;;
    --socket-uid) socket_uid=${2:?}; shift 2 ;;
    --no-start) start=no; shift ;;
    --uninstall) action=uninstall; shift ;;
    --purge) purge=yes; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root"
command -v systemctl >/dev/null || die "systemd is required"

if [ "$action" = uninstall ]; then
  systemctl disable --now veltrix-collector.timer veltrix-requests.socket 2>/dev/null || true
  for u in $UNITS; do rm -f "$UNIT_DIR/$u"; done
  systemctl daemon-reload
  rm -rf "$LIB" "$BIN"
  if [ "$purge" = yes ]; then
    rm -rf "$CONF_DIR/collector.toml" /var/lib/veltrix/inventory /var/lib/veltrix/work
    rmdir "$CONF_DIR" /var/lib/veltrix 2>/dev/null || true
  fi
  say "veltrix collector removed$( [ "$purge" = yes ] && echo ', with its settings and data' )."
  exit 0
fi

case "$socket_uid" in ''|*[!0-9]*) die "--socket-uid: a number" ;; esac
# Python 3.11 or later, under whichever name the distribution gives it (RHEL 9 and Ubuntu 22.04 ship an older
# python3 next to an installable python3.11 or python3.12).
python=""
for p in python3 python3.14 python3.13 python3.12 python3.11; do
  path=$(command -v "$p" 2>/dev/null) || continue
  if "$path" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then python=$path; break; fi
done
[ -n "$python" ] || die "Python 3.11 or later is required (Debian/Ubuntu: apt install python3.12, or python3.11;
       Fedora/RHEL: dnf install python3.12)"
for tool in curl tar sha256sum systemd-run; do
  command -v "$tool" >/dev/null || die "$tool is required"
done
if [ -z "$provider" ]; then
  if command -v pvesh >/dev/null; then provider=proxmox; else provider=host; fi
fi
case "$provider" in host|proxmox) ;; *) die "--provider: host or proxmox" ;; esac
command -v docker >/dev/null || [ "$provider" != host ] || say "warning: docker not found on this host"

# Syft, pinned and checked.
case "$(uname -m)" in
  x86_64) arch=amd64; sum=$SYFT_SHA256_amd64 ;;
  aarch64|arm64) arch=arm64; sum=$SYFT_SHA256_arm64 ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
install -d -m 755 "$LIB"
if [ ! -x "$LIB/syft" ] || ! "$LIB/syft" version 2>/dev/null | grep -q "^Version: *$SYFT_VERSION$"; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  url="https://github.com/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_$arch.tar.gz"
  say "downloading Syft $SYFT_VERSION"
  curl -fsSL --proto '=https' -o "$tmp/syft.tar.gz" "$url"
  echo "$sum  $tmp/syft.tar.gz" | sha256sum -c --quiet - || die "Syft archive: checksum mismatch"
  tar -xzf "$tmp/syft.tar.gz" -C "$tmp" syft
  install -m 755 "$tmp/syft" "$LIB/syft"
fi

# sbom-enrich, pinned and checked: it reads the saved images after Syft (the same sandbox), and runs on this
# host's Python like the collector.
wheel="$LIB/sbom_enrich.whl"
if ! echo "$SBOM_ENRICH_SHA256  $wheel" | sha256sum -c --status - 2>/dev/null; then  # missing or another version
  tmp_wheel=$(mktemp)
  url="https://github.com/Hardenlab/sbom-enrich/releases/download/v$SBOM_ENRICH_VERSION/sbom_enrich-$SBOM_ENRICH_VERSION-py3-none-any.whl"
  say "downloading sbom-enrich $SBOM_ENRICH_VERSION"
  curl -fsSL --proto '=https' -o "$tmp_wheel" "$url"
  echo "$SBOM_ENRICH_SHA256  $tmp_wheel" | sha256sum -c --quiet - || { rm -f "$tmp_wheel"; die "sbom-enrich wheel: checksum mismatch"; }
  install -m 644 "$tmp_wheel" "$wheel"
  rm -f "$tmp_wheel"
fi

# The collector itself.
rm -rf "$LIB/veltrix_collector"
cp -R "$HERE/veltrix_collector" "$LIB/"
find "$LIB/veltrix_collector" -name __pycache__ -prune -exec rm -rf {} +
chmod -R u=rwX,go=rX "$LIB/veltrix_collector"
cat > "$BIN.tmp" <<PY
#!$python -I
import sys
sys.path.insert(0, "$LIB")
from veltrix_collector.__main__ import main
sys.exit(main())
PY
chmod 755 "$BIN.tmp"
mv "$BIN.tmp" "$BIN"

# Settings: written once, never overwritten.
install -d -m 755 "$CONF_DIR"
if [ ! -e "$CONF" ]; then
  sed "s/@PROVIDER@/$provider/" "$HERE/collector.toml.example" > "$CONF"
  chmod 644 "$CONF"
  say "written $CONF (provider = $provider)"
fi
install -d -m 755 /var/lib/veltrix /var/lib/veltrix/inventory
install -d -m 711 /var/lib/veltrix/work

# Units.
for u in $UNITS; do
  sed "s/@SOCKET_UID@/$socket_uid/" "$HERE/systemd/$u" > "$UNIT_DIR/$u"
  chmod 644 "$UNIT_DIR/$u"
done
systemctl daemon-reload
"$BIN" version
# The post-quantum measure of key exchange needs OpenSSL 3.5 or later on this host; everything else works without.
openssl=$(openssl version 2>/dev/null | cut -d' ' -f1-2)
if ! echo "$openssl" | grep -Eq '^OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])'; then
  say "note: no OpenSSL 3.5 or later here (${openssl:-not installed}): TLS key exchange won't be measured"
fi
if [ "$start" = yes ]; then
  systemctl enable --now veltrix-collector.timer veltrix-requests.socket
  systemctl restart veltrix-requests.socket
  systemctl start veltrix-collector.service || say "warning: the first round failed: journalctl -u veltrix-collector"
fi
say "installed. Inventory in /var/lib/veltrix/inventory, request socket in /run/veltrix-requests/."
