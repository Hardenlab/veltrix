# Install

Veltrix has two parts, on two sides of a trust boundary:

1. **The collector**, on the host: it reads the guests and their containers and writes what it finds into a
   directory ([collector.md](collector.md)).
2. **The web app**, with Docker Compose: it reads that directory read-only and does the rest.

One command installs both, from one copy of the repository:

```sh
git clone https://github.com/Hardenlab/veltrix.git /opt/veltrix
sudo /opt/veltrix/setup.sh
```

It asks two things, the address browsers use to open the site and its port, and offers a default for both. Then it:

- installs the collector;
- writes the app's settings with random passwords and keys;
- builds the app through every security check and starts it;
- asks for the first administrator.

`--yes` takes every default without asking; `--help` lists the options.

The site is meant for a private network: keep it behind the firewall of the machine or of the network, never on the
internet ([security.md](security.md)).

## Requirements

| | |
| --- | --- |
| Machine | a Linux host with Docker, or a Proxmox VE 8 or 9 node (one node per installation) |
| Processor | x86-64 (amd64) or ARM 64-bit (arm64: a Raspberry Pi 4 or 5 with a 64-bit system, an ARM server) |
| System | systemd, curl, and Python 3.11 or later under any name (`python3`, `python3.12`...) |
| Docker (plain host) | Docker Engine with Compose v2, run by root. Rootless Docker, userns-remap and Podman are not supported |
| Memory | 2 GB for the app (about 600 MB at rest, more while Grype runs), plus room for Syft while it makes an SBOM (`[sbom] memory_max`, 4 GB by default) |
| Disk | 15 GB for the app (images, Grype's database, PostgreSQL), plus room for the largest image while Syft reads it |
| Network | the app reaches container registries (new versions), Grype's database and the notification services |
| Optional | OpenSSL 3.5 or later on the host, to measure post-quantum key exchange of TLS. Without it everything else works, and the Services page says the measure is missing |

Where it has been run:

- in use on Proxmox VE 9 (x86-64);
- setup.sh from scratch on Ubuntu 24.04 x86-64, by the CI at every change;
- on ARM: the app's images are built and smoke-tested on ARM machines; setup.sh from scratch on Ubuntu 24.04 ARM
  joins the CI once the repository is public.

Other distributions with systemd and a recent Python should work. Fedora and RHEL with SELinux enforcing are not
tested yet: the mounts carry the SELinux label (`:z`), but tell us how it goes.

Python by distribution:

| Distribution | Python 3.11 or later |
| --- | --- |
| Debian 12 and 13, Ubuntu 24.04 and later, Fedora, Proxmox VE | already there |
| Ubuntu 22.04 | `apt install python3.11` |
| RHEL, Rocky, Alma 9 | `dnf install python3.12` |

## What setup.sh does

The machine decides the layout:

| Your machine | Collector | App | Site |
| --- | --- | --- | --- |
| A Linux host with Docker | on the host | on the same host, next to your other containers | `https://<host>:8743` |
| A Proxmox VE node | on the node | in an LXC container of its own, created by setup.sh | `https://<container>` (port 443) |

It never changes what is already there. Run it again and it keeps `.env`, the collector's settings and the
container, and only updates the code. On a plain host it touches nothing outside veltrix: Docker must already be
installed, and it stops if the port is taken (choose another one with `--port`).

On a **plain host** it installs:

- the collector:
  - its program in `/usr/local/lib/veltrix-collector`;
  - its settings in `/etc/veltrix` and its data in `/var/lib/veltrix`;
  - systemd units `veltrix-collector.*` and `veltrix-requests.*`;
- the app: Docker Compose project `veltrix` in the repository's directory, with its settings in `.env` there.

On a **Proxmox VE node** it installs the collector on the node, as above, and creates a container for the app:

- an unprivileged Debian 13 container, started at boot:
  - with the next free id (`--ctid`);
  - 2 cores, 2 GB of memory;
  - a 16 GB disk on the first active storage for containers (`--storage`: `local-lvm`, `local-zfs`...);
  - DHCP on `vmbr0` (`--bridge`, or a static address with `--ip` and `--gateway`);
- the collector's inventory and request socket mounted into it;
- Docker Engine, installed inside it from Docker's repository;
- its firewall on, with the site reachable from the bridge's network only (`--no-firewall` to manage it yourself).
  The Proxmox firewall applies once it is turned on for the datacenter.

VMs are read only when they carry the Proxmox tag `veltrix` and run the QEMU guest agent. The SBOMs of their images
also need the restricted key of [collector/vm/](../collector/vm/README.md). LXC containers need nothing installed in
them.

## First login

Install the site's certificate on the devices that open it ([below](#certificate)), open the site's address, log
in, and set up an authenticator app with the QR code shown: from then on every login asks for its code. Then go
through Configuration ([configuration.md](configuration.md)):

1. **General**: name, language, time zone, time of the nightly check.
2. **Notifications**: the targets, then "Send test to all".
3. **Services**: for each guest, whether the internet reaches it and through which containers. Until then every
   container counts as exposed to the internet. Exceptions to the rules are added here too, container by container.
4. **Rules**: the deploy rules to check.

Then **Run a check now** on the dashboard: the app asks the host for fresh SBOMs and runs Grype. The first run
downloads Grype's database and takes a few minutes.

Coming from another installation: import its configuration (Configuration → Import) and its decisions
([configuration.md](configuration.md#moving-an-installation)).

### Check that it works

- Dashboard: the collector's last round is a few minutes old and no error is shown.
- Monitoring: every guest and container of the host is listed.
- Notifications: the test message has a delivery for each target.
- `docker compose ps` in the app's directory: every service `healthy`.

## Certificate

Caddy signs the site with its own local CA. setup.sh copies its root certificate next to itself as
`veltrix-root.crt`. Install it once on every device that opens the site; on a phone, search "certificate" in the
settings. To copy it again, in the app's directory:

```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt veltrix-root.crt
```

## Updates

```sh
cd /opt/veltrix && git pull && sudo ./setup.sh
```

It updates the collector, then builds the app with every security check. A finding stops the update there, and the
running containers stay as they are. Run it regularly, weekly or from a timer: each build also takes the day's
fixes of the system packages. On a machine dedicated to Veltrix, `deploy/deploy_update.sh --prune-all` in the app's
directory also deletes every image no container uses.

## Settings by hand

setup.sh writes `.env` once, from `.env.example`. To change the address later, edit these together, then run
`docker compose up -d`:

| Variable | Value |
| --- | --- |
| `SITE_ADDRESS` | how browsers reach the site, with its port unless 443: `https://10.0.0.5:8743` |
| `HTTPS_PORT` | the same port |
| `ALLOWED_HOSTS`, `CSRF_TRUSTED_ORIGINS` | the same host: `10.0.0.5` and `https://10.0.0.5:8743` |
| `TLS_DEFAULT_SNI` | the host alone: `10.0.0.5` (browsers send no SNI to an IP address) |
| `NOTIFICATIONS_ENABLED` | `False` archives the notifications without sending them: a trial run |

`SECRETS_KEY` encrypts the notification targets in the database. Never change it by hand: `.env.example` explains
how to rotate it.

## Backups

Back up `.env` and a dump of the database. `.env` holds `SECRETS_KEY`: without it the notification targets can't be
read. To dump the database, from the app's directory:

```sh
docker compose exec -T db pg_dump -U veltrix -Fc veltrix > veltrix-$(date +%F).dump
```

Grype's database is not worth a backup: it is downloaded again. Decisions can also be kept as CSV
(`export_decisions --all`) and the configuration as YAML (Configuration → Export).

To restore on a new installation with the same `.env`: install as above, then

```sh
docker compose exec -T db pg_restore -U veltrix -d veltrix --clean --if-exists < veltrix-<date>.dump
```

## Uninstall

- The app: `docker compose down -v` in its directory (`-v` deletes its data). On Proxmox VE, delete its container.
- The collector: `collector/install.sh --uninstall` (`--purge` also deletes its settings and data).
