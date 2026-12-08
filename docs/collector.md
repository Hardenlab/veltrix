# The collector

The collector runs on the host, as root, and writes what it measures into a directory that the app's worker
mounts read-only ([format](inventory-format.md)). It also answers the app's requests on a Unix socket, from a
closed list (today only `sbom`). The app never gets access to the host, to the hypervisor or to Docker.

It is plain Python (3.11 or later, standard library only) plus [Syft](https://github.com/anchore/syft) for SBOMs and
[sbom-enrich](https://github.com/Hardenlab/sbom-enrich) (also standard-library Python) for the native code Syft can't
see.

## Which provider

| Your machine | `provider` | Guests in the inventory |
|---|---|---|
| Linux with Docker installed directly | `host` | one guest, `host` |
| Proxmox VE node | `proxmox` | every VM (`vm<id>`) and LXC container (`ct<id>`) of the node |

On Proxmox:

- **LXC containers** are entered with `pct exec` when running. Nothing needs to be installed in them.
- **VMs** are listed always. They are entered only when they carry the Proxmox tag `veltrix` (setting `vm_tag`) and
  run the QEMU guest agent. SBOMs of their images need a restricted SSH key: see [collector/vm/](../collector/vm/README.md).
  An appliance VM you can't enter (e.g. Home Assistant OS) stays listed but not inspected: say so in the app's
  General settings, under "not analysed".
- **Cluster**: each node lists only its own guests and the round says so; v1 supports one node per installation.

Not covered (and said in every report): the packages of the host's and guests' own operating systems. A
system container or a VM is a whole system, not an image.

## Install

From a copy of this repository on the host:

```sh
sudo ./collector/install.sh                       # provider guessed: proxmox on a PVE node, host otherwise
sudo ./collector/install.sh --socket-uid 101001   # app in an unprivileged LXC container (see below)
```

It installs, idempotently (run it again to update):

- `/usr/local/lib/veltrix-collector/` (the code, Syft and sbom-enrich's wheel, whose downloads are checked against
  SHA-256 sums in `install.sh`), `/usr/local/sbin/veltrix-collector`;
- `/etc/veltrix/collector.toml`, from [collector.toml.example](../collector/collector.toml.example), only if
  missing: it is yours afterwards;
- `/var/lib/veltrix/inventory` (read by the app) and `/var/lib/veltrix/work` (image archives while Syft reads them,
  deleted right after: it needs room for the largest image);
- systemd units: `veltrix-collector.timer` (a round every 5 minutes), `veltrix-collector-sbom.service` (started on
  request), `veltrix-requests.socket` and `veltrix-requests@.service`.

Remove with `sudo ./collector/install.sh --uninstall` (`--purge` also removes settings and data).

## Key exchange

Once a day (`max_age_hours`) the collector checks, from the host, whether the services agree on their keys with a
post-quantum hybrid, so traffic recorded today can't be decrypted by a quantum computer later:

- **TLS**: every TCP port a running container publishes, with the host's `openssl s_client`. It needs OpenSSL 3.5
  or later on the host (Debian 13, Proxmox VE 9), which offers `X25519MLKEM768` first: the group the server picks
  is the answer. With an older OpenSSL the round reports it and judges nothing.
- **SSH**: port 22 of every running guest, reading the methods the server offers (`mlkem768x25519-sha256`,
  `sntrup761x25519-sha512` are post-quantum). Nothing is logged in.

Only what was measured is judged: a port the host can't reach (a firewall, a loopback binding) is `unreachable`,
plain HTTP is `no-tls`, never `classic`. A reverse proxy that answers only to a name is `needs-name`: give the name
in `/etc/veltrix/collector.toml`:

```toml
[key_exchange]
server_names = { "vm120:443" = "cloud.example.org" }
```

Turn it off with `enabled = false`: the inventory then has no `key_exchange` and the reports say it wasn't
measured. The app judges the results with the rule *Post-quantum key exchange* ([configuration](configuration.md#post-quantum-key-exchange)).

## Connect the app

The worker needs two mounts (`compose.yaml`, variables in `.env`):

| In the worker | On the machine running the app | `.env` |
|---|---|---|
| `/inventory` (read-only) | `/var/lib/veltrix/inventory` | `INVENTORY_HOST_DIR` |
| `/run/veltrix-requests` | `/run/veltrix-requests` | `REQUESTS_HOST_DIR` |

**App on the same host** (provider `host`): the defaults work. The socket must belong to the worker's uid
(1001, the default of `--socket-uid`).

**App in an LXC container on Proxmox**: bind-mount both host directories into the container, then into the
worker. For example, for container 108:

```sh
pct set 108 -mp0 /var/lib/veltrix/inventory,mp=/srv/veltrix/inventory,ro=1
pct set 108 -mp1 /run/veltrix-requests,mp=/srv/veltrix/requests
```

and in the app's `.env`: `INVENTORY_HOST_DIR=/srv/veltrix/inventory`, `REQUESTS_HOST_DIR=/srv/veltrix/requests`.
Not under `/run` inside the container: its systemd mounts a tmpfs there, hiding the bind mount. In an
unprivileged container the worker's uid 1001 is seen by the host as 100000 + 1001: install with
`--socket-uid 101001` (or your id map's offset + 1001).

**App in a VM or on another machine**: not supported in v1 (the inventory and the socket are local files).

## Check

```sh
systemctl list-timers veltrix-collector.timer
journalctl -u veltrix-collector -n 20          # "7 guests, 18 containers", then any error
journalctl -u veltrix-collector-sbom -n 20     # last SBOM round
journalctl -u 'veltrix-requests@*' -n 20       # requests of the app
```

Errors of a round are also in `inventory.json` and shown by the app (monitoring and checks pages).

## Security

- The collector exports facts only: never a container's environment or command, nor labels whose name suggests
  a secret.
- Images are untrusted content. Syft, then sbom-enrich, read the saved image as a throw-away user (systemd
  `DynamicUser`), without network, with a read-only system, a memory limit (`[sbom] memory_max`) and a time limit.
  Both only read files: nothing from the image is run.
- The request socket accepts one connection at a time, from the worker's uid only, and runs only the requests of
  its closed list.
- VM access for SBOMs: a key that can only run `save <image id>`, only from the host.
