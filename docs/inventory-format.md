# Inventory format (version 1)

The **collector** runs on the host and measures. The **app** reads what it measured, adds what the user declared in
its configuration pages, and analyses. This file is the contract between the two: a collector for another platform
only has to write these files.

Measured facts only. Nothing in the inventory is a declaration or a choice: exposure to the internet, compliance
rules, exceptions and label conventions live in the app's configuration.

## Layout

The collector writes into one directory, mounted read-only into the app's worker:

```
<inventory dir>/
  inventory.json          guests and containers                        (schema/inventory-v1.json)
  sboms/
    index.json            the SBOMs of the images in use               (schema/sboms-v1.json)
    <image id hex>.json   one SBOM per image, syft-json
  coverage/
    <image id hex>.json   the image's native files nothing identifies  (schema/coverage-v1.json)
```

Every file is replaced atomically (written to a temporary file in the same directory, then renamed): a reader
never sees half a file. Files are readable by the app (0644); nothing in them is secret.

`inventory.json` is rewritten every round of the collector (every few minutes). `sboms/` is rewritten when the app
asks for SBOMs (see [Requests](#requests-to-the-host)): before the nightly check and on demand.

## Versions

Each file names its format and version (`"format": "veltrix-inventory", "version": 1`). The app refuses a format or
a version it doesn't know, with an error shown in its pages, instead of guessing. A new field that doesn't change
the meaning of the others doesn't change the version; the app ignores fields it doesn't know only inside
`details`.

## inventory.json

- `collector`: name, version, `provider` (how guests were found: `host`, `proxmox`; later `libvirt`, `incus`).
- `collected_at`: RFC 3339 with time zone.
- `errors`: what this round could not read. The app reports them.
- `guests`: every guest of the host, running or not.
  - `id`: stable and unique on the host: `host` for a plain machine; `ct<vmid>` and `vm<vmid>` on Proxmox.
  - `kind`: `host`, `vm`, `system-container` (LXC). `state`: `running`, `stopped`, `paused`, `unknown`.
  - `autostart`, `addresses`, `tags`: as the provider reports them. Addresses are informative only: the app
    never derives exposure from them.
  - `runtime`: `docker` (later `podman`), or null. `inspected`: whether the collector looked inside.
  - `containers`, read at `containers_at`. When a round can't read a guest (stopped, error), the collector keeps
    the containers of the last good round with their old `containers_at`: the app knows they are a last known
    state, not a fresh one. A guest that no longer exists disappears with its containers.
  - `details`: provider-specific facts, shown, never used to decide.
- `key_exchange` (absent when the collector doesn't measure it): how each service agrees on its keys, measured from
  the host like any client would ([collector](collector.md#key-exchange)). One entry per endpoint:
  - `service`: `tls` (a TCP port a running container publishes) or `ssh` (port 22 of a running guest);
  - `guest`, `container` (null for SSH), `address`, `port`, `server_name` (if one is configured);
  - `result`: `post-quantum` (a hybrid with ML-KEM, or sntrup for SSH), `classic`, `no-tls`, `needs-name` (the
    server answers only to a name), `unreachable` (firewall, loopback binding), `error`;
  - `detail`: the group or methods agreed, or why there are none; `measured_at`: RFC 3339.
- Containers: what `docker inspect` says, filtered. **Never** the environment, the command, or labels whose name
  suggests a secret (`password`, `secret`, `token`, `key`).

## sboms/index.json

One entry per image in use, keyed by image id: image reference, the guests running it, number of packages, when
the SBOM was made and with which Syft and sbom-enrich versions, how many native files nothing identifies. Images no
longer used lose their SBOM in the next round. The SBOM of an image is made once (the image id is its content), and
again when a new sbom-enrich is installed.

An SBOM is Syft's output plus what [sbom-enrich](https://github.com/Hardenlab/sbom-enrich) identified in the image's
native files (libraries bundled in Python wheels or linked into other libraries, programs built from source); without
sbom-enrich (`sbom_enrich_version` null) it is Syft's alone, and the image has no coverage file. Adjustments decided
by configuration happen in the app, on a copy, just before Grype: the real distribution named by a label when the
image's `/etc/os-release` is wrong, components nothing recognises named by a label.

## coverage/<image id hex>.json

The native (ELF) files of the image that no package record covers and that sbom-enrich couldn't identify: `path`,
and `package` when a Python package bundles the file. No vulnerability data covers them; the app lists them with
the services that use the image.

## Requests to the host

The app never runs anything on the host. When it needs work done (SBOMs now), it asks over a Unix socket that the
host's systemd serves and mounts into the worker:

```
app  -> "sbom\n"
host <- lines of text; the last one starts with "ok" or "error", then the connection closes
```

The host reads one word, keeps only `[a-z_]`, and runs it only if it is in its own closed list (today: `sbom`,
which starts `veltrix-collector-sbom.service`: a fresh inventory round, then the SBOMs). Anything else gets an
error answer. One request at a time. The app treats any last line not starting with "ok" as a failure.

## Security

- The collector runs on the host as root (it must reach the guests) and exports facts only.
- Image content is not trusted: Syft runs as a throw-away unprivileged user, without network, with a read-only
  view of the system and a memory limit.
- The app only reads the inventory and can only ask for the requests of the host's list.
