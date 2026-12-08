# Limits

What Veltrix doesn't do, or does only as well as what you tell it. Each of these is also said where it matters: in
the reports, in the pages, or in the configuration.

## Exposure is declared, not detected

Veltrix can't see your router, firewall, reverse proxy or tunnels, so it doesn't know what is reachable from the
internet: you say it ([configuration.md](configuration.md#exposure)). The safe default is that an undeclared
container counts as **exposed to the internet**, and the reports say "not declared".

The other side of it: a container you declared **LAN only** and later publish stays LAN-only in Veltrix until you
change the declaration, and its findings are ranked lower than they should be. Make the declaration part of
publishing a service.

## What is analysed

- **Images of the Docker containers** of the host and of its guests: their packages (SBOM by Syft), checked
  every night by Grype against its database (NVD, distribution advisories, GitHub advisories, CISA KEV).
- **Not** the operating system packages of the host, of LXC containers or of VMs: a system container or a VM is a
  whole system, not an image. Use the distribution's own tools (`apt list --upgradable`, unattended upgrades) for
  them.
- **Not** what can't be entered: a VM without the QEMU guest agent, without the `veltrix` tag, or an appliance with a
  closed system (Home Assistant OS, a firewall distribution). It is listed, marked not inspected, and you can name
  it in the General settings, under "not analysed", so that every report repeats it.
- Native code no package manager recorded (libraries bundled in Python wheels or linked into other libraries,
  programs built from source) is identified by [sbom-enrich](https://github.com/Hardenlab/sbom-enrich) on the host:
  from the SBOMs packages ship, ELF package notes, the libraries' names and version strings. It only reads files:
  nothing from an image is run. What it can't identify is listed on the page *Native files not identified*, with
  the services using it: no vulnerability data covers those files. A component can also be declared with a label.
- Images no container uses are not checked: an old image left on disk doesn't count.
- Key exchange is measured from the host, on the ports containers publish and on SSH: a port the host can't reach
  (a firewall), a service published only through a reverse proxy on another guest, or a non-TLS protocol is listed,
  not judged. What your own reverse proxy agrees with clients is measured on its published port.
- Only servers are measured. A post-quantum exchange needs the client too: current browsers have it, but an older
  SSH client (OpenSSH before 9.0) keeps agreeing on classic keys with a server that offers both.

## How good a finding is

Grype matches package versions against databases. Expect false positives (a fix backported by the distribution
without a version change, a vulnerable function you never call) and false negatives (a vulnerability not yet
published, a package Syft didn't see). Decisions exist for the first case: "not affected", with a reason, for an image
and a vulnerability, optionally until a date or for one version only. Nothing helps for the second except time.

## Platforms

- **Collector**: a Linux host with Docker (`host`), or a single Proxmox VE node (`proxmox`). On a cluster each node
  lists only its own guests, and the round says so; one app reads one inventory.
- **Runtimes**: Docker only. Podman, libvirt and Incus are planned as new collector drivers
  ([roadmap](../readmes/roadmap.md)).
- **The app** must run where it can mount the collector's directory and socket: on the host, or in an LXC
  container of it. Not in a VM or on another machine (v1).
- **Architectures**: amd64 and arm64 (Syft's downloads); the app's image builds wherever its base images exist.

## Running it

- One installation per host. No high availability: if the app is down, nothing is checked, and the monitoring of
  the next start reports what it missed (an old inventory, a missed nightly check).
- The nightly check downloads Grype's database (a few hundred MB) and needs the internet, as do the version checks
  and the notifications.
- The site is for a private network: no public access, no single sign-on, no user roles beyond staff and the others.
- Every installation builds its own image (`deploy_update.sh`), so updates follow your schedule, not a published
  image's.
