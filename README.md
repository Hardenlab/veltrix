<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.png">
    <img src="docs/images/logo-light.png" width="180" alt="Veltrix logo: a corgi detective with a magnifying glass">
  </picture>
</p>

<h1 align="center">Veltrix</h1>

<p align="center">
  <a href="https://github.com/Hardenlab/veltrix/actions/workflows/ci.yml"><img src="https://github.com/Hardenlab/veltrix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
</p>

**A security assistant for your home server or small lab.** Veltrix watches the Docker containers of a Linux host,
or of the containers and VMs of a Proxmox VE node, and tells you every morning what needs your attention:

- **Vulnerabilities** in the images you run: actively exploited ones (KEV) first, then those you choose by
  severity, with a decision for each one (fix, accept, not affected) and a reminder when it expires.
- **New versions** of those images, as soon as their registry has them; at once by email for the exposed ones.
- **Deploy rules**: compose, pinned tags, memory limits, health checks, no privileges, restart policy,
  persistent data. You pick which rules apply and add reasoned exceptions.
- **Post-quantum key exchange**: whether TLS and SSH agree on their keys with a hybrid (ML-KEM), measured from the
  host as a client would see them, with the command to fix it when they don't.
- **Changes**: a guest or a container appears, stops, restarts or turns unhealthy, every 5 minutes.
- **Notifications** by email (the full report) and on Telegram, ntfy, Matrix, Discord and many more (a short
  summary with a link), through [Apprise](https://github.com/caronc/apprise).

It runs entirely on your machine, needs no account anywhere, and the web app never gets access to the host.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/screenshots/dashboard-light.png">
  <img src="docs/images/screenshots/dashboard.png" alt="The Veltrix dashboard: vulnerabilities to decide, the last notification and the latest changes of the containers">
</picture>

## Install

```sh
git clone https://github.com/Hardenlab/veltrix.git /opt/veltrix
sudo /opt/veltrix/setup.sh
```

One command for both parts, on a Linux host with Docker or on a Proxmox VE node. It asks for the address and port
of the site, generates every password and key, builds the app through its security checks and starts it. Details,
requirements and supported systems: [docs/install.md](docs/install.md).

```mermaid
flowchart TD
    start([sudo ./setup.sh]) --> pve{Proxmox VE node?}
    pve -- no --> host[Collector on the host]
    host --> env1[".env with random keys<br/>site on port 8743"]
    env1 --> app1[Build with security checks<br/>and start the app]
    pve -- yes --> node[Collector on the node]
    node --> ct["New LXC container<br/>next free id · first active storage<br/>Debian 13 · firewall: LAN only"]
    ct --> docker[Docker inside the container]
    docker --> env2[".env with random keys<br/>site on port 443"]
    env2 --> app2[Build with security checks<br/>and start the app]
    app1 & app2 --> admin[First administrator] --> done([Open the site, scan the QR code,<br/>go through Configuration])
```

Run it again after `git pull` to update: it never changes what is already set up.

## A look inside

**Vulnerabilities** of the images in use, with their exposure and where each one stands:

<img src="docs/images/screenshots/vulnerabilities.png" alt="Vulnerabilities list with severity, exposure and state">

**The morning report**: what is new, what is still to decide, what expired, the rules.

<p align="center"><img src="docs/images/screenshots/morning-report.png" width="640" alt="The morning report email"></p>

**Services**: for each guest, what the internet reaches and the rules each container meets. Here a port that agrees
on classic keys only, with what it means and the command to check the fix:

<img src="docs/images/screenshots/services-hint.png" alt="A guest's card on the Services page: exposure, SSH key exchange, the rules of each container and how to fix a classic-only TLS port">

Screenshots from a real home server; addresses are blurred.

## How it works

Two parts, on two sides of a trust boundary. The **collector** on the host measures, and never decides. The **web
app** decides with you, and never touches the host: it reads the collector's files from a read-only mount and may
ask the host for one thing only, new SBOMs, over a socket with a closed list of requests.

```mermaid
flowchart TB
    browser(["Your browser<br/>password + TOTP code"])
    outside(["Registries · Grype database<br/>Email · Telegram · ntfy · ..."])

    subgraph app["Web app · Docker Compose · LAN only"]
        appcore["Caddy → Django → PostgreSQL<br/>Celery worker and schedule: Grype, rules,<br/>decisions, reports, notifications"]
    end

    subgraph host["Host · Linux with Docker, or a Proxmox VE node"]
        guests["Guests and containers<br/>LXC · VMs · Docker"]
        collector["Collector<br/>every 5 minutes"]
        socket{{"Request socket<br/>closed list: sbom"}}
        syft["Syft<br/>throw-away user, no network"]
        files[("Inventory and SBOMs")]
        guests --> collector --> files
        socket --> syft --> files
    end

    browser -->|HTTPS| appcore
    appcore --> outside
    files -.->|read-only mount| appcore
    appcore -->|"ask: sbom"| socket
```

**What it can see** is what the collector measures: containers, images, digests, users, privileges, mounts,
health checks, limits, published ports, key exchange. **What only you can say** is declared in the web app, with a
history of every change: whether the internet reaches a guest and through which containers, which rules apply,
the exceptions, the decisions on each vulnerability. A container you haven't declared yet counts as exposed to the
internet, so the report stays on the safe side.

## A day with Veltrix

```mermaid
sequenceDiagram
    autonumber
    participant C as Collector (host)
    participant W as Worker (app)
    participant R as Registries
    participant Y as You

    loop every 5 minutes
        C->>C: inventory round (guests, containers, ports)
        W->>W: compare with the last state
        W-->>Y: changes, if any (a container stopped, unhealthy...)
    end
    loop every 6 hours
        W->>R: newer tags of the images in use?
        W-->>Y: new versions of exposed images, at once
    end
    Note over C: once a day: TLS and SSH key exchange measured
    Note over W: nightly, 05:00 by default
    W->>C: ask for new SBOMs (request socket)
    C->>C: Syft on every image in use
    W->>W: Grype on the SBOMs, rules, decisions
    W-->>Y: morning report: what is new, what to decide, what expires
    Y->>W: decide (fix by a date, accept, not affected)
```

Every vulnerability stays on the list until someone decides on it:

```mermaid
stateDiagram-v2
    direction LR
    [*] --> New: first seen
    New --> ToDecide: reported in the morning email
    ToDecide --> ToFix: decision
    ToDecide --> Accepted: decision, with a reason
    ToDecide --> NotAffected: decision, with a reason
    ToFix --> [*]: fixed image deployed
    ToFix --> ToDecide: decision expired
    Accepted --> ToDecide: decision expired
    NotAffected --> ToDecide: decision expired
```

A decision can hold until a date or a version, follows an image through its rebuilds, and can be revoked: the
history keeps it.

## Hardened images: Hardenlab

Official images often carry vulnerabilities that already have a fix: an old package of their base, a Go binary
built with an old standard library. [Hardenlab](https://github.com/Hardenlab/hardened-images) is the lab next to
Veltrix that rebuilds them: it starts from the official image, upgrades or rebuilds what is vulnerable, drops
root, and publishes the result only when its scan finds nothing high or critical with a fix left. Each image ships
with a report of what remains and why, a signed build provenance, and an OpenVEX document for the residuals.

Veltrix itself runs on three of them (PostgreSQL, Redis, Caddy), and they can replace the official images of your
own services too. The two work together:

```mermaid
flowchart TB
    official(["Official image<br/>postgres:19.0-alpine"]) -->|"rebuilt by Hardenlab:<br/>fixes, no root, scan"| hardened(["ghcr.io/hardenlab/postgres<br/>:19.0-20261205"])
    hardened -->|"you pin it in compose<br/>(tag and digest)"| server[["Your server"]]
    server -->|"inventory: label<br/>org.opencontainers.image.base.name"| veltrix["Veltrix"]
    veltrix -->|"follows the official tags:<br/>postgres 19.1-alpine is out"| you(["You: rebuild?"])
    you -->|"add 19.1 to the image's versions file"| hardened
```

- **Updates follow the official image.** A hardened image names the official one it starts from in the standard
  label `org.opencontainers.image.base.name`. Veltrix reads it and checks that image's registry, not Hardenlab's:
  when `postgres:19.1-alpine` is out, the morning report says "new version, decide whether to rebuild it". Nothing
  is rebuilt automatically.
- **Rebuilding is one line.** Add the new version to the image's `versions` file in Hardenlab: its workflow builds,
  scans and tests it, and publishes `19.1-<date>`. Then pin the new tag in your compose file.
- **Decisions survive rebuilds.** A decision limited to version `19.0` also holds for `19.0-20261205` and
  `19.0-20261205-2`. A rebuild to take the day's package fixes doesn't reopen what you already decided.
- **What scanners can't see, Veltrix is told.** Images that carry software built from source (FFmpeg) or name the
  wrong distribution say so in their labels, and Veltrix adds them to the SBOM before Grype reads it, the same way
  Hardenlab's own scan does ([labels](docs/configuration.md#labels)).

The same works for your own images: build them on an official one, set the label, and Veltrix tells you when the
official one moves.

## Commands

Most things happen in the web app. On the machine:

| Where | Command | What it does |
| --- | --- | --- |
| Host | `sudo ./setup.sh` | Install, or update after `git pull` |
| Host | `sudo systemctl start veltrix-collector` | An inventory round now |
| Host | `collector/install.sh --uninstall [--purge]` | Remove the collector (and its data) |
| App directory | `deploy/deploy_update.sh [--prune-all]` | Pull, rebuild through the security checks, restart |
| App directory | `docker compose exec web python manage.py <command>` | The commands below |

| `manage.py` command | What it does |
| --- | --- |
| `run_check` | Vulnerability check now: Grype, analysis, morning report |
| `to_decide [image]` | Vulnerabilities still to decide |
| `decide` | A decision on one or more CVEs of an image |
| `revoke_decision` | Revoke decisions (they stay in the history) |
| `move_decisions` | Carry the decisions of an image over to its new name |
| `export_decisions`, `import_decisions` | Decisions as CSV, for backups and moves |
| `check_versions [--dry-run]` | New versions, one round on the registries |
| `generate_secrets_key`, `rotate_secrets` | The key that encrypts the notification targets |

## Security

A tool that watches your server must not become the easiest way into it:

- the app has **no access to the host or to Docker**: a read-only mount, and one request from a closed list;
- Syft reads images as a **throw-away user without network**, with a memory limit;
- every container of the app runs **without root**, without capabilities, with memory limits; PostgreSQL, Redis
  and Caddy are [hardened images](https://github.com/Hardenlab/hardened-images);
- login needs a **password and a TOTP code**, with lockout after failed attempts; HTTPS only, strict CSP;
- the app's image is **built locally through a security gate**: npm audit, pip-audit, Bandit, Ruff, and Grype on
  the whole image. A finding stops the update and the running version stays.

The site is meant for a private network, never the internet. Details: [docs/security.md](docs/security.md).
Found a vulnerability in Veltrix itself? [SECURITY.md](SECURITY.md).

## Limits

Said plainly, here and in the report:

- **exposure is what you declare**: Veltrix can't see your router, firewall or tunnels;
- the **operating systems** of the host and of the guests are not analysed, only container images;
- Docker only (no Podman yet), on a plain host or one Proxmox VE node, x86-64 or ARM 64-bit;
- a finding is as good as Grype's databases.

All of them: [docs/limits.md](docs/limits.md).

## Documentation

| | |
| --- | --- |
| Install, updates, backups | [docs/install.md](docs/install.md) |
| Configuration: exposure, rules, exceptions, notifications, YAML | [docs/configuration.md](docs/configuration.md) |
| Security model | [docs/security.md](docs/security.md) |
| Limits | [docs/limits.md](docs/limits.md) |
| Collector: providers, settings, key exchange | [docs/collector.md](docs/collector.md) |
| Inventory format (contract between collector and app) | [docs/inventory-format.md](docs/inventory-format.md) |
| How checks, decisions and notifications work | [readmes/domain.md](readmes/domain.md) |
| Development | [readmes/development.md](readmes/development.md) |
| Build security gate, login, CSP | [readmes/security.md](readmes/security.md) |

English and Italian. MIT license.
