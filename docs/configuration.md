# Configuration

Two places, split on purpose:

- **`.env`** of the app: infrastructure and keys (database, addresses, `SECRETS_KEY`, where the collector's files
  are). Only whoever administers the machine changes it. See [install.md](install.md#settings-by-hand).
- **Configuration pages** of the app (every user reads them, staff users change them): everything about *your*
  site. Stored in the database with a history: every change records who, when, the old value and the new one
  (Configuration → General → Log of the changes). Declarations and exceptions are revoked, never deleted.

The collector has its own small file on the host, `/etc/veltrix/collector.toml` ([collector.md](collector.md)): what
the app must not be able to change, such as which VMs to enter.

## General

The page has one card per group, each saved on its own. *What to report* offers three presets (only the urgent:
KEVs and critical; recommended: KEVs, critical and high; everything with a fix: down to low, always with a fix)
and *Custom*, which shows the three fields below.

| Field | Default | |
| --- | --- | --- |
| `name` | `veltrix` | shown in the pages, and as `[name]` at the start of every notification's subject |
| `not_analyzed` | empty | what the checks don't cover, written in every report (e.g. "the Home Assistant OS VM") |
| `time_zone` | `UTC` | pages, notifications, and the time of the nightly check |
| `language` | `en` | `en` or `it`: pages and notifications |
| `report_kev` | `true` | always report vulnerabilities in CISA's KEV list (exploited in the wild), at any severity |
| `report_min_severity` | `high` | and the others from this severity up: `critical`, `high`, `medium`, `low` |
| `report_fixed_only` | `true` | the others only when a fixed version exists |
| `nightly_time` | `05:00` | SBOMs, Grype, compliance, morning report |
| `versions_every_hours` | `6` | check of the registries for new versions of the images in use |
| `monitoring_every_minutes` | `5` | comparison of guests and containers with the previous round (1 to 30) |
| `version_alerts` | `false` | notify new versions of internet-exposed images at once (the others wait for the morning) |

What is reported is a filter on the notifications, not on the analysis: the Vulnerabilities page shows every
finding.

### Labels

Only for self-built images: who runs only official images can leave this alone. Labels on an image or container
tell Veltrix what it can't see by itself. Veltrix reads fixed names under a list of prefixes, `veltrix` by default
(`label_prefixes` in the YAML file; on the page, one row each with "+ Add a prefix"):

| Label | Meaning |
| --- | --- |
| `<prefix>.ignore` | a throw-away container (a build, a one-off job): never monitored or checked |
| `<prefix>.exception.<rule>` | the container is exempt from that rule (`healthcheck`, `pinned-tag`, …); the value is the reason |
| `<prefix>.sbom.distro` | the real distribution (`debian:12`) when the image's `/etc/os-release` names the wrong one |
| `<prefix>.sbom.add` | software the analysis can't see (built from source, copied in), added to the SBOM: `ffmpeg 9.1, node 22.11.0` |
| `org.opencontainers.image.base.name` | always read: the official image yours is built on, whose new versions to follow |

Older names still read, so images built before keep working: `<prefix>.grype-distro` (as `sbom.distro`) and
`<prefix>.ffmpeg` (as `sbom.add: ffmpeg <version>`).

A decision limited to a version (`1.2.3`) also holds for its rebuilds: the same version followed by numbers after a
dash (`1.2.3-20261205`, `1.2.3-20261205-2`), not for `1.2.3-rc1` or `1.2.3-alpine`.

The SBOM adjustments happen in the app, on a copy, just before Grype: the collector's SBOMs stay as Syft wrote them.

## Services: exposure, exceptions, ignored containers

The Services page shows every guest of the inventory with its containers, and everything declared about them: how
the guest is reached from the internet, the rules each container meets, the exceptions. A filter keeps only the
containers not declared, not compliant, with exceptions, or ignored.

### Exposure

How reachable each container is ranks its findings: a critical vulnerability on a service open to the internet
comes before the same one on a LAN-only service. **Exposure is declared, never guessed.** For each guest, one answer
to "can the internet reach this guest?":

- **no**: every container is `lan`;
- **yes, through some of its containers**: the entry points you choose (e.g. its reverse proxy) are `internet`, the
  others **indirect**: whoever gets into an entry point reaches them;
- **yes, all its containers**: every container is `internet`;
- **not declared**: every container counts as **exposed to the internet**, and the reports say "not declared".

In the YAML file each answer is a list of declarations: the guest's own (`guest`, `level`: `lan` for "no" and
"through", `internet` for "all", `reason`) plus one per entry point (`guest`, `container`, `level: internet`). A
container is named by its Compose `project/service`, so a recreated container keeps its declaration, or by its name
if Compose didn't start it.

**Keep it true.** The app can't see your router, your reverse proxy or your tunnels. When you publish a service,
declare it in the same step. A guest declared "no" and later published stays "no" until you change it
([limits.md](limits.md)).

### Post-quantum key exchange

The rule `pq-key-exchange` reads what the collector measured ([collector](collector.md#key-exchange)) on the ports
each container publishes:

- classic key exchange only (no ML-KEM) on a container the internet reaches, or not declared: **a violation**;
- the same on the local network or on an indirect container: a warning (parameter `warn_lan`, on by default);
- a port not measured yet, or a TLS server that answers only to a name, on an exposed container: a warning;
- plain HTTP and ports the host can't reach are listed, never judged.

The SSH server of each guest is shown on its card in Services, and a classic one is a warning line in the report.

Under every result that isn't post-quantum, the Services page has a **How to fix it** (or **What it means**) panel
with the command or configuration to copy, filled in with the real guest and port; the report adds one short line.
In short:

| Result | What to do |
|---|---|
| TLS, classic only | Update the image to one built on a TLS library with ML-KEM (OpenSSL 3.5+, e.g. a Debian 13 or Alpine 3.22 base; Go 1.24+; BoringSSL; recent rustls), or stop publishing the port and go through a reverse proxy that has it (Caddy 2.10+). Or an exception with a reason and an end date. |
| TLS, answers only to a name | On the host, `[key_exchange] server_names = { "vm120:443" = "cloud.example.org" }` in `/etc/veltrix/collector.toml`. |
| Not reachable from the host | Nothing, if on purpose (a firewall, a loopback binding). What clients see of a proxied service is the proxy's port. |
| SSH, classic only | OpenSSH 9.0+ on the guest (9.9+ for ML-KEM), or `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` in `sshd_config`, then `sshd -t && systemctl reload ssh`. |
| Not measured | Update the collector (`install.sh`, version 0.2.0 or later) and keep `[key_exchange] enabled = true`. |
| The host can't measure | OpenSSL 3.5 or later on the host (Debian 13, Proxmox VE 9). |

Check a port by hand from the host:
`openssl s_client -connect 10.0.0.5:443 -servername cloud.example.org </dev/null 2>&1 | grep -E "Negotiated|Temp Key"`.

### Notifications

A list of destinations, each added with a form: choose the kind, then fill in its fields. Nothing to write by
hand: the app builds the address for [Apprise](https://github.com/caronc/apprise), which does the sending.

| Kind | Fields | Receives |
| --- | --- | --- |
| Gmail | address, [app password](https://myaccount.google.com/apppasswords), send to (optional) | the whole report (HTML) |
| Outlook / Microsoft 365 | address, app password, send to (optional) | the whole report (HTML) |
| Email (other server) | SMTP server, security, port, username, password, from, to | the whole report (HTML) |
| Telegram | bot token, chat id | a summary with the link to the app |
| ntfy | server (empty: ntfy.sh), topic, access token (optional) | a summary with the link to the app |
| Discord, Slack | webhook address | a summary with the link to the app |
| Matrix | server, username, password, room | a summary with the link to the app |
| Other (Apprise address) | any [Apprise address](https://github.com/caronc/apprise/wiki), and the content | your choice |

For each destination: which events it receives (morning report, monitoring, new versions of exposed images), and
whether it is enabled. The address is checked when saved. Passwords and tokens are encrypted in the database with
`SECRETS_KEY` and never shown again: left empty on a change, they stay as they are. *Send test* sends a test message
to one destination and shows the result in place. Every notification is archived with its delivery to each
destination, failed ones with their error; the archive names destinations without their secrets.

Every subject starts with the site name in brackets: `[name]`.

With `NOTIFICATIONS_ENABLED=False` in `.env` notifications are only archived: for a trial run next to another system.

## Export and import

In the *Backup of the configuration* card at the bottom of Configuration → General, *Download (YAML)* saves the
whole configuration: General, Exposure, Rules, Images, Exceptions. Notification targets are not in it (they hold
secrets). *Restore from a file* makes the configuration equal to a file: fields
and rules set, declarations and exceptions not in the file revoked, missing ones added, all recorded in the
history. All or nothing: a file with an error changes nothing.

```yaml
format: veltrix-config
version: 1
site:
  name: Home lab
  time_zone: Europe/Rome
  language: en
  nightly_time: "05:00"
exposure:
  - target: container
    guest: ct110
    pattern: proxy
    level: internet
    reason: reverse proxy, ports 80 and 443 forwarded by the router
  - target: image
    guest: "*"
    pattern: postgres
    level: lan
    reason: databases are never published
rules:
  pinned-tag:
    params: {require_digest: true}
  persistent-data:
    enabled: false
exceptions:
  - container: watchtower
    rules: [unprivileged]
    reason: needs the Docker socket
    expires_on: 2027-06-30
```

Fields left out of `site` keep their value; rules left out keep their settings.

## Moving an installation

```sh
# on the old one
docker compose exec -T web python manage.py export_decisions --all > decisions.csv
# Configuration -> General -> Download (YAML)

# on the new one
# Configuration -> General -> Restore from a file, then Configuration -> Notifications (targets are not exported)
docker compose exec -T web python manage.py import_decisions - < decisions.csv
```

Guest ids must match: if they changed, `move_decisions` and a find-and-replace on the YAML fix them. To move
everything at once instead, restore a database dump ([install.md](install.md#backups)).

How checks, decisions and reports work: [readmes/domain.md](../readmes/domain.md).
