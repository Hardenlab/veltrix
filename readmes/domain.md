# Domain: vulnerabilities, decisions, checks

## Schedule

Celery beat runs one task every minute, `schedule_tick_task`; `services.schedule` decides from the General settings
(`SiteConfig`, in the site's time zone) what is due: the monitoring (every `monitoring_every_minutes`, 1-30), the
nightly check (at `nightly_time`, caught up within 6 hours if the worker was down) and the version check (every
`versions_every_hours`). `ScheduleState` records the last start of each, so a slot runs once.

## Nightly check

`nightly_check_task` runs the whole chain:

1. Asks the host for new SBOMs (`services.host_requests.ask_host`, Unix socket, see `docs/collector.md`): the collector
   makes a fresh inventory round, then an SBOM of every image in use, only for new image IDs. A failure is an
   error of the check, which goes on with the previous SBOMs.
2. `services.grype.run_grype` updates Grype's database and checks every SBOM, adjusted first from the container
   labels (`services.sbom_adjust`: the real distribution, components Syft can't see such as an FFmpeg built from
   source); the results folder is swapped only when the run is complete.
3. `services.checks.run_check`: compliance (`services.compliance`), reading the results
   (`services.grype.read_results`), analysis (`services.vulnerabilities.analyse`), morning report
   (`services.reports`), notification and archive (`Notification`). Only one check at a time (PostgreSQL advisory
   lock).

The monitoring notifies when the last nightly check is older than 26 hours (and when it comes back).

Reported (General settings): every KEV (CISA list of actively exploited vulnerabilities) at any severity, plus the
vulnerabilities at or above the chosen severity, by default high and critical with a fix in the package.

## Statuses

A `Vulnerability` is a CVE of an image **without its tag**: updating the image keeps the history.

| Status | Meaning | In the email |
| --- | --- | --- |
| new | never reported | detailed, once |
| to decide | reported, no decision | one line per image, **every day** until decided |
| to fix / accepted / not affected | a decision covers it | grouped by decision |
| resolved (`Vulnerability.resolved_on`) | no longer found | listed once; if it comes back it is new again |

"New" becomes "reported" only when the email actually went out (`mark_reported`). The first check ever
(baseline) starts everything as "to decide", without a detailed list.

## Decisions

- `image_pattern` (fnmatch, `*` and `?`) + one CVE, or `*`.
- `*` covers only the vulnerabilities already seen on the day of the decision, and **never a KEV**: KEVs are
  decided one by one.
- Precedence: a decision naming the CVE wins over `*`; among equals the most recent wins.
- Optional expiry: an expired decision no longer applies, the vulnerability goes back to "to decide" and the
  email lists the expired decision.
- Optional version (`Decision.version`, `decide --tag`): the decision holds only while the image runs that tag
  (e.g. "accepted until we install the next release"). With another tag it stops applying exactly like an
  expired one; the same version rebuilt (`<version>-<digits>`, e.g. `1.2.3-20261205`, `1.2.3-20261205-2`:
  `REBUILD_SUFFIX`) keeps it.
- Never deleted: revoked (`revoked_at`, `revoked_by`). A decision or a revocation re-applies at once to the
  latest check (`services.decisions.reclassify_latest_scan`).

## Retention

Checks and their findings: 60 days. `Vulnerability`, `Decision`, `Notification`: kept.

## Monitoring

`monitor_task` (`services.monitoring`): compares a snapshot of the inventory (state of every guest, state and
health of every container not ignored) with the previous round and notifies the changes in one message; also an
inventory older than 30 minutes (and when it recovers), new collector errors, a nightly check older than 26 hours.
State in `MonitorState`, history in `MonitorEvent`.

## New versions of the images in use

`services/versions.py`, on the configured schedule (`version_check_task`) or with "Check now" on the Versions page.
The images come from the inventory: the reference each container uses, or, for an image built on top of an
official one, the official image named by the standard label `org.opencontainers.image.base.name`
(`services.labels`). Images tagged `:local`
without that label, temporary containers and references pinned by digest alone are skipped; a tag pinned to a
digest (`repo:tag@sha256:...`) is read as its tag everywhere (`schemas.split_digest`).

- **Tag with a version** (`2.11.9-alpine`): the registry's tags of the same form (digits may change, everything
  else must match, so no `-beta`, no other suffix) are compared numerically; a higher one opens a
  `NEW_VERSION` update. On the Images page an image can follow only the major in use (`same_major`: postgres
  18.x while 18 runs), for images whose next major version can't be used yet.
- **Tag without a version** (`latest`): the registry digest of the tag is compared with the RepoDigest of the
  copies that run (`Container.digest`); a different one opens a `REPUBLISHED` update. Images built here only
  get the first check (their running copy is ours).

`services/registry.py` speaks the v2 registry API anonymously: tag list (paged) and a HEAD on the manifest (no
pull counted on Docker Hub); the pull token comes from the realm in `WWW-Authenticate`. A registry that fails
(network, 429) is listed as an error of the round and its open updates stay as they are.

An update stays open until the server catches up (higher tag in use, same digest, image no longer used); a newer
one replaces `available` and is news again. The first round ever is the starting point: everything found is
recorded as already reported. With `SiteConfig.version_alerts`: internet-exposed images get one notification at
once (`NotificationKind.VERSIONS`), every open update is listed in the morning report ("[new]" the first time; the
morning email goes out even if the vulnerabilities alone wouldn't send it), and a round older than 26 hours or a
registry error shows among the report's errors. Self-built images say "decide whether to rebuild it": they are
never rebuilt automatically.

## Notifications

Where notifications go is one Apprise configuration (`NotificationSettings`, YAML or text, encrypted with
`SECRETS_KEY`), edited by staff in Configuration -> Notifications. Each target has exactly one format tag, `html`
(the whole message: the HTML report, for email) or `text` (the beginning and a link: for chats), plus the events it
receives (`morning_report`, `monitoring`, `versions`; none = every event). `services.notifications.notify` sends
to each target of the event on its own and archives the message (`Notification`) with one `Delivery` per target,
named in Apprise's privacy form (no password, no token, also in errors and in the history). The subject tag comes
from the General settings. `NOTIFICATIONS_ENABLED=False` archives without sending (trial run next to another
system). `rotate_secrets` re-encrypts after a key change.

## Web pages

| Page | What |
| --- | --- |
| Dashboard (`/`) | counts by status of the latest check, open KEVs, last notification, monitoring |
| Vulnerabilities | findings of the latest check (`?scan=<id>` for an older one), filters, checkboxes for decisions in bulk |
| Detail | packages and paths, where the image runs and how exposed, decisions covering it, history across checks |
| Decisions | list (in force / expired / revoked), new decision with a live preview of what it covers (htmx), revoke, CSV |
| Checks | runs, errors, "Run a check now" (Celery task; refused if another check is running) |
| Notifications | archive with the deliveries; the HTML is served by its own view with a sandbox CSP, in a sandboxed iframe |
| Monitoring | changes noticed by the monitoring |
| Versions | new versions of the images in use (open first), last registry round and its errors, "Check now" |
| Configuration | General (with the configuration backup and its history), Services (exposure, rule results, exceptions, ignored containers, how to fix key exchange), Rules, Images, Notifications; export and import (YAML) |
