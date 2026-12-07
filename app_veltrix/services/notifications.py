"""Sending notifications through Apprise, and archiving every message with its delivery to each target.

Where notifications go is a list of targets (NotificationTarget), set up by the staff in Configuration ->
Notifications with the fields of their kind (services.notification_kinds); the app builds each Apprise URL. Each
target has
- its format, decided by its kind: `html` gets the whole message (the HTML report: for email), `text` a short text
  with a link to the app (for chats: Telegram, ntfy, Discord, Matrix...);
- the events it receives (`morning_report`, `monitoring`, `versions`).
So a notification is two sendings: the HTML one to the `html` targets of the event, the short one to the `text`
targets. Each target is sent to on its own, so the archive records the result of each.

Nothing raises: a failure is archived on its delivery. A notification counts as sent when at least one target
took it. Archived errors never contain a secret: targets are named in Apprise's privacy form.

# MARK index: Targets, Sending, Text
"""

import json
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import NotificationKind
from app_veltrix.models import ConfigChange, Delivery, Notification, NotificationTarget, Scan, SiteConfig
from app_veltrix.models.notifications import EVENTS
from app_veltrix.services.configuration import record
from app_veltrix.services.notification_kinds import KINDS, target_format
from app_veltrix.services.secret_box import decrypt, encrypt

logger = logging.getLogger(__name__)

FORMATS = ("html", "text")
EVENT_TAGS = tuple(value for value, _ in EVENTS)
#: Length of the short text (Telegram allows 4096 characters, ntfy 4096 bytes).
SHORT_LENGTH = 1200

# MARK: Targets


@dataclass
class Target:
    """One target ready to send, as the pages and the archive may show it."""

    row: NotificationTarget
    service: str
    url: str  # privacy form: no password, no token
    format: str
    server: object = field(repr=False)

    @property
    def index(self) -> int:
        return self.row.pk

    @property
    def events(self) -> list[str]:
        return list(self.row.events)

    def receives(self, kind: str) -> bool:
        return kind == NotificationKind.TEST or kind in self.row.events


class TargetsError(ValueError):
    """Settings that don't make a working target: the message says why, without secrets."""


def _privacy_url(server) -> str:
    return server.url(privacy=True).split("?", 1)[0][:512]


def server_for(kind: str, values: dict):
    """The Apprise server of a target's settings; TargetsError if Apprise doesn't take them."""
    import apprise  # loaded only when notifications are configured or sent

    if kind not in KINDS:
        raise TargetsError(_("unknown kind %(kind)s") % {"kind": kind})
    try:
        url = KINDS[kind].build(values)
    except (KeyError, ValueError, TypeError) as exc:
        raise TargetsError(_("incomplete settings")) from exc
    with apprise.LogCapture(level=logging.WARNING, fmt="%(message)s") as log:
        service = apprise.Apprise()
        added = service.add(url)
    if not added or len(service) != 1:
        problem = log.getvalue().strip().splitlines()
        reason = redact_text(problem[-1], [url]) if problem else ""
        raise TargetsError(_("the settings are not accepted%(reason)s") % {"reason": f": {reason}" if reason else ""})
    return service[0]


def settings_of(row: NotificationTarget) -> dict:
    return json.loads(decrypt(row.config)) if row.config else {}


def target_of(row: NotificationTarget) -> Target:
    """The row ready to send (raises SecretError or TargetsError)."""
    values = settings_of(row)
    server = server_for(row.kind, values)
    return Target(row, server.service_name, _privacy_url(server), target_format(row.kind, values), server)


def summary(row: NotificationTarget) -> str:
    """What the target is, without secrets (for the pages and the history)."""
    try:
        values = settings_of(row)
        return KINDS[row.kind].summary(values) or _privacy_url(server_for(row.kind, values))
    except Exception:  # an unreadable target is still listed, so it can be fixed or deleted
        return _("settings unreadable: enter them again")


def format_of(row: NotificationTarget) -> str:
    """html or text (an unreadable "Other" target: text, what it would most likely be)."""
    try:
        return target_format(row.kind, settings_of(row) if row.kind in KINDS and not KINDS[row.kind].format else {})
    except Exception:  # unreadable settings: summary() says so
        return "text"


def describe(row: NotificationTarget) -> dict:
    """The target for the history: never a secret."""
    kind = KINDS.get(row.kind)
    return {
        "name": row.name,
        "kind": str(kind.label) if kind else row.kind,
        "to": summary(row),
        "events": list(row.events),
        "enabled": row.enabled,
    }


@transaction.atomic
def save_target(
    row: NotificationTarget | None,
    *,
    name: str,
    kind: str,
    values: dict,
    events: list[str],
    enabled: bool = True,
    user=None,
) -> NotificationTarget:
    """Creates or changes a target after checking that Apprise takes it; records the change (without secrets)."""
    server_for(kind, values)
    before = describe(row) if row else None
    row = row or NotificationTarget(kind=kind)
    row.name, row.kind, row.events, row.enabled = name.strip(), kind, list(events), enabled
    row.config = encrypt(json.dumps(values, sort_keys=True))
    row.updated_at, row.updated_by = timezone.now(), user
    row.save()
    record(
        ConfigChange.Area.NOTIFICATIONS,
        (_("Notification target changed: %(name)s") if before else _("Notification target added: %(name)s"))
        % {"name": row.name},
        before=before,
        after=describe(row),
        user=user,
    )
    return row


@transaction.atomic
def delete_target(row: NotificationTarget, *, user=None) -> None:
    before = describe(row)
    row.delete()
    record(
        ConfigChange.Area.NOTIFICATIONS,
        _("Notification target removed: %(name)s") % {"name": before["name"]},
        before=before,
        user=user,
    )


def ready_targets(only: int | None = None) -> tuple[list[Target], list[str]]:
    """The enabled targets (or the one numbered `only`, even disabled) ready to send, and the problems of those
    that aren't (without secrets)."""
    rows = (
        NotificationTarget.objects.filter(pk=only)
        if only is not None
        else NotificationTarget.objects.filter(enabled=True)
    )
    targets, problems = [], []
    for row in rows:
        try:
            targets.append(target_of(row))
        except Exception as exc:  # one broken target doesn't stop the others
            problems.append(f"{row.name}: {exc}")
    return targets, problems


# MARK: Sending


def notify(
    *,
    subject: str,
    text: str,
    kind: NotificationKind,
    html: str = "",
    scan: Scan | None = None,
    link: str = "",
    only: int | None = None,
) -> Notification:
    """Sends to the targets that receive `kind` (a test: every enabled target, or the one numbered `only`) and
    archives it."""
    config = SiteConfig.load()
    subject = f"{config.subject_prefix} {subject}".strip()
    notification = Notification.objects.create(
        kind=kind, scan=scan, subject=subject, text=text, html=html, short=short_text(text, link)
    )

    def stop(reason: str) -> Notification:
        notification.error = reason
        notification.save(update_fields=["error"])
        return notification

    if not settings.NOTIFICATIONS_ENABLED:
        return stop(_("sending turned off (NOTIFICATIONS_ENABLED=False): archived only"))
    targets, problems = ready_targets(only)
    targets = [t for t in targets if t.receives(kind)]
    if not targets:
        reason = _("no target for this event (Configuration → Notifications)")
        return stop("\n".join([reason, *problems]))
    failures = list(problems)
    for target in targets:
        delivery = deliver(notification, target)
        if not delivery.sent:
            failures.append(f"{target.service} {target.url}: {delivery.error}")
    notification.sent = len(failures) - len(problems) < len(targets)
    notification.error = "\n".join(failures)
    notification.save(update_fields=["sent", "error"])
    return notification


def deliver(notification: Notification, target: Target) -> Delivery:
    import apprise

    delivery = Delivery(
        notification=notification,
        destination=target.row,
        service=target.service,
        target=target.url,
        format=target.format,
    )
    if target.format == "html" and notification.html:
        body, body_format = notification.html, apprise.NotifyFormat.HTML
    elif target.format == "html":
        body, body_format = notification.text, apprise.NotifyFormat.TEXT
    else:
        body, body_format = notification.short, apprise.NotifyFormat.TEXT
    one = apprise.Apprise()
    one.add(target.server)
    try:
        with apprise.LogCapture(level=logging.WARNING, fmt="%(message)s") as log:
            ok = one.notify(title=notification.subject, body=body, body_format=body_format)
        if not ok:
            raise RuntimeError(log.getvalue().strip()[-500:] or _("the service didn't accept the notification"))
        delivery.sent = True
        logger.info("notification sent to %s: %s", target.url, notification.subject)
    except Exception as exc:  # any failure of a target: archived, the others still get it
        delivery.error = redact(f"{exc}", target.server)[:2000]
        logger.warning("notification not sent to %s: %s", target.url, delivery.error)
    delivery.save()
    return delivery


def redact_text(text: str, urls: list[str]) -> str:
    """`text` without the parts of `urls` that look secret (6 characters or more)."""
    for url in urls:
        for part in sorted(set(re.split(r"[/:@?&=#,]+", unquote(url))), key=len, reverse=True):
            if len(part) >= 6:
                text = text.replace(part, "****").replace(quote(part, safe=""), "****")
    return text


def redact(text: str, server) -> str:
    """`text` without the target's secrets: its full URL replaced by the privacy form, and its secret parts."""
    full, private = server.url(privacy=False), server.url(privacy=True)
    text = text.replace(full, private).replace(full.split("?", 1)[0], private.split("?", 1)[0])
    # What the privacy form hides (passwords, tokens, keys), wherever else it appears.
    for part in sorted(set(re.split(r"[/:@?&=#,]+", unquote(full))), key=len, reverse=True):
        if len(part) >= 6 and part not in private:
            text = text.replace(part, "****").replace(quote(part, safe=""), "****")
    return text


# MARK: Text


def short_text(text: str, link: str = "") -> str:
    """The beginning of the message, cut at a line, and the link to the app."""
    short = text.strip()
    if len(short) > SHORT_LENGTH:
        cut = short.rfind("\n", 0, SHORT_LENGTH)
        short = short[: cut if cut > SHORT_LENGTH // 2 else SHORT_LENGTH].rstrip() + "\n…"
    address = link or settings.SITE_ADDRESS
    return f"{short}\n\n{address}" if address else short


def site_link(path: str) -> str:
    return f"{settings.SITE_ADDRESS.rstrip('/')}{path}" if settings.SITE_ADDRESS else ""
