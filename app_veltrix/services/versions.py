"""New versions of the images in use, compared with what the server really runs.

Every image reference of the inventory (or, for an image built on top of an official one, the official image named
by its label `org.opencontainers.image.base.name`) is checked
against its registry:

- a tag with a version (`2.11.9-alpine`): is there a higher tag of the same form (`2.11.10-alpine`)? Limited to the
  major in use when the image is set so (ImageSetting.same_major: 18.x while 18.7 runs).
- a tag without a version (`latest`): does the tag point to other content than the copy that runs (its digest)?

What's found becomes an open ImageUpdate, closed by itself when the server catches up. Internet-exposed images get an
email at once, the others go into the morning report. The first round only records the starting point.

# MARK index: Tags, Images in use, Round, Notifications
"""

import logging
import re
from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import ExposureLevel, NotificationKind, UpdateKind
from app_veltrix.models import ImageSetting, ImageUpdate, Notification, SiteConfig, VersionCheck
from app_veltrix.schemas import Inventory
from app_veltrix.services.exposure import Ignored, exposures
from app_veltrix.services.labels import Labels
from app_veltrix.services.notifications import notify, site_link
from app_veltrix.services.registry import ImageRef, RegistryClient, RegistryError, digest_of, parse_reference
from core.dates import short_datetime

logger = logging.getLogger(__name__)

#: Rounds run every 6 hours: older than this means they stopped (reported in the morning email).
CHECK_OVERDUE_AFTER = timedelta(hours=26)

# MARK: Tags

_NUMBER = re.compile(r"\d+")


def tag_shape(tag: str) -> re.Pattern | None:
    """The tags of the same form as `tag` (`2.11.9-alpine` -> `^\\d+\\.\\d+\\.\\d+\\-alpine$`).

    None for tags without a version (`latest`, `stable`).
    """
    if not re.match(r"^v?\d", tag):
        return None
    return re.compile("^" + _NUMBER.sub(r"\\d+", re.escape(tag)) + "$")


def version_key(tag: str) -> tuple[int, ...]:
    return tuple(int(n) for n in _NUMBER.findall(tag))


def newest_tag(tags: list[str], current: str, branch: str | None = None) -> str | None:
    """The highest tag of the same form as `current`, if higher than it; with `branch` (`"18"`), only tags whose
    version starts with it (18.x).
    """
    shape = tag_shape(current)
    if shape is None:
        return None
    prefix = version_key(branch or "")
    candidates = [t for t in tags if shape.match(t) and version_key(t)[: len(prefix)] == prefix]
    best = max(candidates, key=version_key, default=None)
    return best if best and version_key(best) > version_key(current) else None


# MARK: Images in use


def image_key(ref: ImageRef) -> str:
    """How ImageSetting names an image: registry and repository, without tag ("docker.io/library/postgres")."""
    return f"{ref.registry}/{ref.repository}"


def major_of(tag: str) -> str | None:
    numbers = version_key(tag)
    return str(numbers[0]) if numbers and tag_shape(tag) else None


@dataclass
class WatchedImage:
    """An image reference in use, with the containers running it."""

    reference: str
    ref: ImageRef
    own_build: bool = False
    containers: list[str] = field(default_factory=list)
    level: ExposureLevel = ExposureLevel.LAN
    #: Registry digests of the copies that run (pulled images only).
    running: set[str] = field(default_factory=set)
    #: Release line the check is limited to ("18" for 18.x), from ImageSetting.same_major.
    branch: str | None = None

    @property
    def key(self) -> str:
        return image_key(self.ref)

    @property
    def versioned(self) -> bool:
        return tag_shape(self.ref.tag) is not None


def watched_images(inventory: Inventory) -> list[WatchedImage]:
    """Every image reference to check. Images built here count only through their upstream label; temporary
    containers, images without a registry (`:local`, bare IDs) and references pinned by digest alone are skipped.
    """
    config = SiteConfig.load()
    levels = {key: e.level for key, e in exposures(inventory, config=config).items()}
    ignored = Ignored(config)
    same_major = set(ImageSetting.objects.filter(same_major=True).values_list("image", flat=True))
    watched: dict[str, WatchedImage] = {}
    for g in sorted(inventory.guests, key=lambda g: g.id):
        for c in g.containers:
            if ignored(g.id, c):
                continue
            upstream = Labels(c.labels, []).base_image
            own_build = upstream is not None
            reference = upstream or c.image
            if not reference or reference.startswith("sha256:") or (not own_build and reference.endswith(":local")):
                continue
            if (ref := parse_reference(reference)) is None:
                continue
            item = watched.setdefault(reference, WatchedImage(reference, ref, own_build))
            item.own_build = item.own_build or own_build
            if item.key in same_major:
                item.branch = major_of(ref.tag)
            item.containers.append(f"{g.id}/{c.name}")
            item.level = min(item.level, levels.get((g.id, c.name), ExposureLevel.INTERNET))
            if not own_build and (digest := digest_of(c.repo_digest)):
                item.running.add(digest)
    return sorted(watched.values(), key=lambda w: w.reference)


# MARK: Round


@dataclass
class Found:
    image: WatchedImage
    kind: UpdateKind
    available: str


def look_up(images: list[WatchedImage], client: RegistryClient) -> tuple[list[Found], dict[str, str]]:
    """What the registries have that the server doesn't run: (findings, errors by reference)."""
    found: list[Found] = []
    errors: dict[str, str] = {}
    tag_lists: dict[tuple[str, str], list[str]] = {}
    for image in images:
        ref = image.ref
        try:
            if image.versioned:
                key = (ref.host, ref.repository)
                if key not in tag_lists:
                    tag_lists[key] = client.tags(ref)
                if newer := newest_tag(tag_lists[key], ref.tag, image.branch):
                    found.append(Found(image, UpdateKind.NEW_VERSION, newer))
            elif image.running:
                current = client.digest(ref)
                if current not in image.running:
                    found.append(Found(image, UpdateKind.REPUBLISHED, current))
        except RegistryError as exc:
            logger.warning("version check of %s failed: %s", image.reference, exc)
            errors[image.reference] = str(exc)
    return found, errors


@transaction.atomic
def record(*, images: list[WatchedImage], found: list[Found], errors: dict[str, str]) -> VersionCheck:
    """Opens, refreshes and closes ImageUpdates. A reference whose registry failed keeps its open updates."""
    now = timezone.now()
    baseline = not VersionCheck.objects.exists()
    check = VersionCheck.objects.create(
        started_at=now,
        images=len(images),
        baseline=baseline,
        errors=[f"{reference}: {error}" for reference, error in sorted(errors.items())],
    )
    open_updates = {(u.reference, u.kind): u for u in ImageUpdate.objects.select_for_update().filter(resolved_at=None)}
    seen = set()
    for item in found:
        key = (item.image.reference, item.kind)
        seen.add(key)
        values = {
            "own_build": item.image.own_build,
            "containers": ", ".join(item.image.containers),
            "level": item.image.level,
        }
        update = open_updates.get(key)
        if update is None:
            ImageUpdate.objects.create(
                reference=item.image.reference,
                kind=item.kind,
                available=item.available,
                found_at=now,
                reported_at=now if baseline else None,
                **values,
            )
            continue
        if update.available != item.available:
            # something even newer: a new piece of news, reported again
            update.available, update.found_at, update.reported_at, update.notification = item.available, now, None, None
        for name, value in values.items():
            setattr(update, name, value)
        update.save()
    for key, update in open_updates.items():
        if key not in seen and update.reference not in errors:
            update.resolved_at = now
            update.save(update_fields=["resolved_at"])
    check.finished_at = timezone.now()
    check.save(update_fields=["finished_at"])
    return check


def check_versions(*, inventory: Inventory, client: RegistryClient | None = None, notify: bool = True) -> VersionCheck:
    """One round: registries first (outside any transaction), then the database, then the immediate email."""
    images = watched_images(inventory)
    found, errors = look_up(images, client or RegistryClient())
    check = record(images=images, found=found, errors=errors)
    if notify:
        notify_exposed()
    return check


# MARK: Notifications


def unreported(*, exposed_only: bool = False):
    updates = ImageUpdate.objects.filter(resolved_at=None, reported_at=None)
    return updates.filter(level=ExposureLevel.INTERNET) if exposed_only else updates


def open_updates() -> list[ImageUpdate]:
    """Every open update, the ones never reported first: the morning report's section."""
    return sorted(ImageUpdate.objects.filter(resolved_at=None), key=lambda u: (u.reported_at is not None, u.level))


def subject_for(updates: list[ImageUpdate]) -> str:
    more = f" (+{len(updates) - 1})" if len(updates) > 1 else ""
    first = updates[0]
    return (
        _("New versions: %(reference)s -> %(available)s")
        % {"reference": first.reference, "available": first.available_label}
        + more
    )


def updates_text(updates: list[ImageUpdate]) -> str:
    return "\n".join(
        f"{u.reference} -> {u.available_label}  [{u.get_level_display()}: {u.containers}]\n    {u.action}"
        for u in updates
    )


@transaction.atomic
def mark_reported(*, updates: list[ImageUpdate], notification: Notification) -> None:
    ImageUpdate.objects.filter(pk__in=[u.pk for u in updates]).update(
        reported_at=timezone.now(), notification=notification
    )


def notify_exposed() -> Notification | None:
    """At once, one notification for the new versions of internet-exposed images (if SiteConfig.version_alerts)."""
    updates = list(unreported(exposed_only=True))
    if not updates or not SiteConfig.load().version_alerts:
        return None
    html = render_to_string(
        "emails/versions.html", {"updates": updates, "site": settings.SITE_ADDRESS, "now": timezone.localtime()}
    )
    notification = notify(
        subject=subject_for(updates),
        text=_("Exposed to the internet: better assess them at once.") + "\n\n" + updates_text(updates),
        html=html,
        kind=NotificationKind.VERSIONS,
        link=site_link(reverse("veltrix:versions")),
    )
    if notification.sent:
        mark_reported(updates=updates, notification=notification)
    return notification


def check_status_errors() -> list[str]:
    """Problems of the version check itself, for the morning report."""
    last = VersionCheck.objects.first()
    if last is None:
        return []
    errors = []
    if timezone.now() - last.started_at > CHECK_OVERDUE_AFTER:
        errors.append(
            _("version check stopped: the last one is of %(when)s") % {"when": short_datetime(last.started_at)}
        )
    errors += [_("version check: %(error)s") % {"error": e} for e in last.errors]
    return errors
