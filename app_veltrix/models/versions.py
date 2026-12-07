"""New versions of the images in use: every round against the registries, and what each one found."""

from django.db import models
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import ExposureLevel, UpdateKind
from core.dates import short_datetime


class VersionCheck(models.Model):
    """One round of services.versions.check_versions (every 6 hours, or started by hand)."""

    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    #: How many image references were checked.
    images = models.PositiveIntegerField(default=0)
    #: The first round ever: what it finds is the starting point, recorded without any notification.
    baseline = models.BooleanField(default=False)
    #: Registries that couldn't be read (one line per image): those images were skipped this round.
    errors = models.JSONField(default=list, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return _("Version check of %(when)s") % {"when": short_datetime(self.started_at)}


class ImageUpdate(models.Model):
    """Something newer in the registry for an image reference in use; open until the server catches up."""

    #: The reference as the containers use it (`caddy:2.11.9-alpine`), or the official image of one built here.
    reference = models.CharField(max_length=255)
    kind = models.CharField(max_length=16, choices=UpdateKind.choices)
    #: The newer tag (NEW_VERSION) or the registry digest of the tag in use (REPUBLISHED).
    available = models.CharField(max_length=255)
    #: The image runs as one we build on top of `reference` (rebuild it, don't change a tag).
    own_build = models.BooleanField(default=False)
    #: "ct101/web, ..." when it was found.
    containers = models.TextField(blank=True)
    level = models.IntegerField(choices=ExposureLevel.choices, default=ExposureLevel.LAN)
    found_at = models.DateTimeField(default=timezone.now)
    #: When a notification told about it (immediately for internet-exposed images, otherwise the morning report).
    reported_at = models.DateTimeField(null=True, blank=True)
    #: When the server stopped being behind (updated, rebuilt, image no longer in use).
    resolved_at = models.DateTimeField(null=True, blank=True)
    notification = models.ForeignKey(
        "app_veltrix.Notification", null=True, blank=True, on_delete=models.SET_NULL, related_name="image_updates"
    )

    class Meta:
        ordering = ["resolved_at", "level", "reference"]
        constraints = [
            models.UniqueConstraint(
                fields=["reference", "kind"], condition=models.Q(resolved_at__isnull=True), name="one_open_update"
            )
        ]

    def __str__(self) -> str:
        return f"{self.reference} -> {self.available_label}"

    @property
    def is_open(self) -> bool:
        return self.resolved_at is None

    @property
    def current_tag(self) -> str:
        return self.reference.rpartition(":")[2] if ":" in self.reference.rsplit("/", 1)[-1] else "latest"

    @property
    def available_label(self) -> str:
        """The new tag, or a short digest for a republished image."""
        if self.kind == UpdateKind.REPUBLISHED:
            return _("new content (%(digest)s)") % {"digest": self.available.removeprefix("sha256:")[:12]}
        return self.available

    @property
    def action(self) -> str:
        """What to do about it, in a few words."""
        if self.own_build:
            return _("self-built image: decide whether to rebuild it on the new base")
        if self.kind == UpdateKind.REPUBLISHED:
            return _("update the image (pull) and recreate the container, after reading the release notes")
        return _("change the tag in the compose file and recreate the container, after reading the release notes")
