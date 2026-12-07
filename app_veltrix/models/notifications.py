"""Notifications: where they go (the targets), and the archive of every message with its delivery to
each target.

# MARK index: Targets, Archive
"""

from django.conf import settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import NotificationKind

#: The events a target can receive (a test goes to the targets being tested).
EVENTS = [(k.value, k.label) for k in NotificationKind if k != NotificationKind.TEST]

# MARK: Targets


class NotificationTarget(models.Model):
    """Where notifications go: one destination of a kind (services.notification_kinds) with its settings.

    `config` holds the settings (a JSON object, passwords and tokens included), encrypted with SECRETS_KEY: a
    database copy alone doesn't reveal them, and the pages never show a saved secret again.
    """

    name = models.CharField(_("name"), max_length=64)
    kind = models.CharField(_("kind"), max_length=16)
    config = models.TextField(blank=True)
    events = models.JSONField(_("events"), default=list)
    enabled = models.BooleanField(_("enabled"), default=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["created_at", "id"]

    def __str__(self) -> str:
        return self.name


# MARK: Archive


class Notification(models.Model):
    """One message of the system, as composed, with its deliveries. `sent` when at least one target took it."""

    kind = models.CharField(max_length=24, choices=NotificationKind.choices)
    scan = models.ForeignKey(
        "app_veltrix.Scan", null=True, blank=True, on_delete=models.SET_NULL, related_name="notifications"
    )
    created_at = models.DateTimeField(default=timezone.now)
    subject = models.CharField(max_length=255)
    text = models.TextField()
    html = models.TextField(blank=True)
    #: The short text of the "text" targets (the beginning and a link).
    short = models.TextField(blank=True)
    sent = models.BooleanField(default=False)
    #: Why it didn't go everywhere (empty when every target took it).
    error = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return self.subject


class Delivery(models.Model):
    """The delivery of a notification to one target, as Apprise names it with its secrets hidden."""

    class Format(models.TextChoices):
        HTML = "html", _("Whole report (HTML)")
        TEXT = "text", _("Summary (text)")

    notification = models.ForeignKey(Notification, on_delete=models.CASCADE, related_name="deliveries")
    destination = models.ForeignKey(
        NotificationTarget, null=True, blank=True, on_delete=models.SET_NULL, related_name="deliveries"
    )
    service = models.CharField(max_length=64)
    #: The target's URL without passwords or tokens (Apprise's privacy form).
    target = models.CharField(max_length=512)
    format = models.CharField(max_length=8, choices=Format.choices)
    sent = models.BooleanField(default=False)
    error = models.TextField(blank=True)
    at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["-at", "-id"]

    def __str__(self) -> str:
        return f"{self.service}: {'sent' if self.sent else 'not sent'}"
