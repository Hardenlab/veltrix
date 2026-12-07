"""State of the 5-minute monitoring of guests and containers, and the changes it noticed."""

from django.db import models
from django.utils import timezone

from app_veltrix.enums import MonitorEventKind


class MonitorState(models.Model):
    """A single row: what the last round saw, to compare the next one with."""

    #: {"guests": {vmid: {...}}, "containers": {"vmid/name": {...}}}; None before the first round.
    snapshot = models.JSONField(null=True, blank=True)
    inventory_stale = models.BooleanField(default=False)
    #: The last nightly check is older than services.monitoring.CHECK_OVERDUE_AFTER.
    check_overdue = models.BooleanField(default=False)
    collector_errors = models.JSONField(default=list, blank=True)
    checked_at = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return "Monitoring state"

    @classmethod
    def load(cls) -> MonitorState:
        state, _ = cls.objects.get_or_create(pk=1)
        return state


class MonitorEvent(models.Model):
    kind = models.CharField(max_length=24, choices=MonitorEventKind.choices)
    created_at = models.DateTimeField(default=timezone.now)
    message = models.TextField()
    notification = models.ForeignKey(
        "app_veltrix.Notification", null=True, blank=True, on_delete=models.SET_NULL, related_name="events"
    )

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        return self.message
