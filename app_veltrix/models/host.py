"""Requests to the host: the only way the app gets work done outside its containers (history of them).

Sent over the host's Unix socket by services.host_requests; the host runs only the kinds of its own closed
list. The app never gets access to the host or Docker.
"""

from django.conf import settings
from django.db import models
from django.utils import timezone

from app_veltrix.enums import HostRequestKind, HostRequestStatus


class HostRequest(models.Model):
    Status = HostRequestStatus

    kind = models.CharField(max_length=16, choices=HostRequestKind.choices)
    status = models.CharField(max_length=16, choices=HostRequestStatus.choices, default=HostRequestStatus.PENDING)
    created_at = models.DateTimeField(default=timezone.now)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    result = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.get_kind_display()} ({self.get_status_display()})"
