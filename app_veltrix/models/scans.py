"""A vulnerability check: one run of Grype's results through the analysis (nightly or started by hand)."""

from django.db import models
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import ScanKind
from core.dates import short_datetime


class Scan(models.Model):
    kind = models.CharField(max_length=16, choices=ScanKind.choices, default=ScanKind.NIGHTLY)
    started_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)
    #: The first check ever: everything found starts as "to decide", without a detailed list.
    baseline = models.BooleanField(default=False)
    #: Problems of the check itself (stale SBOMs, Grype failures...): the results may be incomplete.
    errors = models.JSONField(default=list, blank=True)
    #: The morning email went out (only then the new findings count as reported).
    notified = models.BooleanField(default=False)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self) -> str:
        return _("%(kind)s of %(when)s") % {"kind": self.get_kind_display(), "when": short_datetime(self.started_at)}
