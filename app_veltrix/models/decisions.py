"""Decisions on vulnerabilities: taken by a person (or later by the agent), never deleted, only revoked.

A decision covers the vulnerabilities of the images matching `image_pattern` (fnmatch: `*` and `?`) and either
one CVE or `*`. With `version` it holds only while the image runs that tag: a new version brings the
vulnerability back to "to decide", like an expiry. A `*` decision covers only what was already seen when it
was taken, and never a KEV: actively exploited vulnerabilities always need a decision naming them.
"""

import fnmatch
import re
from datetime import date

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from app_veltrix.enums import DecisionStatus
from core.dates import short_date

#: Tag suffix of a rebuild of the same upstream version: numbers after a dash (-<YYYYMMDD>, then -2 on the same day;
#: or a build number). Not "-rc1" nor "-alpine": those are other versions or variants.
REBUILD_SUFFIX = r"(-\d+)+"


class DecisionQuerySet(models.QuerySet):
    def active(self):
        return self.filter(revoked_at__isnull=True)


class Decision(models.Model):
    ALL_CVES = "*"

    image_pattern = models.CharField(max_length=255, help_text=gettext_lazy("Image without tag; * and ? allowed"))
    cve = models.CharField(
        max_length=64, help_text=gettext_lazy("A CVE, or * for all those already seen (KEVs excluded)")
    )
    status = models.CharField(max_length=16, choices=DecisionStatus.choices)
    reason = models.TextField()
    decided_at = models.DateTimeField(default=timezone.now)
    expires_on = models.DateField(null=True, blank=True)
    #: The tag the decision is limited to (e.g. `0.18.3`); empty = every version of the image.
    version = models.CharField(max_length=128, blank=True)
    #: Who decided, as written: a username, "claude", "agente"...
    decided_by = models.CharField(max_length=64)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.CharField(max_length=64, blank=True)

    objects = DecisionQuerySet.as_manager()

    class Meta:
        ordering = ["-decided_at", "-id"]
        constraints = [
            models.CheckConstraint(condition=Q(status__in=DecisionStatus.values), name="decision_status_valid"),
        ]

    def __str__(self) -> str:
        return f"#{self.pk} {self.image_pattern} {self.cve}: {self.get_status_display()}"

    @property
    def covers_all(self) -> bool:
        return self.cve == self.ALL_CVES

    @property
    def decided_on(self) -> date:
        return timezone.localdate(self.decided_at)

    def covers(self, *, image: str, cve: str, kev: bool, first_seen: date) -> bool:
        """True if this decision applies to `cve` of `image` (expiry is checked separately)."""
        if not fnmatch.fnmatchcase(image, self.image_pattern):
            return False
        if self.covers_all:
            return not kev and first_seen <= self.decided_on
        return cve.lower() == self.cve.lower()

    def is_expired(self, today: date) -> bool:
        return self.expires_on is not None and self.expires_on < today

    def holds_for(self, tag: str) -> bool:
        """False when the decision is limited to another version of the image.

        A rebuild of the same upstream version keeps it: `1.2.3-20261205`, `1.2.3-20261205-2` (REBUILD_SUFFIX).
        """
        if not self.version or self.version == tag:
            return True
        return re.fullmatch(re.escape(self.version) + REBUILD_SUFFIX, tag) is not None

    @property
    def end_label(self) -> str:
        """Why a decision stopped applying, for the morning report."""
        if self.is_expired(timezone.localdate()):
            return _("expired on %(date)s") % {"date": short_date(self.expires_on)}
        return _("applied only to version %(version)s") % {"version": self.version}
