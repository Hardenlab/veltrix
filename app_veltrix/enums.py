"""Choice enums shared by the models, the services and the reports of app_veltrix."""

from django.db import models
from django.utils.translation import gettext_lazy as _


class Severity(models.TextChoices):
    """Grype's severity of a vulnerability, most severe first (the order is the ranking)."""

    CRITICAL = "critical", _("Critical")
    HIGH = "high", _("High")
    MEDIUM = "medium", _("Medium")
    LOW = "low", _("Low")
    NEGLIGIBLE = "negligible", _("Negligible")
    UNKNOWN = "unknown", _("Unknown")

    @property
    def rank(self) -> int:
        """0 for critical, growing as the severity decreases."""
        return list(Severity).index(self)


class FindingStatus(models.TextChoices):
    """Where a vulnerability stands: never silently dropped until someone decides on it.

    new          seen for the first time: listed in detail once, in the morning email
    to_decide    already reported, no decision yet: summarized in the morning email every day
    to_fix / accepted / not_affected   the status of the decision that covers it
    """

    NEW = "new", _("New")
    TO_DECIDE = "to_decide", _("To decide")
    TO_FIX = "to_fix", _("To fix")
    ACCEPTED = "accepted", _("Accepted")
    NOT_AFFECTED = "not_affected", _("Not affected")


#: Statuses that still need a decision.
OPEN_STATUSES = (FindingStatus.NEW, FindingStatus.TO_DECIDE)


class DecisionStatus(models.TextChoices):
    """What a decision says about the vulnerabilities it covers (same values as FindingStatus)."""

    TO_FIX = FindingStatus.TO_FIX.value, _("To fix")
    ACCEPTED = FindingStatus.ACCEPTED.value, _("Accepted")
    NOT_AFFECTED = FindingStatus.NOT_AFFECTED.value, _("Not affected")


class ExposureLevel(models.IntegerChoices):
    """How reachable a container is, lowest = most exposed."""

    INTERNET = 0, _("Internet")
    INDIRECT = 1, _("Indirect")
    LAN = 2, _("Local network only")
    UNUSED = 3, _("Not in use")


class ScanKind(models.TextChoices):
    """What started a vulnerability check."""

    NIGHTLY = "nightly", _("Nightly")
    MANUAL = "manual", _("Manual")


class NotificationKind(models.TextChoices):
    """Which part of the system sent a notification: the events a target subscribes to."""

    MORNING_REPORT = "morning_report", _("Morning report")
    MONITORING = "monitoring", _("Monitoring")
    VERSIONS = "versions", _("New versions")
    TEST = "test", _("Test")


class MonitorEventKind(models.TextChoices):
    """A change noticed by the 5-minute monitoring."""

    CHANGE = "change", _("Change")
    INVENTORY_STALE = "inventory_stale", _("Inventory stale")
    INVENTORY_BACK = "inventory_back", _("Inventory back")
    COLLECTOR_ERRORS = "collector_errors", _("Collector errors")
    CHECK_OVERDUE = "check_overdue", _("Nightly check missing")
    CHECK_BACK = "check_back", _("Nightly check back")


class HostRequestKind(models.TextChoices):
    """Work the app may ask the host to do (the host has its own closed list and executes nothing else)."""

    SBOM = "sbom", _("Redo the SBOMs")


class HostRequestStatus(models.TextChoices):
    """Lifecycle of a request to the host."""

    PENDING = "pending", _("Pending")
    RUNNING = "running", _("Running")
    DONE = "done", _("Done")
    FAILED = "failed", _("Failed")


class UpdateKind(models.TextChoices):
    """What the registry has that the server doesn't run yet."""

    #: A higher tag of the same form as the one in use (e.g. 2.11.10-alpine for 2.11.9-alpine).
    NEW_VERSION = "new_version", _("New version")
    #: The tag in use (e.g. `latest`) points to different content than the copy that runs.
    REPUBLISHED = "republished", _("Image republished")
