"""What the user declares: the site, the exposure of the containers, the compliance rules and their exceptions.

Facts come from the collector (services.inventory); everything here is a choice or a declaration. Nothing changes
silently: declarations and exceptions are never deleted, only revoked, and every change of the site settings or of
a rule is written to ConfigChange with who, when, before and after.

# MARK index: Site, Exposure, Compliance, History (and the schedule state)
"""

import zoneinfo
from datetime import date, time

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q
from django.utils import timezone
from django.utils.functional import lazy
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import ExposureLevel, Severity

#: The monitoring runs from the minute tick, and the inventory counts as old after
#: services.monitoring.STALE_MINUTES (30): a round slower than that would notice it late.
MONITORING_MINUTES = (1, 30)


def validate_time_zone(value: str) -> None:
    if value not in zoneinfo.available_timezones():
        raise ValidationError(_("Unknown time zone: %(zone)s (e.g. Europe/Rome, UTC).") % {"zone": value})


class RevocableQuerySet(models.QuerySet):
    def active(self):
        return self.filter(revoked_at__isnull=True)


# MARK: Site


def default_label_prefixes() -> list[str]:
    return ["veltrix"]


class SiteConfig(models.Model):
    """A single row (pk=1): the site's settings. Defaults are those of a new installation."""

    name = models.CharField(
        _("name"),
        max_length=64,
        default="Veltrix",
        help_text=_("Shown in the pages, and in brackets at the start of every notification: [name]."),
    )
    not_analyzed = models.TextField(
        _("not analysed"),
        blank=True,
        help_text=_("What the checks don't cover, written in the report (e.g. a VM with a closed system)."),
    )
    time_zone = models.CharField(
        _("time zone"),
        max_length=64,
        default="UTC",
        validators=[validate_time_zone],
        help_text=_("For times and dates in pages and messages, and for the time of the nightly check."),
    )
    language = models.CharField(
        _("language"),
        max_length=8,
        choices=settings.LANGUAGES,
        default="en",
        help_text=_("Of the pages and of the notifications."),
    )

    # Reporting criterion: a KEV at any severity, plus the vulnerabilities at or above a severity (with a fix).
    report_kev = models.BooleanField(_("always report KEVs"), default=True)
    report_min_severity = models.CharField(
        _("minimum reported severity"),
        max_length=16,
        choices=[(s.value, s.label) for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)],
        default=Severity.HIGH,
    )
    report_fixed_only = models.BooleanField(_("only with a fix available"), default=True)

    # Schedule.
    nightly_time = models.TimeField(_("time of the nightly check"), default=time(5, 0))
    versions_every_hours = models.PositiveSmallIntegerField(_("new versions every (hours)"), default=6)
    monitoring_every_minutes = models.PositiveSmallIntegerField(
        _("monitoring every (minutes)"),
        default=5,
        validators=[MinValueValidator(MONITORING_MINUTES[0]), MaxValueValidator(MONITORING_MINUTES[1])],
        help_text=lazy(
            lambda: (
                _("Between %(min)s and %(max)s: beyond that, an old inventory would be noticed late.")
                % {"min": MONITORING_MINUTES[0], "max": MONITORING_MINUTES[1]}
            ),
            str,
        )(),
    )
    version_alerts = models.BooleanField(
        _("new version notifications"),
        default=False,
        help_text=_("At once for the images exposed to the internet, the others in the morning report."),
    )

    #: The labels Veltrix reads are `<prefix>.ignore`, `<prefix>.exception.<rule>`, `<prefix>.sbom.distro` and
    #: `<prefix>.sbom.add`, under each of these prefixes (services.labels).
    label_prefixes = models.JSONField(_("label prefixes"), default=default_label_prefixes)

    #: When an administrator first opened the Rules page (a step of the first setup, on the dashboard).
    rules_seen_at = models.DateTimeField(null=True, blank=True)

    updated_at = models.DateTimeField(default=timezone.now)

    def __str__(self) -> str:
        return str(_("Configuration"))

    @classmethod
    def load(cls) -> SiteConfig:
        config, _created = cls.objects.get_or_create(pk=1)
        return config

    @property
    def title(self) -> str:
        """How the site is named in pages and messages: "<name> · Veltrix" (just "Veltrix" for the default name)."""
        name = self.name.strip()
        return "Veltrix" if not name or name.lower() == "veltrix" else f"{name} · Veltrix"

    @property
    def subject_prefix(self) -> str:
        """At the start of the subject of every notification: "[<name>]"."""
        return f"[{self.name.strip() or 'veltrix'}]"

    @property
    def zone(self) -> zoneinfo.ZoneInfo:
        try:
            return zoneinfo.ZoneInfo(self.time_zone)
        except zoneinfo.ZoneInfoNotFoundError, ValueError:
            return zoneinfo.ZoneInfo("UTC")


# MARK: Exposure


class ExposureDeclaration(models.Model):
    """How reachable the containers of a guest are: the whole guest, or one of its containers (which wins over the
    guest). A container no declaration covers counts as exposed to the internet.

    `container` names a container by its Compose project and service ("app/caddy"), so a recreated container keeps
    its declaration; a container not started by Compose is named by its name. Empty: the whole guest.
    """

    LEVELS = [(ExposureLevel.INTERNET.value, _("Internet")), (ExposureLevel.LAN.value, _("Local network only"))]

    guest = models.CharField(_("guest"), max_length=64)
    container = models.CharField(_("container"), max_length=255, blank=True)
    level = models.PositiveSmallIntegerField(_("exposure"), choices=LEVELS)
    reason = models.TextField(_("reason"), blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    objects = RevocableQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at", "-id"]
        constraints = [
            models.CheckConstraint(
                condition=Q(level__in=[ExposureLevel.INTERNET.value, ExposureLevel.LAN.value]),
                name="exposure_level_valid",
            ),
            models.UniqueConstraint(
                fields=["guest", "container"], condition=Q(revoked_at__isnull=True), name="exposure_one_active"
            ),
        ]

    def __str__(self) -> str:
        where = f"{self.guest}/{self.container}" if self.container else self.guest
        return f"{where}: {self.get_level_display()}"


# MARK: Compliance


class ComplianceRule(models.Model):
    """The settings of one rule of services.compliance.RULES (one row per rule, created when first needed)."""

    key = models.CharField(max_length=32, unique=True)
    enabled = models.BooleanField(_("enabled"), default=True)
    params = models.JSONField(_("parameters"), default=dict, blank=True)
    updated_at = models.DateTimeField(default=timezone.now)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["key"]

    def __str__(self) -> str:
        return self.key


class ComplianceException(models.Model):
    """A deliberate deviation, always with a reason: some rules aren't checked on a guest's containers or on one of
    them, or the container is ignored altogether (a throw-away one: not monitored, not checked, no versions).

    `container` names a container as ExposureDeclaration does (Compose "project/service", or its name); empty: every
    container of the guest.
    """

    guest = models.CharField(_("guest"), max_length=64)
    container = models.CharField(_("container"), max_length=255, blank=True)
    ignore = models.BooleanField(_("ignored altogether"), default=False)
    rules = models.JSONField(_("rules"), default=list, blank=True, help_text=_("Keys of the rules not checked."))
    reason = models.TextField(_("reason"))
    expires_on = models.DateField(_("expires on"), null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    objects = RevocableQuerySet.as_manager()

    class Meta:
        ordering = ["guest", "container", "-created_at", "-id"]

    def __str__(self) -> str:
        where = f"{self.guest}/{self.container}" if self.container else self.guest
        return f"{where}: {_('ignored') if self.ignore else ', '.join(self.rules)}"

    def in_force(self, today: date) -> bool:
        return self.revoked_at is None and (self.expires_on is None or self.expires_on >= today)

    def covers(self, guest: str, names: tuple[str, ...]) -> bool:
        """For this guest and a container known by `names` (its Compose key, its name)?"""
        return self.guest == guest and (not self.container or self.container in names)


# MARK: Images


class ImageSetting(models.Model):
    """How the new versions of an image are looked for. No row: every higher version of the same form."""

    #: Registry and repository, without tag: "docker.io/library/postgres" (services.versions.image_key).
    image = models.CharField(_("image"), max_length=255, unique=True)
    #: Only the versions of the major in use (postgres 18.x while 18 runs), for images whose next major needs work.
    same_major = models.BooleanField(_("only within the current major"), default=False)
    updated_at = models.DateTimeField(default=timezone.now)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["image"]

    def __str__(self) -> str:
        return self.image


# MARK: History


class ConfigChange(models.Model):
    """One change of the configuration: what, who, when, the values before and after."""

    class Area(models.TextChoices):
        SITE = "site", _("General")
        EXPOSURE = "exposure", _("Exposure")
        RULE = "rule", _("Rules")
        EXCEPTION = "exception", _("Exceptions")
        NOTIFICATIONS = "notifications", _("Notifications")
        IMAGES = "images", _("Images")
        IMPORT = "import", _("Import")

    area = models.CharField(max_length=16, choices=Area.choices)
    summary = models.CharField(max_length=255)
    before = models.JSONField(null=True, blank=True)
    after = models.JSONField(null=True, blank=True)
    changed_at = models.DateTimeField(default=timezone.now)
    changed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="+"
    )

    class Meta:
        ordering = ["-changed_at", "-id"]

    def __str__(self) -> str:
        return f"{self.get_area_display()}: {self.summary}"


class ScheduleState(models.Model):
    """A single row: when the scheduled work last started (services.schedule), so each runs once per slot."""

    nightly_on = models.DateField(null=True, blank=True)
    versions_at = models.DateTimeField(null=True, blank=True)
    monitoring_at = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return "Schedule state"

    @classmethod
    def load(cls) -> ScheduleState:
        state, _created = cls.objects.get_or_create(pk=1)
        return state
