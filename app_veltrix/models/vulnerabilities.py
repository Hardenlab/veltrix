"""Vulnerabilities of the Docker images in use, and what every check found.

A Vulnerability is one CVE of one image *without its tag*: updating the image keeps its history. A Finding is
that vulnerability as one check saw it, with its status and the full context (packages, paths, fix, KEV,
EPSS, where the image runs and how exposed it is).
"""

from django.db import models

from app_veltrix.enums import ExposureLevel, FindingStatus, Severity
from app_veltrix.schemas import FindingRecord


class Vulnerability(models.Model):
    image = models.CharField(max_length=255)
    cve = models.CharField(max_length=64)
    first_seen = models.DateField()
    last_seen = models.DateField()
    #: When the morning email listed it as new; None until then (and again after it reappears).
    reported_on = models.DateField(null=True, blank=True)
    #: Set when a check no longer finds it; cleared if it comes back (then it is new again).
    resolved_on = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["image", "cve"]
        constraints = [models.UniqueConstraint(fields=["image", "cve"], name="vulnerability_unique_image_cve")]
        verbose_name_plural = "vulnerabilities"

    def __str__(self) -> str:
        return f"{self.image} {self.cve}"


class Finding(models.Model):
    scan = models.ForeignKey("app_veltrix.Scan", on_delete=models.CASCADE, related_name="findings")
    vulnerability = models.ForeignKey(Vulnerability, on_delete=models.CASCADE, related_name="findings")
    image_tag = models.CharField(max_length=255)
    severity = models.CharField(max_length=16, choices=Severity.choices)
    kev = models.BooleanField(default=False)
    epss = models.FloatField(default=0)
    risk = models.FloatField(null=True, blank=True)
    #: The most exposed use of the image when the check ran.
    exposure_level = models.PositiveSmallIntegerField(choices=ExposureLevel.choices, default=ExposureLevel.UNUSED)
    status = models.CharField(max_length=16, choices=FindingStatus.choices)
    #: The decision in force that gave the status (None for new / to decide).
    decision = models.ForeignKey(
        "app_veltrix.Decision", null=True, blank=True, on_delete=models.PROTECT, related_name="findings"
    )
    #: A FindingRecord (app_veltrix.schemas) as JSON.
    context = models.JSONField()

    class Meta:
        ordering = ["vulnerability__image", "vulnerability__cve"]
        constraints = [
            models.UniqueConstraint(fields=["scan", "vulnerability"], name="finding_unique_scan_vulnerability")
        ]
        indexes = [models.Index(fields=["scan", "status"], name="finding_scan_status")]

    def __str__(self) -> str:
        return f"{self.vulnerability} ({self.get_status_display()})"

    @property
    def record(self) -> FindingRecord:
        return FindingRecord.model_validate(self.context)


class UnidentifiedFile(models.Model):
    """A native file of an image in use that nothing identifies (the collector's coverage/<image id>.json): no
    vulnerability data covers it, so a vulnerability in it would go unnoticed. One row per image *without its tag*
    and path, like Vulnerability: updating the image keeps its history. Deleted when no image in use has it."""

    image = models.CharField(max_length=255)
    path = models.CharField(max_length=1024)
    #: The Python package that bundles it, when it is a bundled library.
    package = models.CharField(max_length=255, blank=True)
    first_seen = models.DateField()
    last_seen = models.DateField()
    #: When the morning email listed it as new; None until then.
    reported_on = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["image", "path"]
        constraints = [models.UniqueConstraint(fields=["image", "path"], name="unidentified_unique_image_path")]

    def __str__(self) -> str:
        return f"{self.image} {self.path}"
