"""Sample data for the page tests: one check with findings, a decision, an email, a monitoring event, a new version."""

from app_veltrix.enums import DecisionStatus, ExposureLevel, MonitorEventKind, NotificationKind, UpdateKind
from app_veltrix.models import ImageUpdate, MonitorEvent, VersionCheck
from app_veltrix.services.decisions import decide
from app_veltrix.services.notifications import notify
from app_veltrix.services.reports import morning_email
from app_veltrix.services.vulnerabilities import analyse
from tests.veltrix_data import record, records


def make_sample_data():
    """Returns (analysis, decision, email) after two checks."""
    analyse(records=records(record(), record(cve="CVE-2026-0002")), compliance=[], errors=[])
    decision = decide(
        image_pattern="acme/web", cves=["CVE-2026-0002"], status=DecisionStatus.TO_FIX, reason="aggiornare",
        decided_by="test",
    )[0]  # fmt: skip
    analysis = analyse(
        records=records(
            record(),
            record(cve="CVE-2026-0002"),
            record("acme/edge", "CVE-2026-0009", severity="critical", kev=True, level=ExposureLevel.INTERNET),
        ),
        compliance=[],
        errors=["SBOM vecchie"],
    )
    subject, text, html = morning_email(analysis)
    email = notify(subject=subject, text=text, html=html, kind=NotificationKind.MORNING_REPORT, scan=analysis.scan)
    MonitorEvent.objects.create(kind=MonitorEventKind.CHANGE, message="Container 101/web: running -> exited")
    VersionCheck.objects.create(images=3, errors=["acme/web:1.0: docker.io: not reachable"])
    ImageUpdate.objects.create(
        reference="caddy:2.11.9-alpine", kind=UpdateKind.NEW_VERSION, available="2.11.10-alpine", own_build=True,
        containers="CT106/caddy", level=ExposureLevel.INTERNET,
    )  # fmt: skip
    return analysis, decision, email
