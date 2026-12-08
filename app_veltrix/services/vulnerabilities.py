"""The morning analysis: what Grype found, classified against the history and the decisions.

Statuses (app_veltrix.enums.FindingStatus): a vulnerability seen for the first time is "new" and gets listed in
detail once; after the email it is "to decide" and stays in the daily summary until a decision covers it. One
no longer found is resolved; if it comes back it is new again. The very first check (baseline) marks
everything "to decide" without a detailed list.

# MARK index: Analysis, Errors
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import OPEN_STATUSES, FindingStatus, ScanKind
from app_veltrix.models import Decision, Finding, Scan, Vulnerability
from app_veltrix.schemas import FindingRecord, Inventory
from app_veltrix.services import decisions as decision_rules
from app_veltrix.services.grype import result_errors, result_files
from core.dates import short_datetime

logger = logging.getLogger(__name__)

#: Checks (and their findings) older than this are deleted; Vulnerability rows stay.
RETENTION_DAYS = 60
#: SBOMs and Grype results older than this mean a nightly step didn't run.
STALE_AFTER = timedelta(hours=26)

# MARK: Analysis


@dataclass
class ClassifiedFinding:
    record: FindingRecord
    status: FindingStatus
    decision: Decision | None
    first_seen: date
    vulnerability_id: int | None = None


@dataclass
class Analysis:
    """Result of one check, what the morning report is made from."""

    scan: Scan
    today: date
    findings: list[ClassifiedFinding]
    expired: list[Decision] = field(default_factory=list)
    resolved: list[tuple[str, str]] = field(default_factory=list)
    compliance: list[str] = field(default_factory=list)
    #: Compliance rules turned off, said in the report so nothing is skipped silently.
    disabled_rules: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    saved: bool = True
    #: Native files nothing identifies (services.unidentified): those not yet in an email, and how many in all.
    unidentified_new: list = field(default_factory=list)
    unidentified_total: int = 0

    @property
    def baseline(self) -> bool:
        return self.scan.baseline

    def with_status(self, status: FindingStatus) -> list[ClassifiedFinding]:
        return [f for f in self.findings if f.status == status]

    @property
    def open_kevs(self) -> list[ClassifiedFinding]:
        return [f for f in self.findings if f.status in OPEN_STATUSES and f.record.is_kev]

    @property
    def subject(self) -> str:
        new, to_decide = self.with_status(FindingStatus.NEW), self.with_status(FindingStatus.TO_DECIDE)
        if self.baseline:
            return _("Vulnerabilities: starting point, %(n)s to decide") % {"n": len(to_decide)}
        parts = [_("Vulnerabilities: %(new)s new, %(n)s to decide") % {"new": len(new), "n": len(to_decide)}]
        if self.open_kevs:
            parts.append(f"{len(self.open_kevs)} KEV")
        if self.compliance:
            parts.append(_("%(n)s violations") % {"n": len(self.compliance)})
        if self.errors:
            parts.append(_("ERRORS"))
        return ", ".join(parts)

    @property
    def should_send(self) -> bool:
        """An email only when there is something to act on."""
        open_findings = any(f.status in OPEN_STATUSES for f in self.findings)
        return bool(
            self.baseline or open_findings or self.expired or self.compliance or self.errors or self.unidentified_new
        )


@transaction.atomic
def analyse(
    *,
    records: dict[tuple[str, str], FindingRecord],
    compliance: list[str],
    errors: list[str],
    kind: ScanKind = ScanKind.NIGHTLY,
    save: bool = True,
    disabled_rules: list[str] | None = None,
) -> Analysis:
    """Classifies `records` (from grype.read_results) and saves the check; with save=False nothing is written."""
    now = timezone.now()
    today = timezone.localdate(now)
    known = {(v.image, v.cve): v for v in Vulnerability.objects.all()}
    baseline = not known and not Scan.objects.exists()
    scan = Scan.objects.create(kind=kind, started_at=now, baseline=baseline, errors=errors)
    decisions = decision_rules.active_decisions()

    analysis = Analysis(
        scan=scan,
        today=today,
        findings=[],
        compliance=compliance,
        disabled_rules=disabled_rules or [],
        errors=errors,
        saved=save,
    )
    to_create, to_update = [], []
    for key, record in records.items():
        vuln = known.get(key)
        fresh = vuln is None or vuln.resolved_on is not None  # never seen, or came back after being resolved
        first_seen = today if fresh else vuln.first_seen
        reported_on = None if fresh else vuln.reported_on
        res = decision_rules.resolve(
            image=record.image,
            cve=record.cve,
            kev=record.is_kev,
            first_seen=first_seen,
            reported=reported_on is not None or baseline,
            decisions=decisions,
            today=today,
            tag=decision_rules.image_tag(record.tag),
        )
        if res.expired is not None and res.expired not in analysis.expired:
            analysis.expired.append(res.expired)
        if vuln is None:
            vuln = Vulnerability(image=record.image, cve=record.cve)
            to_create.append(vuln)
        else:
            to_update.append(vuln)
        vuln.first_seen, vuln.last_seen, vuln.resolved_on = first_seen, today, None
        vuln.reported_on = today if baseline else reported_on
        analysis.findings.append(ClassifiedFinding(record, res.status, res.decision, first_seen))

    Vulnerability.objects.bulk_create(to_create)
    Vulnerability.objects.bulk_update(to_update, ["first_seen", "last_seen", "reported_on", "resolved_on"])
    vulns = {(v.image, v.cve): v for v in [*to_create, *to_update]}
    findings = []
    for item in analysis.findings:
        item.vulnerability_id = vulns[item.record.key].pk
        findings.append(
            Finding(
                scan=scan,
                vulnerability_id=item.vulnerability_id,
                image_tag=item.record.tag,
                severity=item.record.severity,
                kev=item.record.is_kev,
                epss=item.record.epss,
                risk=item.record.risk,
                exposure_level=item.record.level,
                status=item.status,
                decision=item.decision,
                context=item.record.model_dump(mode="json"),
            )
        )
    Finding.objects.bulk_create(findings)

    gone = [v for key, v in known.items() if v.resolved_on is None and key not in records]
    for vuln in gone:
        vuln.resolved_on = today
    Vulnerability.objects.bulk_update(gone, ["resolved_on"])
    analysis.resolved = sorted((v.image, v.cve) for v in gone)

    Scan.objects.filter(started_at__lt=now - timedelta(days=RETENTION_DAYS)).delete()
    scan.finished_at = timezone.now()
    scan.save(update_fields=["finished_at"])
    if not save:
        transaction.set_rollback(True)
    logger.info("analysis: %d findings, %d resolved, baseline=%s, saved=%s", len(records), len(gone), baseline, save)
    return analysis


@transaction.atomic
def mark_reported(*, analysis: Analysis) -> None:
    """After the email went out: the new findings count as reported (tomorrow they are "to decide")."""
    new_ids = [f.vulnerability_id for f in analysis.with_status(FindingStatus.NEW)]
    Vulnerability.objects.filter(pk__in=new_ids, reported_on__isnull=True).update(reported_on=analysis.today)
    Scan.objects.filter(pk=analysis.scan.pk).update(notified=True)


# MARK: Errors


def _when(timestamp: float) -> str:
    return short_datetime(datetime.fromtimestamp(timestamp, tz=timezone.get_current_timezone()))


def check_errors(*, inventory: Inventory, results_dir: Path) -> list[str]:
    """Problems that make the results incomplete: missing inventory, stale SBOMs or Grype results."""
    errors = list(inventory.errors)
    stale = STALE_AFTER.total_seconds()
    sboms = inventory.sboms
    if sboms is not None:
        generated = sboms.generated_at.timestamp()
        if time.time() - generated > stale:
            errors.append(
                _("SBOMs not updated since %(when)s (host: systemctl status veltrix-collector-sbom.service)")
                % {"when": _when(generated)}
            )
        errors += sboms.errors
    errors += result_errors(results_dir=results_dir)
    files = result_files(results_dir) if results_dir.is_dir() else []
    if not files:
        errors.append(_("no Grype results"))
    elif time.time() - max(p.stat().st_mtime for p in files) > stale:
        errors.append(
            _("Grype results older than %(hours)s hours") % {"hours": int(STALE_AFTER.total_seconds() // 3600)}
        )
    return errors
