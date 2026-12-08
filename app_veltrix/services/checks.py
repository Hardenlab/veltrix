"""The vulnerability check end to end: new SBOMs from the host, Grype on them, compliance, analysis, email.

The nightly task runs the whole chain; a manual check may skip any of the first steps.

Only one check runs at a time (a PostgreSQL advisory lock): a manual run started during the nightly one is
refused instead of mixing Grype runs.
"""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings
from django.db import connection
from django.urls import reverse
from django.utils.translation import gettext as _

from app_veltrix.enums import HostRequestKind, NotificationKind, ScanKind
from app_veltrix.models import Notification, SiteConfig, UnidentifiedFile
from app_veltrix.services.compliance import compliance_report
from app_veltrix.services.exposure import usage_by_image
from app_veltrix.services.grype import read_results, run_grype
from app_veltrix.services.host_requests import ask_host
from app_veltrix.services.inventory import load_inventory
from app_veltrix.services.notifications import notify, site_link
from app_veltrix.services.reports import morning_email
from app_veltrix.services.sbom_adjust import adjustments
from app_veltrix.services.unidentified import mark_reported as mark_unidentified_reported
from app_veltrix.services.unidentified import sync as sync_unidentified
from app_veltrix.services.versions import check_status_errors, open_updates
from app_veltrix.services.versions import mark_reported as mark_updates_reported
from app_veltrix.services.vulnerabilities import Analysis, analyse, check_errors, mark_reported

logger = logging.getLogger(__name__)

#: Arbitrary key of the advisory lock held while a check runs.
CHECK_LOCK_KEY = 0x5EC0_0001


class CheckAlreadyRunning(RuntimeError):
    """Another check holds the lock."""


@contextmanager
def check_lock() -> Iterator[None]:
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_lock(%s)", [CHECK_LOCK_KEY])
        if not cursor.fetchone()[0]:
            raise CheckAlreadyRunning(_("a check is already running"))
    try:
        yield
    finally:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_unlock(%s)", [CHECK_LOCK_KEY])


@dataclass
class CheckResult:
    analysis: Analysis
    subject: str
    text: str
    html: str
    notification: Notification | None


def run_check(
    *,
    kind: ScanKind = ScanKind.NIGHTLY,
    rebuild_sboms: bool = False,
    scan_images: bool = True,
    send: bool = True,
    save: bool = True,
    user=None,
) -> CheckResult:
    """One check. rebuild_sboms asks the host for new SBOMs first (a failure is reported, the check goes on with
    the previous ones); scan_images=False reuses Grype's last results; save=False writes and sends nothing.
    """
    with check_lock():
        errors: list[str] = []
        if rebuild_sboms:
            request = ask_host(HostRequestKind.SBOM, user=user)
            if request.status != request.Status.DONE:
                errors.append(_("SBOMs not redone by the host: %(result)s") % {"result": request.result[-300:]})
        inventory = load_inventory()
        config = SiteConfig.load()
        if scan_images:
            try:
                run_grype(adjust=adjustments(inventory, config))
            except Exception as exc:  # timeout, missing binary...: the analysis still runs on the last results
                logger.exception("grype run failed")
                errors.append(_("Grype run failed: %(error)r") % {"error": exc})
        try:
            report = compliance_report(inventory=inventory, config=config)
            compliance, disabled_rules = report.violations, report.disabled
        except Exception as exc:  # a broken rule must not hide the vulnerabilities
            logger.exception("compliance check failed")
            compliance, disabled_rules = [], []
            errors = [*errors, _("compliance check failed: %(error)r") % {"error": exc}]
        results_dir = Path(settings.GRYPE_DIR) / "results"
        errors = check_errors(inventory=inventory, results_dir=results_dir) + errors
        if config.version_alerts:
            errors += check_status_errors()
        try:
            records = read_results(
                results_dir=results_dir,
                sbom_index=inventory.sbom_index,
                usage=usage_by_image(inventory, config=config),
                config=config,
            )
        except Exception as exc:  # unreadable results: report the error instead of "everything resolved"
            logger.exception("grype results unreadable")
            raise RuntimeError(_("unreadable Grype results: %(error)r") % {"error": exc}) from exc
        analysis = analyse(
            records=records, compliance=compliance, errors=errors, kind=kind, save=save, disabled_rules=disabled_rules
        )
        if save:
            try:
                analysis.errors += sync_unidentified(inventory=inventory).errors
            except Exception as exc:  # the vulnerabilities still go out
                logger.exception("unidentified files not updated")
                analysis.errors.append(_("native files not identified: not updated (%(error)r)") % {"error": exc})
        analysis.unidentified_new = list(UnidentifiedFile.objects.filter(reported_on=None))
        analysis.unidentified_total = UnidentifiedFile.objects.count()

    updates = open_updates() if config.version_alerts else []
    subject, text, html = morning_email(analysis, updates)
    notification = None
    news = any(u.reported_at is None for u in updates)
    if save and send and (analysis.should_send or news):
        notification = notify(
            subject=subject,
            text=text,
            html=html,
            kind=NotificationKind.MORNING_REPORT,
            scan=analysis.scan,
            link=site_link(reverse("veltrix:scan", args=[analysis.scan.pk])),
        )
        if notification.sent:
            mark_reported(analysis=analysis)
            mark_updates_reported(updates=[u for u in updates if u.reported_at is None], notification=notification)
            mark_unidentified_reported(rows=analysis.unidentified_new)
    elif save and send:
        logger.info("nothing to report: no notification")
    return CheckResult(analysis, subject, text, html, notification)
