"""Celery tasks of app_veltrix: they only call services (beat in config/celery.py, times in services.schedule)."""

import logging

from celery import shared_task
from django.contrib.auth import get_user_model

from app_veltrix.enums import ScanKind
from app_veltrix.services.checks import run_check
from app_veltrix.services.inventory import load_inventory
from app_veltrix.services.monitoring import run_monitoring
from app_veltrix.services.schedule import claim_due
from app_veltrix.services.versions import check_versions

logger = logging.getLogger(__name__)


@shared_task
def schedule_tick_task() -> str:
    """Every minute: starts the monitoring, the nightly check and the version round when the configuration says
    they are due."""
    due = claim_due()
    if due.monitoring:
        monitor_task.delay()
    if due.nightly:
        nightly_check_task.delay()
    if due.versions:
        version_check_task.delay()
    return f"monitoring={due.monitoring} nightly={due.nightly} versions={due.versions}"


@shared_task
def monitor_task() -> int:
    """Monitoring round (every SiteConfig.monitoring_every_minutes); returns the number of changes reported."""
    return len(run_monitoring(inventory=load_inventory()))


@shared_task
def nightly_check_task() -> str:
    """The whole nightly chain: new SBOMs from the host, Grype, analysis, morning email."""
    return run_check(kind=ScanKind.NIGHTLY, rebuild_sboms=True).subject


@shared_task
def manual_check_task(
    *, rebuild_sboms: bool = False, scan_images: bool = True, send: bool = True, user_id: int | None = None
) -> str:
    """A check started by hand from the web app."""
    user = get_user_model().objects.filter(pk=user_id).first() if user_id else None
    return run_check(
        kind=ScanKind.MANUAL, rebuild_sboms=rebuild_sboms, scan_images=scan_images, send=send, user=user
    ).subject


@shared_task
def version_check_task() -> int:
    """New versions of the images in use (scheduled, or by hand); returns how many references were checked."""
    return check_versions(inventory=load_inventory()).images
