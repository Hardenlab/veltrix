"""When the scheduled work runs, from the site configuration (SiteConfig), checked every minute by beat.

- Nightly check: once a day, at SiteConfig.nightly_time; an app that was down at that time catches up when it
  comes back, within CATCH_UP (a restart late in the evening doesn't start a full check).
- New versions: every SiteConfig.versions_every_hours.
- Monitoring: every SiteConfig.monitoring_every_minutes.
Times are in the site's time zone (SiteConfig.time_zone, activated for every task: config/celery.py).
Each start is recorded in ScheduleState before the task is queued, under a row lock: two ticks never start the
same work twice, and a check that fails isn't retried every minute (the monitoring reports a missing check).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from app_veltrix.models import ScheduleState, SiteConfig

#: How late a missed nightly check still starts.
CATCH_UP = timedelta(hours=6)
#: Ticks don't fall on the exact second: an interval counts as elapsed this much early, so a 5-minute round
#: doesn't slip to 6.
SLACK = timedelta(seconds=30)


@dataclass
class Due:
    nightly: bool = False
    versions: bool = False
    monitoring: bool = False


def _elapsed(last: datetime | None, every: timedelta, now: datetime) -> bool:
    return last is None or now - last >= every - SLACK


def due(*, config: SiteConfig, state: ScheduleState, now: datetime) -> Due:
    local = timezone.localtime(now, config.zone)
    start = local.replace(hour=config.nightly_time.hour, minute=config.nightly_time.minute, second=0, microsecond=0)
    nightly = start <= local < start + CATCH_UP and state.nightly_on != local.date()
    versions = _elapsed(state.versions_at, timedelta(hours=max(1, config.versions_every_hours)), now)
    monitoring = _elapsed(state.monitoring_at, timedelta(minutes=max(1, config.monitoring_every_minutes)), now)
    return Due(nightly=nightly, versions=versions, monitoring=monitoring)


def claim_due(*, now: datetime | None = None) -> Due:
    """What is due now, recorded as started."""
    now = now or timezone.now()
    config = SiteConfig.load()
    with transaction.atomic():
        state = ScheduleState.objects.select_for_update().get(pk=ScheduleState.load().pk)
        result = due(config=config, state=state, now=now)
        if result.nightly:
            state.nightly_on = timezone.localdate(now, config.zone)
        if result.versions:
            state.versions_at = now
        if result.monitoring:
            state.monitoring_at = now
        state.save()
    return result
