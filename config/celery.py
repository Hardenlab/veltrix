"""Celery application for the config project. Beat ticks every minute; what runs when is in the site configuration
(app_veltrix.services.schedule)."""

import os

from celery import Celery
from celery.signals import task_postrun, task_prerun

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings.dev")

app = Celery("config")
app.config_from_object("django.conf:settings", namespace="CELERY")
app.autodiscover_tasks()

# Keep Django's LOGGING config: without this, Celery's `-l info` setup replaces the root logger.
app.conf.worker_hijack_root_logger = False

app.conf.beat_schedule = {
    "schedule-tick-every-minute": {"task": "app_veltrix.tasks.schedule_tick_task", "schedule": 60.0},
}


@task_prerun.connect
def _site_locale(**_):
    """Every task works in the site's language and time zone (messages, the nightly hour), like the pages do."""
    from core.site_locale import activate_site_locale

    activate_site_locale()


@task_postrun.connect
def _default_locale(**_):
    from core.site_locale import deactivate_site_locale

    deactivate_site_locale()
