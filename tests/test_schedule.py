"""When the scheduled work runs: the nightly check once a day from its time (in the site's zone), versions every
N hours, monitoring every N minutes."""

from datetime import datetime, time, timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from app_veltrix.models import ScheduleState, SiteConfig
from app_veltrix.services.schedule import claim_due
from app_veltrix.tasks import schedule_tick_task


def at(hour, minute=0, day=0):
    base = timezone.make_aware(datetime(2026, 12, 6, hour, minute))
    return base + timedelta(days=day)


class ScheduleTests(TestCase):
    def setUp(self):
        SiteConfig.objects.update_or_create(pk=1, defaults={"nightly_time": time(5, 0), "versions_every_hours": 6})

    def test_nightly_once_a_day_from_its_time(self):
        self.assertFalse(claim_due(now=at(4, 59)).nightly)
        self.assertTrue(claim_due(now=at(5, 0)).nightly)
        self.assertFalse(claim_due(now=at(5, 1)).nightly)
        self.assertFalse(claim_due(now=at(23, 0)).nightly)
        self.assertTrue(claim_due(now=at(9, 30, day=1)).nightly)  # catches up when it was down at 05:00
        self.assertFalse(claim_due(now=at(11, 1, day=2)).nightly)  # but not more than 6 hours late

    def test_versions_every_n_hours(self):
        self.assertTrue(claim_due(now=at(1)).versions)
        self.assertFalse(claim_due(now=at(6, 59)).versions)
        self.assertTrue(claim_due(now=at(7)).versions)
        self.assertEqual(ScheduleState.load().versions_at, at(7))

    def test_nightly_at_the_site_time_zone(self):
        SiteConfig.objects.filter(pk=1).update(time_zone="Europe/Rome")  # UTC+1 in December
        self.assertFalse(claim_due(now=at(3, 59)).nightly)
        self.assertTrue(claim_due(now=at(4, 0)).nightly)
        self.assertEqual(ScheduleState.load().nightly_on, at(4).date())

    def test_monitoring_every_n_minutes(self):
        SiteConfig.objects.filter(pk=1).update(monitoring_every_minutes=5)
        self.assertTrue(claim_due(now=at(1)).monitoring)
        self.assertFalse(claim_due(now=at(1, 4)).monitoring)
        # A tick a few seconds early still counts: the round doesn't slip to 6 minutes.
        self.assertTrue(claim_due(now=at(1, 5) - timedelta(seconds=10)).monitoring)
        SiteConfig.objects.filter(pk=1).update(monitoring_every_minutes=15)
        self.assertFalse(claim_due(now=at(1, 14)).monitoring)
        self.assertTrue(claim_due(now=at(1, 20)).monitoring)

    def test_tick_queues_what_is_due(self):
        with (
            mock.patch("app_veltrix.tasks.monitor_task.delay") as monitoring,
            mock.patch("app_veltrix.tasks.nightly_check_task.delay") as nightly,
            mock.patch("app_veltrix.tasks.version_check_task.delay") as versions,
            mock.patch("app_veltrix.services.schedule.timezone.now", return_value=at(5, 0)),
        ):
            schedule_tick_task()
            schedule_tick_task()
        self.assertEqual(nightly.call_count, 1)
        self.assertEqual(versions.call_count, 1)
        self.assertEqual(monitoring.call_count, 1)
