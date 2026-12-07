"""Monitoring rounds: changes, stale inventory, collector errors, emails archived."""

import time

from django.test import TestCase, override_settings

from app_veltrix.enums import MonitorEventKind, NotificationKind
from app_veltrix.models import MonitorEvent, MonitorState, Notification
from app_veltrix.services.monitoring import Change, compare, run_monitoring, snapshot
from tests.veltrix_data import container, guest, inventory, use_targets


class MonitoringTests(TestCase):
    def setUp(self):
        self.sent = use_targets(self)

    def test_first_round_only_records(self):
        self.assertEqual(run_monitoring(inventory=inventory()), [])
        self.assertIsNotNone(MonitorState.load().snapshot)

    def test_container_change_is_emailed_and_archived(self):
        run_monitoring(inventory=inventory())
        events = run_monitoring(inventory=inventory([container(health="unhealthy")]))
        self.assertEqual([e.kind for e in events], [MonitorEventKind.CHANGE])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(
            self.sent[0].title,
            "[Veltrix] Changes: Container ct101/web: running/healthy -> running/unhealthy",
        )
        self.assertEqual(Notification.objects.get().kind, NotificationKind.MONITORING)
        self.assertEqual(MonitorEvent.objects.get().notification, Notification.objects.get())

    def test_stale_inventory_is_reported_once_then_recovery(self):
        run_monitoring(inventory=inventory())
        old = inventory(collected=time.time() - 3600)
        self.assertEqual([e.kind for e in run_monitoring(inventory=old)], [MonitorEventKind.INVENTORY_STALE])
        self.assertEqual(run_monitoring(inventory=old), [])
        self.assertEqual([e.kind for e in run_monitoring(inventory=inventory())], [MonitorEventKind.INVENTORY_BACK])

    def test_compare(self):
        before = snapshot(inventory([container(), container(name="db")]))
        stopped = inventory(guests=[guest(containers=[container()], state="stopped")])
        self.assertEqual(
            compare(before, snapshot(stopped)),
            [Change("Guest ct101 docker: running -> stopped (ATTENTION: it has autostart)", "bad")],
        )
        self.assertEqual(
            compare(before, snapshot(inventory([container()]))), [Change("Container ct101/db gone", "bad")]
        )

    @override_settings(SITE_ADDRESS="https://veltrix.example")
    def test_html_email_colors_the_change(self):
        run_monitoring(inventory=inventory())
        run_monitoring(inventory=inventory([container(health="unhealthy")]))
        broken = Notification.objects.latest("pk")
        self.assertIn("Needs attention", broken.html)
        self.assertIn("ct101/web", broken.html)
        self.assertIn("https://veltrix.example/monitoring/", broken.html)
        self.assertIn("#dc2626", broken.html)
        run_monitoring(inventory=inventory())
        back = Notification.objects.latest("pk")
        self.assertIn("All regular again", back.html)
        self.assertIn("#16a34a", back.html)
        self.assertEqual(self.sent[-1].body_format, "html")
        self.assertEqual(self.sent[-1].body, back.html)

    def test_plain_notices_get_the_html_too(self):
        run_monitoring(inventory=inventory())
        run_monitoring(inventory=inventory(collected=time.time() - 3600))
        self.assertIn("Inventory stale", Notification.objects.latest("pk").html)
