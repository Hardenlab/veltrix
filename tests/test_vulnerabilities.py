"""The morning analysis over several days: baseline, new, reported, resolved, reappeared, dry run, retention."""

from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils import timezone

from app_veltrix.enums import FindingStatus
from app_veltrix.models import Finding, Scan, Vulnerability
from app_veltrix.services.vulnerabilities import analyse, mark_reported
from tests.veltrix_data import record, records


def run(*items, **kwargs):
    return analyse(records=records(*items), compliance=kwargs.pop("compliance", []), errors=[], **kwargs)


def on_day(days: int):
    """Runs the analysis as if `days` days had passed."""
    return mock.patch("django.utils.timezone.now", return_value=timezone.now() + timedelta(days=days))


class AnalysisTests(TestCase):
    def test_baseline_marks_everything_to_decide_and_reported(self):
        analysis = run(record(), record(cve="CVE-2026-0002"))
        self.assertTrue(analysis.baseline)
        self.assertEqual(len(analysis.with_status(FindingStatus.TO_DECIDE)), 2)
        self.assertFalse(Vulnerability.objects.filter(reported_on__isnull=True).exists())
        self.assertIn("starting point", analysis.subject)
        self.assertTrue(analysis.should_send)

    def test_new_vulnerability_is_listed_once_then_stays_to_decide(self):
        run(record())
        with on_day(1):
            analysis = run(record(), record(cve="CVE-2026-0002"))
            self.assertEqual([f.record.cve for f in analysis.with_status(FindingStatus.NEW)], ["CVE-2026-0002"])
            self.assertEqual(analysis.subject, "Vulnerabilities: 1 new, 1 to decide")
            mark_reported(analysis=analysis)
        with on_day(2):
            analysis = run(record(), record(cve="CVE-2026-0002"))
        self.assertEqual(len(analysis.with_status(FindingStatus.TO_DECIDE)), 2)
        self.assertTrue(Scan.objects.filter(notified=True).exists())

    def test_new_stays_new_if_the_email_did_not_go_out(self):
        run(record())
        with on_day(1):
            run(record(), record(cve="CVE-2026-0002"))
        with on_day(2):
            analysis = run(record(), record(cve="CVE-2026-0002"))
        self.assertEqual(len(analysis.with_status(FindingStatus.NEW)), 1)

    def test_resolved_then_reappeared_is_new_again(self):
        run(record(), record(cve="CVE-2026-0002"))
        with on_day(1):
            analysis = run(record())
            self.assertEqual(analysis.resolved, [("acme/web", "CVE-2026-0002")])
        self.assertIsNotNone(Vulnerability.objects.get(cve="CVE-2026-0002").resolved_on)
        with on_day(5):
            analysis = run(record(), record(cve="CVE-2026-0002"))
        back = analysis.with_status(FindingStatus.NEW)
        self.assertEqual([f.record.cve for f in back], ["CVE-2026-0002"])
        self.assertEqual(back[0].first_seen, timezone.localdate() + timedelta(days=5))
        self.assertIsNone(Vulnerability.objects.get(cve="CVE-2026-0002").resolved_on)

    def test_image_update_keeps_the_history(self):
        run(record(tag="acme/web:1.0"))
        with on_day(1):
            analysis = run(record(tag="acme/web:1.1"))
        self.assertEqual(analysis.with_status(FindingStatus.TO_DECIDE)[0].record.tag, "acme/web:1.1")
        self.assertEqual(Vulnerability.objects.count(), 1)

    def test_dry_run_writes_nothing(self):
        run(record())
        with on_day(1):
            analysis = run(record(), record(cve="CVE-2026-0002"), save=False)
        self.assertEqual(len(analysis.with_status(FindingStatus.NEW)), 1)
        self.assertEqual(Scan.objects.count(), 1)
        self.assertEqual(Vulnerability.objects.count(), 1)

    def test_old_checks_are_deleted_vulnerabilities_stay(self):
        run(record())
        with on_day(61):
            run(record())
        self.assertEqual(Scan.objects.count(), 1)
        self.assertEqual(Finding.objects.count(), 1)
        self.assertEqual(Vulnerability.objects.count(), 1)

    def test_nothing_open_means_no_email(self):
        run()
        with on_day(1):
            analysis = run()
        self.assertFalse(analysis.should_send)
        with on_day(2):
            self.assertTrue(run(compliance=["ct101/x: R2 tag 'latest'"]).should_send)

    def test_subject_counts_open_kevs(self):
        run(record())
        with on_day(1):
            analysis = run(record(), record(cve="CVE-2026-0003", kev=True))
        self.assertEqual(analysis.subject, "Vulnerabilities: 1 new, 1 to decide, 1 KEV")
