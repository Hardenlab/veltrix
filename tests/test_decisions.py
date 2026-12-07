"""Decision rules: precedence, `*` limits (KEV, later CVEs), expiry, version limit, validation, revocation."""

from datetime import timedelta

from django.test import TestCase
from django.utils import timezone

from app_veltrix.enums import DecisionStatus, FindingStatus
from app_veltrix.models import Decision, Finding
from app_veltrix.services import decisions as rules
from app_veltrix.services.vulnerabilities import analyse
from tests.veltrix_data import record, records


def make_decision(image="acme/web", cve="*", status=DecisionStatus.ACCEPTED, days_ago=0, **kwargs) -> Decision:
    return Decision.objects.create(
        image_pattern=image,
        cve=cve,
        status=status,
        reason="motivo",
        decided_by="test",
        decided_at=timezone.now() - timedelta(days=days_ago),
        **kwargs,
    )


class ResolveTests(TestCase):
    def resolve(self, cve="CVE-2026-0001", kev=False, first_seen_days_ago=5, reported=True):
        today = timezone.localdate()
        return rules.resolve(
            image="acme/web",
            cve=cve,
            kev=kev,
            first_seen=today - timedelta(days=first_seen_days_ago),
            reported=reported,
            decisions=rules.active_decisions(),
            today=today,
        )

    def test_without_decision_status_depends_on_reporting(self):
        self.assertEqual(self.resolve(reported=False).status, FindingStatus.NEW)
        self.assertEqual(self.resolve(reported=True).status, FindingStatus.TO_DECIDE)

    def test_specific_cve_wins_over_star_even_if_older(self):
        make_decision(cve="CVE-2026-0001", status=DecisionStatus.TO_FIX, days_ago=3)
        make_decision(cve="*", status=DecisionStatus.ACCEPTED, days_ago=1)
        self.assertEqual(self.resolve().status, FindingStatus.TO_FIX)

    def test_most_recent_wins_among_equals(self):
        make_decision(status=DecisionStatus.TO_FIX, days_ago=3)
        make_decision(status=DecisionStatus.NOT_AFFECTED, days_ago=1)
        self.assertEqual(self.resolve().status, FindingStatus.NOT_AFFECTED)

    def test_star_never_covers_kev(self):
        make_decision(cve="*")
        self.assertEqual(self.resolve(kev=True).status, FindingStatus.TO_DECIDE)
        make_decision(cve="CVE-2026-0001")
        self.assertEqual(self.resolve(kev=True).status, FindingStatus.ACCEPTED)

    def test_star_does_not_cover_cves_seen_after_the_decision(self):
        make_decision(cve="*", days_ago=2)
        self.assertEqual(self.resolve(first_seen_days_ago=3).status, FindingStatus.ACCEPTED)
        self.assertEqual(self.resolve(first_seen_days_ago=0).status, FindingStatus.TO_DECIDE)

    def test_image_pattern(self):
        make_decision(image="acme/*")
        self.assertEqual(self.resolve().status, FindingStatus.ACCEPTED)

    def test_expired_decision_no_longer_applies_and_is_reported(self):
        expired = make_decision(expires_on=timezone.localdate() - timedelta(days=1))
        result = self.resolve()
        self.assertEqual(result.status, FindingStatus.TO_DECIDE)
        self.assertEqual(result.expired, expired)

    def test_revoked_decision_no_longer_applies(self):
        decision = make_decision()
        self.assertEqual(rules.revoke(ids=[decision.pk], revoked_by="test"), 1)
        self.assertEqual(self.resolve().status, FindingStatus.TO_DECIDE)
        self.assertEqual(rules.revoke(ids=[decision.pk], revoked_by="test"), 0)
        self.assertTrue(Decision.objects.filter(pk=decision.pk).exists())


class DecideTests(TestCase):
    def setUp(self):
        analyse(records=records(record(), record(cve="CVE-2026-0002", kev=True)), compliance=[], errors=[])

    def decide(self, **kwargs):
        args = {
            "image_pattern": "acme/web",
            "cves": ["CVE-2026-0001"],
            "status": DecisionStatus.ACCEPTED,
            "reason": "not reachable",
            "decided_by": "test",
        }
        return rules.decide(**(args | kwargs))

    def test_decision_reclassifies_the_latest_check_at_once(self):
        self.decide()
        finding = Finding.objects.get(vulnerability__cve="CVE-2026-0001")
        self.assertEqual(finding.status, FindingStatus.ACCEPTED)
        self.assertIsNotNone(finding.decision)

    def test_star_leaves_the_kev_to_decide(self):
        self.decide(cves=["*"])
        self.assertEqual(Finding.objects.get(vulnerability__cve="CVE-2026-0002").status, FindingStatus.TO_DECIDE)

    def test_one_decision_per_cve(self):
        created = self.decide(cves=["cve-2026-0001", "CVE-2026-0002", "CVE-2026-0001"])
        self.assertEqual([d.cve for d in created], ["CVE-2026-0001", "CVE-2026-0002"])

    def test_invalid_input_is_refused(self):
        cases = [
            {"reason": " "},
            {"cves": []},
            {"cves": ["*", "CVE-2026-0001"]},
            {"cves": ["not a cve"]},
            {"status": "risolta"},
            {"image_pattern": "other/image"},
            {"expires_on": timezone.localdate() - timedelta(days=1)},
            {"version": "0.18 beta"},
        ]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(rules.DecisionError):
                self.decide(**case)
        self.assertFalse(Decision.objects.exists())

    def test_decision_limited_to_a_version(self):
        decision = self.decide(version="1.0")[0]
        self.assertEqual(Finding.objects.get(vulnerability__cve="CVE-2026-0001").status, FindingStatus.ACCEPTED)
        same = analyse(records=records(record(tag="acme/web:1.0")), compliance=[], errors=[])
        self.assertEqual(same.findings[0].status, FindingStatus.ACCEPTED)
        newer = analyse(records=records(record(tag="acme/web:1.1")), compliance=[], errors=[])
        self.assertEqual(newer.findings[0].status, FindingStatus.TO_DECIDE)
        self.assertEqual(newer.expired, [decision])
        self.assertEqual(decision.end_label, "applied only to version 1.0")
        self.assertIn(",1.0,", rules.export_csv())

    def test_version_limit_holds_for_rebuilds_of_that_version(self):
        self.decide(version="1.0")
        for tag, status in (
            ("1.0-20261205", FindingStatus.ACCEPTED),
            ("1.0-20261205-2", FindingStatus.ACCEPTED),
            ("1.0-rc1", FindingStatus.TO_DECIDE),
            ("1.0.1-20261205", FindingStatus.TO_DECIDE),
        ):
            with self.subTest(tag=tag):
                result = analyse(records=records(record(tag=f"acme/web:{tag}")), compliance=[], errors=[])
                self.assertEqual(result.findings[0].status, status)

    def test_move_decisions_to_a_new_image_name(self):
        old = make_decision(image="acme/web", cve="CVE-2026-0001", version="1.0", days_ago=3)
        moved = rules.move_decisions(from_image="acme/web", to_image="ghcr.io/x/web", moved_by="test")
        self.assertEqual(len(moved), 1)
        new = moved[0]
        self.assertEqual(
            (new.image_pattern, new.cve, new.version, new.decided_at),
            ("ghcr.io/x/web", "CVE-2026-0001", "1.0", old.decided_at),
        )
        self.assertIn(f"decision #{old.pk}", new.reason)
        old.refresh_from_db()
        self.assertIsNotNone(old.revoked_at)
        self.assertIn("ghcr.io/x/web", old.revoked_by)
        result = analyse(
            records=records(record(image="ghcr.io/x/web", tag="ghcr.io/x/web:1.0-20261205")), compliance=[], errors=[]
        )
        self.assertEqual(result.findings[0].status, FindingStatus.ACCEPTED)
        with self.assertRaises(rules.DecisionError):
            rules.move_decisions(from_image="acme/web", to_image="ghcr.io/x/web", moved_by="test")

    def test_ghsa_ids_keep_their_case(self):
        analyse(records=records(record(cve="GHSA-29pf-2h5f-8g72")), compliance=[], errors=[])
        decision = self.decide(cves=["ghsa-29PF-2h5f-8g72"])[0]
        self.assertEqual(decision.cve, "GHSA-29pf-2h5f-8g72")
        finding = Finding.objects.filter(vulnerability__cve="GHSA-29pf-2h5f-8g72").latest("pk")
        self.assertEqual(finding.status, FindingStatus.ACCEPTED)
        self.assertEqual(rules.normalize_id(" cve-2026-0001 "), "CVE-2026-0001")

    def test_image_tag(self):
        self.assertEqual(rules.image_tag("camera-local:0.18.3"), "0.18.3")
        self.assertEqual(rules.image_tag("localhost:5000/app"), "latest")
        self.assertEqual(rules.image_tag("ghcr.io/a/b:1.2-alpine"), "1.2-alpine")

    def test_csv_export(self):
        decision = self.decide()[0]
        rules.revoke(ids=[decision.pk], revoked_by="test")
        self.assertEqual(rules.export_csv().count("\n"), 1)
        exported = rules.export_csv(include_revoked=True)
        self.assertIn("acme/web,CVE-2026-0001,accepted,not reachable", exported)

    def test_csv_import_round_trip_and_idempotent(self):
        kept = self.decide()[0]
        make_decision(image="acme/db", cve="CVE-2026-0002", version="2.0", expires_on=timezone.localdate())
        rules.revoke(ids=[kept.pk], revoked_by="test")
        exported = rules.export_csv(include_revoked=True)
        before = list(
            Decision.objects.order_by("pk").values_list("image_pattern", "cve", "status", "version", "revoked_by")
        )
        Decision.objects.all().delete()

        self.assertEqual(rules.import_csv(exported), rules.ImportResult(added=2, skipped=0))
        after = list(
            Decision.objects.order_by("pk").values_list("image_pattern", "cve", "status", "version", "revoked_by")
        )
        self.assertEqual(after, before)
        self.assertEqual(rules.import_csv(exported), rules.ImportResult(added=0, skipped=2))  # same file again

    def test_csv_import_is_all_or_nothing(self):
        header = ",".join(rules.CSV_FIELDS)
        good = "1,acme/web,CVE-2026-0001,accepted,ok,2026-12-01T10:00:00+01:00,,,me,,"
        bad = "2,acme/web,CVE-2026-0002,maybe,ok,2026-12-01T10:00:00+01:00,,,me,,"
        with self.assertRaisesRegex(rules.DecisionError, "line 3: unknown status"):
            rules.import_csv(f"{header}\n{good}\n{bad}\n")
        self.assertFalse(Decision.objects.exists())
        with self.assertRaisesRegex(rules.DecisionError, "missing columns"):
            rules.import_csv("image_pattern,cve\nx,y\n")
