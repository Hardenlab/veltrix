"""The web pages: rendering, filters, decisions (single, bulk, preview, revoke), CSV, starting a check, emails.

# MARK index: Rendering, Vulnerabilities, Decisions, Checks, Emails
"""

from unittest import mock

from django.test import TestCase
from django.urls import reverse

from app_veltrix.enums import FindingStatus
from app_veltrix.models import Decision, Finding, Scan, Vulnerability
from tests.page_helpers import VerifiedTestCase
from tests.veltrix_pages import make_sample_data


def page_urls(analysis, decision, email) -> list[str]:
    vuln = Vulnerability.objects.get(cve="CVE-2026-0009")
    return [
        reverse("home"),
        reverse("veltrix:vulnerabilities"),
        reverse("veltrix:vulnerability", kwargs={"pk": vuln.pk}),
        reverse("veltrix:decisions"),
        reverse("veltrix:decision-create"),
        reverse("veltrix:decision-create") + "?image=acme/web&cve=CVE-2026-0001",
        reverse("veltrix:decision-preview") + "?image_pattern=acme/web&cves=*",
        reverse("veltrix:decision-revoke", kwargs={"pk": decision.pk}),
        reverse("veltrix:scans"),
        reverse("veltrix:scan", kwargs={"pk": analysis.scan.pk}),
        reverse("veltrix:scan-run"),
        reverse("veltrix:notifications"),
        reverse("veltrix:notification", kwargs={"pk": email.pk}),
        reverse("veltrix:monitoring"),
        reverse("veltrix:versions"),
    ]


# MARK: Rendering


class AccessTests(TestCase):
    def test_every_page_requires_login(self):
        analysis, decision, email = make_sample_data()
        for url in [
            *page_urls(analysis, decision, email),
            reverse("veltrix:notification-html", kwargs={"pk": email.pk}),
        ]:
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 302)


class EmptyPagesTests(VerifiedTestCase):
    def test_pages_without_any_check(self):
        for name in ("home", "veltrix:vulnerabilities", "veltrix:decisions", "veltrix:scans", "veltrix:notifications"):
            with self.subTest(name=name):
                self.assertEqual(self.client.get(reverse(name)).status_code, 200)


# MARK: Vulnerabilities


class VulnerabilityPagesTests(VerifiedTestCase):
    def setUp(self):
        super().setUp()
        self.analysis, self.decision, self.email = make_sample_data()

    def test_dashboard_shows_counts_and_open_kevs(self):
        response = self.client.get(reverse("home"))
        self.assertContains(response, "CVE-2026-0009")
        self.assertContains(response, "KEVs without a decision (1)")

    def test_older_check_stays_selected_when_filtering(self):
        url = reverse("veltrix:vulnerabilities")
        first = Scan.objects.order_by("started_at").first()
        older = self.client.get(f"{url}?scan={first.pk}")
        self.assertContains(older, f'<input type="hidden" name="scan" value="{first.pk}">', html=True)
        self.assertContains(older, "go to the last check")
        self.assertContains(older, f'href="?scan={first.pk}"')  # "Azzera" keeps the check
        self.assertEqual(len(older.context["table"].rows), 2)
        latest = self.client.get(url)
        self.assertNotContains(latest, 'name="scan"')
        self.assertContains(latest, "(the last one)")

    def test_list_filters(self):
        url = reverse("veltrix:vulnerabilities")
        cases = {"": 3, "?status=open": 2, "?status=to_fix": 1, "?kev=true": 1, "?image=acme/edge": 1,
                 "?severity=critical": 1, "?exposure_level=0": 1, "?q=0009": 1, "?q=libx": 3}  # fmt: skip
        for query, expected in cases.items():
            with self.subTest(query=query):
                table = self.client.get(url + query).context["table"]
                self.assertEqual(len(table.rows), expected)

    def test_list_sorts_by_severity_rank(self):
        response = self.client.get(reverse("veltrix:vulnerabilities") + "?sort=severity")
        self.assertEqual(response.context["table"].rows[0].record.severity, "critical")

    def test_older_check(self):
        first = self.analysis.scan.__class__.objects.order_by("started_at").first()
        response = self.client.get(reverse("veltrix:vulnerabilities") + f"?scan={first.pk}")
        self.assertEqual(len(response.context["table"].rows), 2)

    def test_detail_shows_context_and_decisions(self):
        vuln = Vulnerability.objects.get(cve="CVE-2026-0002")
        response = self.client.get(reverse("veltrix:vulnerability", kwargs={"pk": vuln.pk}))
        self.assertContains(response, "aggiornare")
        self.assertContains(response, "libx")
        self.assertEqual(len(response.context["history"]), 2)


# MARK: Decisions


class DecisionPagesTests(VerifiedTestCase):
    def setUp(self):
        super().setUp()
        self.analysis, self.decision, self.email = make_sample_data()
        self.url = reverse("veltrix:decision-create")

    def test_manual_decision(self):
        response = self.client.post(
            self.url + "?next=/vulnerabilita/",
            {"image_pattern": "acme/web", "cves": "CVE-2026-0001", "status": "accepted", "reason": "LAN only"},
        )
        self.assertRedirects(response, "/vulnerabilita/", fetch_redirect_response=False)
        decision = Decision.objects.get(cve="CVE-2026-0001")
        self.assertEqual((decision.decided_by, decision.user), ("tester", self.user))
        self.assertEqual(Finding.objects.filter(status=FindingStatus.ACCEPTED).count(), 1)

    def test_service_errors_are_shown_on_the_form(self):
        response = self.client.post(
            self.url, {"image_pattern": "missing/image", "cves": "*", "status": "accepted", "reason": "x"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "no vulnerability recorded")

    def test_bulk_decision_across_images(self):
        ids = list(Finding.objects.filter(status__in=["new", "to_decide"]).values_list("pk", flat=True))
        response = self.client.get(self.url, {"finding": ids})
        self.assertContains(response, "One decision for each of the 2 selected vulnerabilities")
        targets = response.context["form"].fields["targets"].initial
        response = self.client.post(self.url, {"targets": targets, "status": "not_affected", "reason": "not exposed"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(set(Decision.objects.filter(status="not_affected").values_list("image_pattern", "cve")),
                         {("acme/web", "CVE-2026-0001"), ("acme/edge", "CVE-2026-0009")})  # fmt: skip

    def test_bulk_without_selection_goes_back(self):
        response = self.client.get(self.url + "?finding=&next=/vulnerabilita/")
        self.assertRedirects(response, "/vulnerabilita/", fetch_redirect_response=False)

    def test_tampered_target_is_refused(self):
        response = self.client.post(self.url, {"targets": ["x|y"], "status": "accepted", "reason": "x"})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Decision.objects.filter(cve="Y").exists())

    def test_preview_follows_star_rules(self):
        response = self.client.get(reverse("veltrix:decision-preview"), {"image_pattern": "acme/*", "cves": "*"})
        covered = {f.vulnerability.cve for f in response.context["preview"]}
        self.assertEqual(covered, {"CVE-2026-0001", "CVE-2026-0002"})  # the KEV is never covered by *

    def test_revoke(self):
        url = reverse("veltrix:decision-revoke", kwargs={"pk": self.decision.pk})
        self.client.post(url)
        self.decision.refresh_from_db()
        self.assertEqual(self.decision.revoked_by, "tester")
        latest = self.analysis.scan.findings  # older checks keep their history
        self.assertEqual(latest.filter(status=FindingStatus.TO_FIX).count(), 0)
        self.assertEqual(self.client.get(url).status_code, 302)

    def test_csv(self):
        response = self.client.get(reverse("veltrix:decision-csv"))
        self.assertEqual(response["Content-Type"], "text/csv; charset=utf-8")
        self.assertIn("acme/web,CVE-2026-0002,to_fix", response.content.decode())


# MARK: Checks


class RunCheckTests(VerifiedTestCase):
    def test_starts_the_task(self):
        with mock.patch("app_veltrix.views.scans.manual_check_task") as task:
            response = self.client.post(reverse("veltrix:scan-run"), {"scan_images": "on"})
        task.delay.assert_called_once_with(rebuild_sboms=False, scan_images=True, send=False, user_id=self.user.pk)
        self.assertRedirects(response, reverse("veltrix:scans"), fetch_redirect_response=False)


class RunVersionCheckTests(VerifiedTestCase):
    def test_post_only_starts_the_task(self):
        url = reverse("veltrix:versions-run")
        self.assertEqual(self.client.get(url).status_code, 405)
        with mock.patch("app_veltrix.views.versions.version_check_task") as task:
            response = self.client.post(url)
        task.delay.assert_called_once_with()
        self.assertRedirects(response, reverse("veltrix:versions"), fetch_redirect_response=False)


# MARK: Emails


class EmailPagesTests(VerifiedTestCase):
    def test_html_is_sandboxed_and_framed_by_us_only(self):
        _, _, email = make_sample_data()
        response = self.client.get(reverse("veltrix:notification-html", kwargs={"pk": email.pk}))
        policy = response["Content-Security-Policy"]
        self.assertIn("sandbox allow-popups allow-popups-to-escape-sandbox", policy)
        self.assertIn("default-src 'none'", policy)
        self.assertIn("frame-ancestors 'self'", policy)
        self.assertEqual(response["X-Frame-Options"], "SAMEORIGIN")
        self.assertContains(response, '<base target="_blank">')
        page = self.client.get(reverse("veltrix:notification", kwargs={"pk": email.pk}))
        self.assertContains(page, 'sandbox="allow-popups allow-popups-to-escape-sandbox"')
