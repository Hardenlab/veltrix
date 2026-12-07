"""Morning email: content, escaping of outside data, sending and archive."""

from django.test import TestCase

from app_veltrix.enums import DecisionStatus, ExposureLevel
from app_veltrix.services.decisions import decide
from app_veltrix.services.reports import morning_email
from app_veltrix.services.vulnerabilities import analyse
from tests.veltrix_data import record, records


class MorningEmailTests(TestCase):
    def test_sections(self):
        analyse(records=records(record(), record(cve="CVE-2026-0002")), compliance=[], errors=[])
        decide(
            image_pattern="acme/web",
            cves=["CVE-2026-0002"],
            status=DecisionStatus.TO_FIX,
            reason="replace with Caddy",
            decided_by="test",
        )
        analysis = analyse(
            records=records(
                record(),
                record(cve="CVE-2026-0002"),
                record("acme/edge", "CVE-2026-0009", kev=True, level=ExposureLevel.INTERNET),
            ),
            compliance=["ct101/x: R2 tag 'latest'"],
            errors=["SBOM vecchie"],
        )
        subject, text, html = morning_email(analysis)
        self.assertEqual(subject, "Vulnerabilities: 1 new, 1 to decide, 1 KEV, 1 violations, ERRORS")
        for part in (
            "== KEVS WITHOUT A DECISION",
            "== NEW (1)",
            "== TO DECIDE (1)",
            "== TO FIX",
            "replace with Caddy",
            "R2 tag",
            "SBOM vecchie",
        ):
            self.assertIn(part, text)
        self.assertIn("To fix (action planned) (1)", html)
        self.assertIn(">internet<", html)

    def test_outside_data_is_escaped_and_links_are_http_only(self):
        evil = record(image="acme/<script>x</script>", description="<img src=x onerror=alert(1)>")
        evil.url = "javascript:alert(1)"
        analyse(records=records(record()), compliance=[], errors=[])
        _, _, html = morning_email(analyse(records=records(record(), evil), compliance=[], errors=[]))
        self.assertNotIn("<script>x", html)
        self.assertNotIn("javascript:", html)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2026-0001", html)
