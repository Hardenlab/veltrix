"""Languages: English by default, the Italian translation complete and chosen in the General settings.

# MARK index: Catalogue, Site language
"""

import re
from pathlib import Path

from django.conf import settings
from django.test import TestCase
from django.urls import reverse
from django.utils import translation

from app_veltrix.enums import DecisionStatus, ExposureLevel
from app_veltrix.models import SiteConfig
from app_veltrix.services.decisions import decide
from app_veltrix.services.reports import morning_email
from app_veltrix.services.vulnerabilities import analyse
from core.dates import short_date
from core.site_locale import activate_site_locale, deactivate_site_locale
from tests.page_helpers import VerifiedTestCase
from tests.veltrix_data import record, records
from tests.veltrix_pages import make_sample_data

CATALOGUE = Path(settings.BASE_DIR) / "locale" / "it" / "LC_MESSAGES" / "django.po"

# MARK: Catalogue


def untranslated(po_text: str) -> list[str]:
    """The msgids of a .po file whose translation is empty (the header excluded) or marked fuzzy."""
    missing = []
    for entry in po_text.split("\n\n"):
        ids = re.search(r'^msgid "(.*?)"\n((?:".*"\n)*)', entry + "\n", re.M)
        if not ids:
            continue
        msgid = ids.group(1) + "".join(re.findall(r'^"(.*)"$', ids.group(2), re.M))
        if not msgid:
            continue  # header
        strs = re.findall(r'^msgstr(?:\[\d\])? "(.*?)"\n((?:".*"\n)*)', entry + "\n", re.M)
        if "#, fuzzy" in entry or any(not (first + "".join(re.findall(r'"(.*)"', rest))) for first, rest in strs):
            missing.append(msgid)
    return missing


class CatalogueTests(TestCase):
    def test_every_message_has_an_italian_translation(self):
        self.assertEqual(untranslated(CATALOGUE.read_text()), [])

    def test_compiled_catalogue_is_used(self):
        # Fails when the .mo is missing or stale: scripts/messages.sh compile (the image build compiles it).
        with translation.override("it"):
            self.assertEqual(translation.gettext("Vulnerabilities"), "Vulnerabilità")
            self.assertEqual(translation.pgettext("plural", "Accepted"), "Accettate")
            self.assertEqual(translation.ngettext("%(n)s critical", "%(n)s critical", 2) % {"n": 2}, "2 critiche")


# MARK: Site language


class SiteLanguageTests(VerifiedTestCase):
    def use_italian(self):
        config = SiteConfig.load()
        config.language = "it"
        config.save()

    def test_english_by_default(self):
        make_sample_data()
        response = self.client.get(reverse("home"))
        self.assertContains(response, '<html lang="en"')
        self.assertContains(response, "Run a check now")

    def test_pages_follow_the_site_language(self):
        make_sample_data()
        self.use_italian()
        response = self.client.get(reverse("home"))
        self.assertContains(response, '<html lang="it"')
        self.assertContains(response, "Avvia controllo ora")
        self.assertContains(response, "KEV senza decisione (1)")
        self.assertContains(self.client.get(reverse("veltrix:services")), "Da internet:")

    def test_morning_report_in_italian_and_dates_in_its_format(self):
        self.use_italian()
        activate_site_locale()
        try:
            analyse(records=records(record(), record(cve="CVE-2026-0002")), compliance=[], errors=[])
            decide(
                image_pattern="acme/web",
                cves=["CVE-2026-0002"],
                status=DecisionStatus.TO_FIX,
                reason="sostituire con Caddy",
                decided_by="test",
            )
            analysis = analyse(
                records=records(
                    record(),
                    record(cve="CVE-2026-0002"),
                    record("acme/edge", "CVE-2026-0009", kev=True, level=ExposureLevel.INTERNET),
                ),
                compliance=["ct101/x: R2 tag 'latest'"],
                errors=[],
            )
            subject, text, html = morning_email(analysis)
            self.assertEqual(subject, "Vulnerabilità: 1 nuove, 1 da decidere, 1 KEV, 1 violazioni")
            for part in (
                "== KEV SENZA DECISIONE",
                "== NUOVE (1)",
                "== DA DECIDERE (1)",
                "== DA RISOLVERE",
                "Criterio:",
            ):
                self.assertIn(part, text)
            self.assertIn("Da risolvere (azione pianificata) (1)", html)
            self.assertIn('<html lang="it">', html)
            self.assertRegex(short_date(analysis.today), r"^\d\d/\d\d/\d{4}$")
        finally:
            deactivate_site_locale()
        self.assertRegex(short_date(analysis.today), r"^\d{4}-\d\d-\d\d$")

    def test_language_is_validated_and_exported(self):
        from app_veltrix.services.configuration import ConfigError, export_yaml, import_config

        with self.assertRaisesMessage(ConfigError, "one of: en, it"):
            import_config("format: veltrix-config\nversion: 1\nsite:\n  language: fr\n")
        import_config("format: veltrix-config\nversion: 1\nsite:\n  language: it\n")
        self.assertEqual(SiteConfig.load().language, "it")
        self.assertIn("language: it", export_yaml())
