"""Configuration: history of every change, YAML export/import (all or nothing), pages (staff only to change).

# MARK index: Services, Export and import, Pages
"""

import json
import tempfile
from datetime import time
from pathlib import Path
from unittest import mock

from django.test import TestCase, override_settings
from django.urls import reverse

from app_veltrix.enums import ExposureLevel, NotificationKind
from app_veltrix.models import (
    ComplianceException,
    ComplianceRule,
    ConfigChange,
    ExposureDeclaration,
    ImageSetting,
    SiteConfig,
)
from app_veltrix.services import configuration
from tests.page_helpers import VerifiedTestCase
from tests.veltrix_data import container, guest, inventory_file, key_exchange, sbom_index, use_targets

CONFIG = """
format: veltrix-config
version: 1
site:
  name: Home
  nightly_time: "04:30"
exposure:
  - {guest: vm1, container: proxy, level: internet, reason: public site}
  - {guest: ct2, level: lan, reason: home network}
rules:
  compose: {enabled: true}
  healthcheck: {enabled: false}
  restart-policy: {params: {allowed: [always]}}
exceptions:
  - {guest: ct2, container: agent, rules: [unprivileged], reason: reads the Docker socket}
  - {guest: ct2, container: scanner, ignore: true, reason: one-off runs}
images:
  docker.io/library/postgres: same-major
"""

# MARK: Services


class ServiceTests(TestCase):
    def test_site_changes_are_recorded_with_before_and_after(self):
        self.assertEqual(configuration.update_site({"name": "Home", "language": "en"}), ["name"])
        change = ConfigChange.objects.get()
        self.assertEqual((change.before, change.after), ({"name": "Veltrix"}, {"name": "Home"}))
        self.assertEqual(configuration.update_site({"name": "Home"}), [])
        self.assertEqual(ConfigChange.objects.count(), 1)

    def test_rule_params_are_checked(self):
        with self.assertRaises(configuration.ConfigError):
            configuration.set_rule("restart-policy", enabled=True, params={"allowed": "always"})
        with self.assertRaisesRegex(configuration.ConfigError, "allows only"):
            configuration.set_rule("restart-policy", enabled=True, params={"allowed": ["sometimes"]})
        with self.assertRaises(configuration.ConfigError):
            configuration.set_rule("healthcheck", enabled=True, params={"x": 1})
        self.assertFalse(configuration.set_rule("healthcheck", enabled=True, params={}))
        self.assertFalse(
            configuration.set_rule("memory-limit", enabled=True, params={"no_extra_swap": True})
        )  # default
        self.assertTrue(configuration.set_rule("healthcheck", enabled=False, params={}))

    def test_a_new_declaration_replaces_the_one_in_force(self):
        configuration.declare_exposure(guest="ct1", level=ExposureLevel.LAN, reason="home")
        self.assertEqual(
            configuration.declare_exposure(guest="ct1", level=ExposureLevel.LAN, reason="home ").reason, "home"
        )
        self.assertEqual(ExposureDeclaration.objects.count(), 1)  # same thing: nothing recorded
        configuration.declare_exposure(guest="ct1", level=ExposureLevel.INTERNET, reason="published")
        self.assertEqual(ExposureDeclaration.objects.active().get().level, ExposureLevel.INTERNET)
        self.assertIsNone(configuration.declare_exposure(guest="ct1", level=None))
        self.assertFalse(ExposureDeclaration.objects.active().exists())
        self.assertEqual(ExposureDeclaration.objects.count(), 2)

    def test_revoking_keeps_the_declaration(self):
        d = configuration.declare_exposure(guest="ct1", container="web", level=0, reason="x")
        configuration.revoke_exposure(d)
        self.assertEqual(ExposureDeclaration.objects.active().count(), 0)
        self.assertEqual(ExposureDeclaration.objects.count(), 1)
        self.assertEqual(ConfigChange.objects.filter(area=ConfigChange.Area.EXPOSURE).count(), 2)


# MARK: Export and import


class ImportExportTests(TestCase):
    def test_import_then_export_round_trip(self):
        changes = configuration.import_config(CONFIG)
        self.assertTrue(changes)
        config = SiteConfig.load()
        self.assertEqual(
            (config.name, config.subject_prefix, config.nightly_time.strftime("%H:%M")), ("Home", "[Home]", "04:30")
        )
        self.assertEqual(ComplianceRule.objects.get(key="restart-policy").params, {"allowed": ["always"]})
        self.assertEqual(
            list(ImageSetting.objects.filter(same_major=True).values_list("image", flat=True)),
            ["docker.io/library/postgres"],
        )
        self.assertFalse(ComplianceRule.objects.get(key="healthcheck").enabled)
        self.assertEqual(ExposureDeclaration.objects.active().count(), 2)
        self.assertEqual(
            [(e.container, e.ignore, e.rules) for e in ComplianceException.objects.active()],
            [("agent", False, ["unprivileged"]), ("scanner", True, [])],
        )

        exported = configuration.export_yaml()
        self.assertEqual(configuration.import_config(exported), [])  # the export says the same thing
        self.assertEqual(configuration.import_config(CONFIG), [])

    def test_import_replaces_declarations_and_exceptions(self):
        configuration.import_config(CONFIG)
        smaller = CONFIG.replace("  - {guest: ct2, level: lan, reason: home network}\n", "")
        smaller = smaller.replace(
            "  - {guest: ct2, container: scanner, ignore: true, reason: one-off runs}\n",
            "",
        )
        changes = configuration.import_config(smaller)
        self.assertEqual(len(changes), 2)
        self.assertEqual(ExposureDeclaration.objects.active().count(), 1)
        self.assertEqual(ExposureDeclaration.objects.count(), 2)
        self.assertEqual([e.container for e in ComplianceException.objects.active()], ["agent"])

    def test_a_broken_file_changes_nothing(self):
        broken = CONFIG.replace("restart-policy: {params: {allowed: [always]}}", "nope: {}")
        with self.assertRaises(configuration.ConfigError):
            configuration.import_config(broken)
        self.assertFalse(ConfigChange.objects.exists())
        self.assertEqual(SiteConfig.load().name, "Veltrix")

    def test_unquoted_time_is_read_as_a_time(self):
        # YAML 1.1 would read 23:15 as 1395 (base 60)
        configuration.import_config(CONFIG.replace('"04:30"', "23:15"))
        self.assertEqual(SiteConfig.load().nightly_time, time(23, 15))

    def test_a_number_is_not_a_time(self):
        with self.assertRaisesRegex(configuration.ConfigError, "quotes"):
            configuration.import_config(CONFIG.replace('"04:30"', "1395"))

    def test_time_zone_and_monitoring_are_checked(self):
        for bad in ('time_zone: "Mars/Olympus"', "monitoring_every_minutes: 0", "monitoring_every_minutes: 31"):
            with self.subTest(bad=bad), self.assertRaises(configuration.ConfigError):
                configuration.import_config(CONFIG.replace("site:\n", f"site:\n  {bad}\n"))
        configuration.import_config(CONFIG.replace("site:\n", 'site:\n  time_zone: "Europe/Rome"\n'))
        self.assertEqual(SiteConfig.load().time_zone, "Europe/Rome")

    def test_other_formats_are_refused(self):
        for text in ("[]", "format: x\nversion: 1", "format: veltrix-config\nversion: 2", "{"):
            with self.assertRaises(configuration.ConfigError):
                configuration.parse_yaml(text)


# MARK: Pages


class ConfigPageTests(VerifiedTestCase):
    def setUp(self):
        super().setUp()
        self.root = Path(tempfile.mkdtemp())
        (self.root / "sboms").mkdir()
        guests = [guest("ct2", "apps", [container(name="web"), container(name="db")])]
        (self.root / "inventory.json").write_text(json.dumps(inventory_file(guests)))
        (self.root / "sboms" / "index.json").write_text(json.dumps(sbom_index()))
        self.settings_override = override_settings(INVENTORY_DIR=self.root)
        self.settings_override.enable()

    def tearDown(self):
        self.settings_override.disable()
        super().tearDown()

    def urls(self):
        return [
            reverse("veltrix:config"),
            reverse("veltrix:services"),
            reverse("veltrix:services") + "?guest=ct2&edit=exposure",
            reverse("veltrix:services") + "?guest=ct2&edit=exception&key=web",
            *[
                reverse("veltrix:services") + f"?filter={f}"
                for f in ("undeclared", "violations", "exceptions", "ignored")
            ],
            reverse("veltrix:rules"),
            reverse("veltrix:images"),
            reverse("veltrix:config-history"),
            reverse("veltrix:config-export"),
            reverse("veltrix:config-import"),
        ]

    def staff(self):
        self.user.is_staff = True
        self.user.save()

    def test_every_page_renders(self):
        self.staff()
        for url in self.urls():
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 200)

    def test_old_pages_lead_to_services(self):
        self.assertRedirects(
            self.client.get("/configuration/exposure/?guest=ct2"),
            reverse("veltrix:services") + "?guest=ct2",
            fetch_redirect_response=False,
        )
        self.assertRedirects(
            self.client.get("/configuration/exceptions/"),
            reverse("veltrix:services") + "?filter=exceptions",
            fetch_redirect_response=False,
        )

    def test_services_page_shows_the_undeclared(self):
        page = self.client.get(reverse("veltrix:services")).content.decode()
        self.assertIn("2 containers not declared", page)
        self.assertNotIn("Add an exception", page)  # not staff: no buttons

    def test_services_page_explains_key_exchange(self):
        page = self.client.get(reverse("veltrix:services")).content.decode()
        self.assertIn("Key exchange not measured.", page)  # this inventory has no key_exchange
        self.assertIn("sudo ./collector/install.sh", page)
        ports = [{"container_port": p, "protocol": "tcp", "host_ip": None, "host_port": str(p)} for p in (443, 8971)]
        data = inventory_file([guest("ct2", "apps", [container(name="web", ports=ports)])])
        data["key_exchange"] = [
            key_exchange(443, "needs-name", "answers only to a name", guest_id="ct2"),
            key_exchange(8971, "classic", "X25519", guest_id="ct2"),
            key_exchange(22, "classic", "curve25519-sha256", container=None, guest_id="ct2"),
        ]
        (self.root / "inventory.json").write_text(json.dumps(data))
        page = self.client.get(reverse("veltrix:services")).content.decode()
        self.assertNotIn("Key exchange not measured.", page)
        self.assertEqual(page.count("How to fix it<span"), 3)  # the explainer names it too
        self.assertIn("server_names = { &quot;ct2:443&quot; = &quot;site.example.org&quot; }", page)
        self.assertIn("openssl s_client -connect 10.0.0.5:8971", page)
        self.assertIn("KexAlgorithms mlkem768x25519-sha256", page)
        self.assertIn('class="btn btn-sm btn-outline-secondary code-copy"', page)

    def test_only_staff_changes_the_configuration(self):
        response = self.client.post(reverse("veltrix:config-block", args=["site"]), {"name": "x"})
        self.assertEqual(response.status_code, 403)
        url = reverse("veltrix:service-guest", args=["ct2"])
        form = {"action": "exposure", "exp-ct2-mode": "lan", "exp-ct2-reason": "home network"}
        self.assertEqual(self.client.post(url, form).status_code, 403)
        self.staff()
        response = self.client.post(url, form)
        self.assertRedirects(
            response, reverse("veltrix:services") + "?guest=ct2#guest-ct2", fetch_redirect_response=False
        )
        self.assertContains(self.client.get(reverse("veltrix:services")), "Every container is declared.")
        self.assertEqual(ConfigChange.objects.get().changed_by, self.user)

    def test_exposure_is_changed_in_place_with_htmx(self):
        self.staff()
        url = reverse("veltrix:service-guest", args=["ct2"])
        fragment = self.client.get(url + "?edit=exposure", headers={"HX-Request": "true"}).content.decode()
        self.assertIn('id="guest-ct2"', fragment)
        self.assertIn('name="exp-ct2-mode"', fragment)
        self.assertIn('data-show-when="exp-ct2-mode=via"', fragment)  # entry points only for "through"
        self.assertIn('id="services-summary" hx-swap-oob="true"', fragment)
        self.assertNotIn("<html", fragment)

        missing = {"action": "exposure", "exp-ct2-mode": "via"}
        fragment = self.client.post(url, missing, headers={"HX-Request": "true"}).content.decode()
        self.assertIn("Choose at least one.", fragment)
        self.assertFalse(ExposureDeclaration.objects.exists())

        form = {"action": "exposure", "exp-ct2-mode": "via", "exp-ct2-entry_points": ["web"], "exp-ct2-reason": "proxy"}
        fragment = self.client.post(url, form, headers={"HX-Request": "true"}).content.decode()
        self.assertIn("Every container is declared.", fragment)
        self.assertNotIn('name="exp-ct2-mode"', fragment)  # the form is closed again
        self.assertIn("entry point", fragment)
        self.assertEqual(
            sorted((d.container, d.level) for d in ExposureDeclaration.objects.active()),
            [("", ExposureLevel.LAN), ("web", ExposureLevel.INTERNET)],
        )
        # without htmx, the same button opens the form on the page
        self.assertRedirects(
            self.client.get(url + "?edit=exposure"),
            reverse("veltrix:services") + "?guest=ct2&edit=exposure#guest-ct2",
            fetch_redirect_response=False,
        )

    def test_exceptions_are_added_and_revoked_in_the_card(self):
        self.staff()
        url = reverse("veltrix:service-guest", args=["ct2"])
        hx = {"HX-Request": "true"}
        fragment = self.client.get(url + "?edit=exception&key=web", headers=hx).content.decode()
        self.assertIn('data-show-when="exc-ct2-what=rules"', fragment)  # the rules hide while "ignore" is chosen
        missing = {"action": "exception", "key": "web", "exc-ct2-what": "rules", "exc-ct2-reason": "x"}
        self.assertContains(self.client.post(url, missing, headers=hx), "Choose at least one.")
        rules = {"action": "exception", "key": "web", "exc-ct2-what": "rules", "exc-ct2-rules": ["healthcheck"]}
        self.client.post(url, rules | {"exc-ct2-reason": "no probe"}, headers=hx)
        ignore = {"action": "exception", "key": "db", "exc-ct2-what": "ignore", "exc-ct2-reason": "throw-away"}
        fragment = self.client.post(url, ignore | {"exc-ct2-rules": ["healthcheck"]}, headers=hx).content.decode()
        self.assertIn("Ignored", fragment)
        web, db = ComplianceException.objects.order_by("id")
        self.assertEqual((web.container, web.ignore, web.rules), ("web", False, ["healthcheck"]))
        self.assertEqual((db.container, db.ignore, db.rules), ("db", True, []))
        page = self.client.get(reverse("veltrix:services") + "?filter=ignored").content.decode()
        self.assertIn(">db<", page)
        self.assertNotIn(">web<", page)
        self.assertContains(self.client.get(reverse("veltrix:services")), "1 container not declared")  # db left out

        self.client.post(url, {"action": "revoke", "pk": db.pk}, headers=hx)
        self.assertEqual(list(ComplianceException.objects.active()), [web])
        self.assertEqual(self.client.post(url, {"action": "revoke", "pk": db.pk}).status_code, 404)  # already gone

    def test_services_refuse_unknown_guests_and_containers(self):
        self.staff()
        form = {"action": "exposure", "exp-ct9-mode": "lan"}
        self.assertEqual(self.client.post(reverse("veltrix:service-guest", args=["ct9"]), form).status_code, 404)
        url = reverse("veltrix:service-guest", args=["ct2"])
        exception = {"action": "exception", "key": "nope", "exc-ct2-what": "ignore", "exc-ct2-reason": "x"}
        self.assertEqual(self.client.post(url, exception).status_code, 404)
        self.assertEqual(self.client.post(url, {"action": "nope"}).status_code, 400)
        self.assertFalse(ExposureDeclaration.objects.exists())
        self.assertFalse(ComplianceException.objects.exists())

    def test_pages_show_times_in_the_site_zone(self):
        from django.utils import timezone

        SiteConfig.objects.update_or_create(pk=1, defaults={"time_zone": "Asia/Tokyo"})
        with mock.patch("core.site_locale.timezone.activate", wraps=timezone.activate) as activate:
            self.client.get(reverse("veltrix:config"))
        self.assertEqual(str(activate.call_args.args[0]), "Asia/Tokyo")

    def test_general_cards_are_saved_one_at_a_time(self):
        self.user.is_staff = True
        self.user.save()
        url = reverse("veltrix:config-block", args=["site"])
        response = self.client.post(
            url, {"name": "Home", "language": "en", "time_zone": "UTC"}, headers={"HX-Request": "true"}
        )
        self.assertContains(response, "Saved")
        config = SiteConfig.load()
        self.assertEqual((config.name, config.subject_prefix, config.nightly_time.hour), ("Home", "[Home]", 5))

    def test_report_presets_set_the_criterion(self):
        self.user.is_staff = True
        self.user.save()
        url = reverse("veltrix:config-block", args=["report"])
        page = self.client.get(reverse("veltrix:config")).content.decode()
        self.assertIn('value="recommended" id="id_preset_1" checked', page)
        self.client.post(url, {"preset": "urgent"}, headers={"HX-Request": "true"})
        config = SiteConfig.load()
        self.assertEqual(
            (config.report_kev, config.report_min_severity, config.report_fixed_only), (True, "critical", True)
        )
        card = self.client.get(url, {"preset": "custom"}, headers={"HX-Request": "true"}).content.decode()
        self.assertIn('name="report_min_severity"', card)
        self.assertEqual(SiteConfig.load().report_min_severity, "critical")  # GET doesn't save
        self.client.post(
            url,
            {"preset": "custom", "report_min_severity": "medium", "report_fixed_only": ""},
            headers={"HX-Request": "true"},
        )
        config = SiteConfig.load()
        self.assertEqual(
            (config.report_kev, config.report_min_severity, config.report_fixed_only), (False, "medium", False)
        )
        page = self.client.get(reverse("veltrix:config")).content.decode()
        self.assertIn('value="custom" id="id_preset_3" checked', page)

    def test_label_prefixes_rows(self):
        self.user.is_staff = True
        self.user.save()
        url, hx = reverse("veltrix:config-block", args=["labels"]), {"HX-Request": "true"}
        card = self.client.post(url, {"label_prefixes": ["veltrix"], "add": "1"}, headers=hx).content.decode()
        self.assertEqual(card.count('name="label_prefixes"'), 2)
        self.assertEqual(SiteConfig.load().label_prefixes, ["veltrix"])  # not saved yet
        card = self.client.post(url, {"label_prefixes": ["veltrix", "Org Example"]}, headers=hx).content.decode()
        self.assertIn("lowercase letters", card)
        self.client.post(url, {"label_prefixes": ["veltrix", "org.example", ""]}, headers=hx)
        self.assertEqual(SiteConfig.load().label_prefixes, ["veltrix", "org.example"])
        card = self.client.post(url, {"label_prefixes": ["veltrix", "org.example"], "remove": "0"}, headers=hx)
        self.assertNotIn('value="veltrix"', card.content.decode())
        self.client.post(url, {"label_prefixes": ["org.example"]}, headers=hx)
        self.assertEqual(SiteConfig.load().label_prefixes, ["org.example"])

    def test_first_setup_list_until_done(self):
        page = self.client.get(reverse("home")).content.decode()
        self.assertIn("First setup", page)
        self.assertIn("2 containers not declared", page)
        use_targets(self)
        from app_veltrix.services.notifications import notify

        notify(subject="t", text="t", kind=NotificationKind.TEST)
        configuration.declare_exposure(guest="ct2", level=ExposureLevel.LAN)
        self.client.get(reverse("veltrix:rules"))  # not staff: doesn't count
        self.assertIn("First setup", self.client.get(reverse("home")).content.decode())
        self.user.is_staff = True
        self.user.save()
        self.client.get(reverse("veltrix:rules"))
        self.assertNotIn("First setup", self.client.get(reverse("home")).content.decode())

    def test_images_page_sets_the_major(self):
        page = self.client.get(reverse("veltrix:images")).content.decode()
        self.assertIn("docker.io/acme/web", page)
        self.user.is_staff = True
        self.user.save()
        url = reverse("veltrix:image")
        row = self.client.post(
            url, {"image": "docker.io/acme/web", "versions": "same-major"}, headers={"HX-Request": "true"}
        )
        self.assertContains(row, "Saved")
        self.assertTrue(ImageSetting.objects.get(image="docker.io/acme/web").same_major)
        self.assertEqual(ConfigChange.objects.get(area="images").after, {"versions": "same-major"})
        self.assertEqual(self.client.post(url, {"image": "nginx:1", "versions": "all"}).status_code, 400)

    def test_rules_are_saved_one_card_at_a_time(self):
        self.user.is_staff = True
        self.user.save()
        url = reverse("veltrix:rule", args=["restart-policy"])
        htmx = {"HX-Request": "true"}
        response = self.client.post(url, {"restart-policy-enabled": "on"}, headers=htmx)
        self.assertContains(response, "Choose at least one.")
        self.assertNotContains(response, "<html")
        self.assertFalse(ComplianceRule.objects.exists())
        data = {"restart-policy-enabled": "on", "restart-policy-allowed": ["always", "on-failure"]}
        self.assertContains(self.client.post(url, data, headers=htmx), "Saved")
        self.assertEqual(ComplianceRule.objects.get().params, {"allowed": ["always", "on-failure"]})
        # turned off, without JavaScript
        response = self.client.post(reverse("veltrix:rule", args=["healthcheck"]), {})
        self.assertRedirects(response, reverse("veltrix:rules") + "#rule-healthcheck", fetch_redirect_response=False)
        self.assertFalse(ComplianceRule.objects.get(key="healthcheck").enabled)
        page = self.client.get(reverse("veltrix:rules")).content.decode()
        self.assertIn("Turned off by", page)
        self.assertEqual(self.client.post(reverse("veltrix:rule", args=["nope"]), {}).status_code, 404)

    def test_import_page(self):
        self.user.is_staff = True
        self.user.save()
        from django.core.files.uploadedfile import SimpleUploadedFile

        upload = SimpleUploadedFile("c.yaml", CONFIG.encode(), content_type="application/yaml")
        response = self.client.post(reverse("veltrix:config-import"), {"file": upload})
        self.assertRedirects(response, reverse("veltrix:config-history"))
        self.assertEqual(SiteConfig.load().name, "Home")
        export = self.client.get(reverse("veltrix:config-export"))
        self.assertIn(b"format: veltrix-config", export.content)
