"""Exposure: declared per guest or per container, never guessed; undeclared counts as internet; a local container
next to an exposed one is indirect."""

from django.test import TestCase

from app_veltrix.enums import ExposureLevel
from app_veltrix.models import ExposureDeclaration
from app_veltrix.schemas import Container
from app_veltrix.services import configuration
from app_veltrix.services.exposure import UNDECLARED, active_declarations, container_key, usage_by_image
from app_veltrix.services.services_page import Mode, guest_mode, overview
from tests.veltrix_data import container, guest, inventory


def declare(guest_id, level, container="", reason="test"):
    return ExposureDeclaration.objects.create(guest=guest_id, container=container, level=level, reason=reason)


def compose(name, project, service, **overrides):
    labels = {"com.docker.compose.project": project, "com.docker.compose.service": service}
    return container(name=name, labels=labels, **overrides)


def usages(inv) -> dict[str, object]:
    return {u.container: u for uses in usage_by_image(inv).values() for u in uses}


class ExposureTests(TestCase):
    def two_guests(self):
        return inventory(
            guests=[
                guest("vm106", "edge", [compose("caddy", "edge", "caddy", image="caddy:2"), container(name="agent")]),
                guest("ct105", "veltrix", [container(name="caddy", image="caddy:2"), container(name="db")]),
            ]
        )

    def test_undeclared_counts_as_internet_and_says_so(self):
        result = usages(inventory([container()]))
        self.assertEqual(result["web"].level, ExposureLevel.INTERNET)
        self.assertFalse(result["web"].declared)
        self.assertEqual(result["web"].exposure, UNDECLARED)

    def test_guest_declaration_covers_its_containers(self):
        declare("ct105", ExposureLevel.LAN, reason="home network")
        result = usages(self.two_guests())
        self.assertEqual(result["db"].level, ExposureLevel.LAN)
        self.assertIn("home network", result["db"].exposure)

    def test_container_setting_wins_over_its_guest(self):
        declare("vm106", ExposureLevel.LAN)
        declare("vm106", ExposureLevel.INTERNET, container="edge/caddy", reason="sites of the edge")
        inv = self.two_guests()
        levels = {(u.guest, u.container): u for uses in usage_by_image(inv).values() for u in uses}
        self.assertEqual(levels[("vm106", "caddy")].level, ExposureLevel.INTERNET)
        self.assertIn("sites of the edge", levels[("vm106", "caddy")].exposure)
        self.assertEqual(levels[("vm106", "agent")].level, ExposureLevel.INDIRECT)  # next to the exposed caddy
        self.assertIn("caddy", levels[("vm106", "agent")].exposure)
        self.assertEqual(levels[("ct105", "caddy")].level, ExposureLevel.INTERNET)  # other guest: undeclared

    def test_compose_key_survives_a_new_container_name(self):
        declare("vm106", ExposureLevel.LAN, container="edge/caddy")
        renamed = inventory(guests=[guest("vm106", "edge", [compose("edge-caddy-2", "edge", "caddy")])])
        self.assertEqual(usages(renamed)["edge-caddy-2"].level, ExposureLevel.LAN)

    def test_container_key(self):
        self.assertEqual(container_key(Container.model_validate(compose("app-db-1", "app", "db"))), "app/db")
        self.assertEqual(container_key(Container.model_validate(container(name="manual", labels={}))), "manual")

    def test_a_declaration_by_name_still_applies(self):
        declare("ct101", ExposureLevel.LAN, container="web")
        self.assertEqual(usages(inventory([container()]))["web"].level, ExposureLevel.LAN)

    def test_revoked_declarations_do_not_count(self):
        d = declare("ct101", ExposureLevel.LAN)
        self.assertEqual(usages(inventory([container()]))["web"].level, ExposureLevel.LAN)
        d.revoked_at = d.created_at
        d.save()
        self.assertEqual(usages(inventory([container()]))["web"].level, ExposureLevel.INTERNET)

    def test_temporary_containers_are_left_out(self):
        temp = container(name="scan", labels={"veltrix.ignore": "1"})
        self.assertNotIn("scan", usages(inventory([temp])))


class OverviewTests(TestCase):
    def test_cards_empty_guests_and_stale_declarations(self):
        declare("ct105", ExposureLevel.LAN)
        gone = declare("ct999", ExposureLevel.LAN)
        gone_container = declare("ct105", ExposureLevel.INTERNET, container="old/proxy")
        inv = inventory(
            guests=[
                guest("ct105", "veltrix", [container(name="db")]),
                guest("vm100", "closed", []),
                guest("vm106", "edge", [container(name="caddy")]),
            ]
        )
        result = overview(inv)
        self.assertEqual([c.guest.id for c in result.cards], ["vm106", "ct105"])  # undeclared first
        self.assertEqual(result.undeclared, 1)
        self.assertEqual([g.id for g in result.empty], ["vm100"])
        self.assertEqual(result.stale, [gone_container, gone])
        self.assertEqual(result.cards[1].declaration.guest, "ct105")


class GuestModeTests(TestCase):
    """A guest's exposure is one answer: no, through some containers, all of them, or not declared."""

    def modes(self):
        return guest_mode("vm107", ["app/caddy", "app/db"], active_declarations())

    def test_answers_are_stored_as_declarations(self):
        keys = ["app/caddy", "app/db", "app-db-1"]
        self.assertEqual(self.modes(), (Mode.UNDECLARED, []))
        configuration.declare_guest_exposure(guest="vm107", mode="via", entry_points=["app/caddy"], keys=keys)
        self.assertEqual(self.modes(), (Mode.VIA, ["app/caddy"]))
        configuration.declare_guest_exposure(guest="vm107", mode="all", keys=keys)
        self.assertEqual(self.modes(), (Mode.ALL, []))
        self.assertFalse(ExposureDeclaration.objects.active().exclude(container="").exists())  # entry point revoked
        configuration.declare_guest_exposure(guest="vm107", mode="lan", keys=keys)
        self.assertEqual(self.modes(), (Mode.LAN, []))
        configuration.declare_guest_exposure(guest="vm107", mode="", keys=keys)
        self.assertEqual(self.modes(), (Mode.UNDECLARED, []))
        self.assertFalse(ExposureDeclaration.objects.active().exists())

    def test_through_needs_known_entry_points(self):
        with self.assertRaises(configuration.ConfigError):
            configuration.declare_guest_exposure(guest="vm107", mode="via", keys=["app/db"])
        with self.assertRaises(configuration.ConfigError):
            configuration.declare_guest_exposure(guest="vm107", mode="via", entry_points=["x"], keys=["app/db"])
        self.assertFalse(ExposureDeclaration.objects.exists())

    def test_containers_declared_one_by_one_read_as_an_answer(self):
        declare("vm107", ExposureLevel.INTERNET, container="app/caddy")
        self.assertEqual(self.modes(), (Mode.UNDECLARED, ["app/caddy"]))  # app/db undeclared: counts as exposed
        declare("vm107", ExposureLevel.LAN, container="app/db")
        self.assertEqual(self.modes(), (Mode.VIA, ["app/caddy"]))

    def test_the_others_of_a_reached_guest_are_indirect(self):
        configuration.declare_guest_exposure(
            guest="vm107", mode="via", entry_points=["app/caddy"], keys=["app/caddy", "app/db"]
        )
        inv = inventory(guests=[guest("vm107", "app", [compose("c", "app", "caddy"), compose("d", "app", "db")])])
        rows = {r.container.name: r for r in overview(inv).cards[0].rows}
        self.assertEqual(rows["c"].exposure.level, ExposureLevel.INTERNET)
        self.assertTrue(rows["c"].entry_point)
        self.assertEqual(rows["d"].exposure.level, ExposureLevel.INDIRECT)
