"""The first setup, as a list on the dashboard until every step is done: where notifications go, a test that
arrived, the exposure declared, the rules looked at."""

from dataclasses import dataclass

from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from app_veltrix.models import Delivery, NotificationTarget, SiteConfig
from app_veltrix.services.inventory import load_inventory
from app_veltrix.services.services_page import overview


@dataclass(frozen=True)
class Step:
    title: str
    text: str
    url: str
    done: bool


def setup_steps() -> list[Step]:
    """The steps, or [] once they are all done."""
    targets = NotificationTarget.objects.filter(enabled=True)
    tested = Delivery.objects.filter(sent=True, destination__in=targets).exists()
    inventory = load_inventory()
    exposure = overview(inventory)
    undeclared = exposure.undeclared
    config = SiteConfig.load()
    steps = [
        Step(
            _("Where to send the notifications"),
            _("An email address or a chat: the morning report and the alerts go there."),
            reverse("veltrix:notification-targets"),
            targets.exists(),
        ),
        Step(
            _("Send a test"),
            _("With the “Send test” button of the destination, then check that it arrived."),
            reverse("veltrix:notification-targets"),
            tested,
        ),
        Step(
            _("Declare the exposure"),
            ngettext(
                "%(n)s container not declared: say what is reachable from the internet.",
                "%(n)s containers not declared: say what is reachable from the internet.",
                undeclared,
            )
            % {"n": undeclared}
            if undeclared
            else _("Say what is reachable from the internet: the rest counts as exposed."),
            reverse("veltrix:services"),
            bool(exposure.cards) and not undeclared,
        ),
        Step(
            _("Look at the rules"),
            _("The good practices checked on every container: turn off those that don't fit your setup."),
            reverse("veltrix:rules"),
            config.rules_seen_at is not None,
        ),
    ]
    return [] if all(s.done for s in steps) else steps


def mark_rules_seen() -> None:
    SiteConfig.load()
    SiteConfig.objects.filter(pk=1, rules_seen_at__isnull=True).update(rules_seen_at=timezone.now())
