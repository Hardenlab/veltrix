"""Monitoring every few minutes (SiteConfig.monitoring_every_minutes):
email on changes of guests and containers, stale inventory, collector errors,
a missing nightly check (the chain host SBOMs -> Grype -> email stopped somewhere).

# MARK index: Snapshot, Round
"""

import logging
import time
from dataclasses import dataclass, field
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import MonitorEventKind, NotificationKind, ScanKind
from app_veltrix.models import MonitorEvent, MonitorState, Scan
from app_veltrix.schemas import Inventory
from app_veltrix.services.exposure import Ignored
from app_veltrix.services.notifications import notify, site_link
from core.dates import short_datetime

logger = logging.getLogger(__name__)

#: The host collector runs every few minutes: older than this means it stopped.
STALE_MINUTES = 30
#: The nightly check runs every day: older than this means the chain stopped.
CHECK_OVERDUE_AFTER = timedelta(hours=26)

# MARK: Snapshot


def snapshot(inventory: Inventory) -> dict:
    """What a round compares: state of every guest and of every container not ignored."""
    ignored = Ignored()
    return {
        "guests": {g.id: {"name": g.name, "state": g.state, "onboot": bool(g.autostart)} for g in inventory.guests},
        "containers": {
            f"{g.id}/{c.name}": {"state": c.state, "health": c.health}
            for g, c in inventory.containers()
            if not ignored(g.id, c)
        },
    }


@dataclass
class Change:
    """One change between two rounds: `tone` is how it reads (ok: back to normal, bad: something broke)."""

    text: str
    tone: str = "info"

    @property
    def parts(self) -> tuple[str, str, str] | None:
        """(what, before, after) for "<what>: <before> -> <after>" lines, None for the others."""
        what, sep, states = self.text.partition(": ")
        before, arrow, after = states.partition(" -> ")
        return (what, before, after) if sep and arrow else None


def _container_tone(state: str, health: str | None) -> str:
    if state != "running" or health == "unhealthy":
        return "bad"
    return "warn" if health == "starting" else "ok"


def compare(before: dict, now: dict) -> list[Change]:
    """The changes between two snapshots."""
    changes = []
    for guest_id, g in now["guests"].items():
        old = before["guests"].get(guest_id)
        if old is None:
            changes.append(
                Change(
                    _("New guest %(id)s %(name)s (%(state)s)")
                    % {"id": guest_id, "name": g["name"], "state": g["state"]}
                )
            )
        elif old["state"] != g["state"]:
            warning = _(" (ATTENTION: it has autostart)") if g["onboot"] and g["state"] != "running" else ""
            tone = "ok" if g["state"] == "running" else "bad"
            changes.append(Change(f"Guest {guest_id} {g['name']}: {old['state']} -> {g['state']}{warning}", tone))
    for guest_id in before["guests"].keys() - now["guests"].keys():
        name = before["guests"][guest_id]["name"]
        changes.append(Change(_("Guest %(id)s %(name)s no longer exists") % {"id": guest_id, "name": name}, "bad"))
    for key, c in now["containers"].items():
        old = before["containers"].get(key)
        if old is None:
            changes.append(Change(_("New container %(key)s (%(state)s)") % {"key": key, "state": c["state"]}))
        elif (old["state"], old["health"]) != (c["state"], c["health"]):
            changes.append(
                Change(
                    f"Container {key}: {old['state']}/{old['health'] or '-'} -> {c['state']}/{c['health'] or '-'}",
                    _container_tone(c["state"], c["health"]),
                )
            )
    running = {guest_id for guest_id, g in now["guests"].items() if g["state"] == "running"}
    for key in sorted(before["containers"].keys() - now["containers"].keys()):
        if key.split("/")[0] in running:
            changes.append(Change(_("Container %(key)s gone") % {"key": key}, "bad"))
    return changes


# MARK: Round


#: How bad each tone is: the email takes the worst of its lines.
TONE_RANK = {"ok": 0, "info": 1, "warn": 2, "bad": 3}


@dataclass
class Notice:
    kind: MonitorEventKind
    subject: str
    text: str
    #: The lines shown in the email, each with its tone (default: the text's lines with the notice's tone).
    items: list[Change] = field(default_factory=list)
    tone: str = "bad"

    def __post_init__(self):
        if not self.items:
            self.items = [Change(line, self.tone) for line in self.text.splitlines() if line]

    @property
    def worst(self) -> str:
        return max((item.tone for item in self.items), key=TONE_RANK.__getitem__, default=self.tone)

    def html(self) -> str:
        """The HTML email: same look as the morning report."""
        return render_to_string(
            "emails/monitoring.html",
            {"notice": self, "tone": self.worst, "site": settings.SITE_ADDRESS, "now": timezone.localtime()},
        )


def evaluate(*, inventory: Inventory, state: MonitorState, now: float) -> list[Notice]:
    """What this round has to report; updates `state` in memory (the caller saves it)."""
    notices = check_overdue_notices(state=state)
    collected = inventory.collected_at.timestamp() if inventory.collected_at else 0
    minutes = int((now - collected) / 60)
    stale = minutes > STALE_MINUTES
    if stale != state.inventory_stale:
        if stale:
            notices.append(
                Notice(
                    MonitorEventKind.INVENTORY_STALE,
                    _("Inventory NOT updated"),
                    (
                        _("The last inventory collection was %(minutes)s minutes ago.") % {"minutes": minutes}
                        if inventory.collected_at
                        else _("The inventory can't be read: %(errors)s") % {"errors": "; ".join(inventory.errors)}
                    )
                    + "\n"
                    + _("Check on the host: %(command)s")
                    % {"command": "systemctl status veltrix-collector.timer veltrix-collector.service"},
                )
            )
        else:
            notices.append(
                Notice(
                    MonitorEventKind.INVENTORY_BACK,
                    _("Inventory updated again"),
                    _("The collector on the host is working again."),
                    tone="ok",
                )
            )
        state.inventory_stale = stale
    if stale:
        return notices

    errors = inventory.collector_errors
    if sorted(errors) != sorted(state.collector_errors):
        if errors:
            notices.append(
                Notice(MonitorEventKind.COLLECTOR_ERRORS, _("Errors in the inventory collection"), "\n".join(errors))
            )
        state.collector_errors = errors
    current = snapshot(inventory)
    if state.snapshot is not None and (changes := compare(state.snapshot, current)):
        more = f" (+{len(changes) - 1})" if len(changes) > 1 else ""
        text = "\n".join(change.text for change in changes)
        notices.append(
            Notice(
                MonitorEventKind.CHANGE,
                _("Changes: %(first)s") % {"first": changes[0].text[:80]} + more,
                text,
                items=changes,
            )
        )
    state.snapshot = current
    return notices


def check_overdue_notices(*, state: MonitorState) -> list[Notice]:
    """A notice when the nightly check stops (or comes back); nothing before the first nightly check."""
    last = Scan.objects.filter(kind=ScanKind.NIGHTLY).order_by("-started_at").first()
    overdue = last is not None and timezone.now() - last.started_at > CHECK_OVERDUE_AFTER
    if overdue == state.check_overdue:
        return []
    state.check_overdue = overdue
    if overdue:
        return [
            Notice(
                MonitorEventKind.CHECK_OVERDUE,
                _("Nightly vulnerability check missing"),
                _("The last nightly check is of %(when)s.") % {"when": short_datetime(last.started_at)}
                + "\n"
                + _("Check the web app (Checks, requests to the host) and on the host: %(command)s")
                % {"command": "systemctl status veltrix-requests.socket"},
            )
        ]
    return [
        Notice(
            MonitorEventKind.CHECK_BACK,
            _("Nightly check back"),
            _("The nightly check is regular again."),
            tone="ok",
        )
    ]


def run_monitoring(*, inventory: Inventory) -> list[MonitorEvent]:
    """One monitoring round: compares with the last one, records and notifies what changed."""
    with transaction.atomic():
        state = MonitorState.objects.select_for_update().get(pk=MonitorState.load().pk)
        notices = evaluate(inventory=inventory, state=state, now=time.time())
        state.checked_at = timezone.now()
        state.save()
        events = [MonitorEvent.objects.create(kind=n.kind, message=n.text) for n in notices]
    for notice, event in zip(notices, events, strict=True):
        event.notification = notify(
            subject=notice.subject,
            text=notice.text,
            html=notice.html(),
            kind=NotificationKind.MONITORING,
            link=site_link(reverse("veltrix:monitoring")),
        )
        event.save(update_fields=["notification"])
    return events
