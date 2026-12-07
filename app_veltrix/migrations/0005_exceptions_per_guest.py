"""Exceptions for a guest, or one of its containers (named by its Compose project/service), or ignoring a container
altogether; no more patterns.

An exception with a pattern (`*`, `?`) or excluded names becomes one exception per container of the inventory it
covers today, with the same rules, reason, expiry and author; the original is revoked and the history says so. A
container named exactly keeps its exception, by its Compose key when the inventory knows it. Without a readable
inventory, a pattern can't be expanded: that exception is revoked, and the history says so too.
"""

import fnmatch
import json

from django.conf import settings
from django.db import migrations, models
from django.utils import timezone

GLOB = set("*?[")


def inventory_containers() -> dict[str, list[tuple[str, str]]] | None:
    """guest -> [(container name, key)] from the inventory, or None if it can't be read."""
    try:
        data = json.loads((settings.INVENTORY_DIR / "inventory.json").read_text())
        result = {}
        for guest in data.get("guests", []):
            items = []
            for c in guest.get("containers", []):
                labels = c.get("labels") or {}
                project, service = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
                items.append((c["name"], f"{project}/{service}" if project and service else c["name"]))
            result[guest["id"]] = items
        return result
    except OSError, ValueError, KeyError, TypeError, AttributeError:
        return None


def convert(apps, schema_editor):
    Exception_ = apps.get_model("app_veltrix", "ComplianceException")
    ConfigChange = apps.get_model("app_veltrix", "ConfigChange")
    inventory, now = inventory_containers(), timezone.now()

    def revoke(e, summary, after=None):
        e.revoked_at = now
        e.save(update_fields=["revoked_at"])
        ConfigChange.objects.create(
            area="exception",
            summary=summary[:255],
            before={"guest": e.guest, "container": e.container, "exclude": e.exclude, "rules": e.rules},
            after=after,
        )

    for e in Exception_.objects.filter(revoked_at__isnull=True).order_by("id"):
        patterned = bool(GLOB & set(e.guest) or GLOB & set(e.container) or e.exclude)
        if not patterned:
            names = dict(inventory.get(e.guest, [])) if inventory else {}
            e.container = names.get(e.container, e.container)
            e.save(update_fields=["container"])
            continue
        if inventory is None:
            revoke(e, f"Revoked by the upgrade (pattern, inventory unreadable): {e.guest}/{e.container}")
            continue
        made = []
        for guest, items in sorted(inventory.items()):
            if not fnmatch.fnmatchcase(guest, e.guest):
                continue
            matching = [(n, k) for n, k in items if fnmatch.fnmatchcase(n, e.container) and n not in e.exclude]
            if e.container == "*" and not e.exclude and matching:
                matching = [("", "")]  # every container of the guest
            for _name, key in matching:
                Exception_.objects.create(
                    guest=guest,
                    container=key,
                    rules=e.rules,
                    reason=e.reason,
                    expires_on=e.expires_on,
                    created_at=e.created_at,
                    created_by_id=e.created_by_id,
                )
                made.append(f"{guest}/{key}" if key else guest)
        revoke(e, f"Expanded by the upgrade: {e.guest}/{e.container} -> {len(made)}", after={"now": made})


class Migration(migrations.Migration):
    dependencies = [
        ("app_veltrix", "0004_rule_without_code"),
    ]

    operations = [
        migrations.AddField(
            model_name="complianceexception",
            name="ignore",
            field=models.BooleanField(default=False, verbose_name="ignored altogether"),
        ),
        migrations.RunPython(convert, migrations.RunPython.noop),
    ]
