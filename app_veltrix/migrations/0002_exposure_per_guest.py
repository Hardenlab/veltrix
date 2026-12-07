"""Exposure declared per guest, or per container of a guest (named by its Compose project/service).

The declarations of a container by name keep working: the name becomes the Compose key when the inventory knows
it. Those the new form can't express (on an image, with a pattern other than `*`, on guests by pattern) are revoked,
and the history says so.
"""

import json

from django.conf import settings
from django.db import migrations, models
from django.utils import timezone

GLOB = set("*?[")


def compose_keys() -> dict[tuple[str, str], str]:
    """(guest, container name) -> "project/service", from the inventory if it can be read (else nothing)."""
    try:
        data = json.loads((settings.INVENTORY_DIR / "inventory.json").read_text())
        keys = {}
        for guest in data.get("guests", []):
            for c in guest.get("containers", []):
                labels = c.get("labels") or {}
                project, service = labels.get("com.docker.compose.project"), labels.get("com.docker.compose.service")
                if project and service:
                    keys[(guest["id"], c["name"])] = f"{project}/{service}"
        return keys
    except OSError, ValueError, KeyError, TypeError, AttributeError:
        return {}


def convert(apps, schema_editor):
    Declaration = apps.get_model("app_veltrix", "ExposureDeclaration")
    ConfigChange = apps.get_model("app_veltrix", "ConfigChange")
    keys, now, active = compose_keys(), timezone.now(), set()
    for d in Declaration.objects.order_by("-created_at", "-id"):
        lost = d.target == "image" or GLOB & set(d.guest) or (GLOB & set(d.pattern) and d.pattern != "*")
        if lost:
            d.container = d.pattern
        else:
            d.container = "" if d.pattern == "*" else keys.get((d.guest, d.pattern), d.pattern)
        if d.revoked_at is None and (lost or (d.guest, d.container) in active):
            d.revoked_at = now
            ConfigChange.objects.create(
                area="exposure",
                summary=f"Revoked by the upgrade (no longer expressible): {d.target} {d.guest}/{d.pattern}"[:255],
                before={"target": d.target, "guest": d.guest, "pattern": d.pattern, "level": d.level},
            )
        elif d.revoked_at is None:
            active.add((d.guest, d.container))
        d.save()


class Migration(migrations.Migration):
    dependencies = [
        ("app_veltrix", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name="exposuredeclaration",
            name="container",
            field=models.CharField(blank=True, max_length=255, verbose_name="container"),
        ),
        migrations.RunPython(convert, migrations.RunPython.noop),
        migrations.RemoveField(model_name="exposuredeclaration", name="pattern"),
        migrations.RemoveField(model_name="exposuredeclaration", name="target"),
        migrations.AlterField(
            model_name="exposuredeclaration",
            name="guest",
            field=models.CharField(max_length=64, verbose_name="guest"),
        ),
        migrations.AlterField(
            model_name="exposuredeclaration",
            name="level",
            field=models.PositiveSmallIntegerField(
                choices=[(0, "Internet"), (2, "Local network only")], verbose_name="exposure"
            ),
        ),
        migrations.AlterField(
            model_name="exposuredeclaration",
            name="reason",
            field=models.TextField(blank=True, verbose_name="reason"),
        ),
        migrations.AlterField(
            model_name="finding",
            name="exposure_level",
            field=models.PositiveSmallIntegerField(
                choices=[(0, "Internet"), (1, "Indirect"), (2, "Local network only"), (3, "Not in use")], default=3
            ),
        ),
        migrations.AlterField(
            model_name="imageupdate",
            name="level",
            field=models.IntegerField(
                choices=[(0, "Internet"), (1, "Indirect"), (2, "Local network only"), (3, "Not in use")], default=2
            ),
        ),
        migrations.AddConstraint(
            model_name="exposuredeclaration",
            constraint=models.UniqueConstraint(
                condition=models.Q(("revoked_at__isnull", True)),
                fields=("guest", "container"),
                name="exposure_one_active",
            ),
        ),
    ]
