"""The branch label (SiteConfig.label_branch, e.g. "18" on a postgres:18.x container) becomes the setting of its
image "only within the current major". A label naming another major than the one in use is written to the history,
since the setting follows the major that runs.

Self-contained: reads the inventory the way the app did when this was written.
"""

import json
import re

from django.conf import settings
from django.db import migrations


def names(value: str) -> list[str]:
    return [n.strip() for n in value.split(",") if n.strip()]


def image_key(reference: str) -> tuple[str, str] | None:
    """("docker.io/library/postgres", "18.7-alpine") for "postgres:18.7-alpine"; None if pinned by digest."""
    if "@" in reference:
        return None
    name, tag = reference, "latest"
    if ":" in reference.rsplit("/", 1)[-1]:
        name, _, tag = reference.rpartition(":")
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first, rest
    else:
        registry, repository = "docker.io", name
    if registry == "docker.io" and "/" not in repository:
        repository = f"library/{repository}"
    return f"{registry}/{repository}", tag


def convert(apps, schema_editor):
    SiteConfig = apps.get_model("app_veltrix", "SiteConfig")
    ImageSetting = apps.get_model("app_veltrix", "ImageSetting")
    ConfigChange = apps.get_model("app_veltrix", "ConfigChange")
    config = SiteConfig.objects.filter(pk=1).first()
    if config is None:
        return
    try:
        data = json.loads((settings.INVENTORY_DIR / "inventory.json").read_text())
    except OSError, ValueError:
        return
    for guest in data.get("guests", []):
        for c in guest.get("containers", []):
            labels = c.get("labels") or {}
            branch = next((labels[n] for n in names(config.label_branch) if labels.get(n)), None)
            if not branch:
                continue
            reference = next((labels[n] for n in names(config.label_upstream) if labels.get(n)), None) or c.get("image")
            parsed = image_key(reference or "")
            if parsed is None:
                continue
            image, tag = parsed
            ImageSetting.objects.update_or_create(image=image, defaults={"same_major": True})
            major = re.findall(r"\d+", tag)[:1]
            note = "" if major == re.findall(r"\d+", branch)[:1] else f" (the label said {branch}, {tag} runs)"
            ConfigChange.objects.create(
                area="images",
                summary=f"{image}: only within the current major, from the label of {guest['id']}/{c['name']}{note}"[
                    :255
                ],
                before={"label": branch},
                after={"image": image, "same_major": True},
            )


class Migration(migrations.Migration):
    dependencies = [("app_veltrix", "0009_image_settings")]

    operations = [migrations.RunPython(convert, migrations.RunPython.noop)]
