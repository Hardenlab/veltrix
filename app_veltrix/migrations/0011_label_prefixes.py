"""Label names become fixed keys under a list of prefixes (services.labels), instead of one setting per label.

The prefixes come from the old settings: `org.example.grype-distro` gives `org.example`, and so on for `.ffmpeg`,
`.temporary`, `.exception.` and `.upstream`. When the inventory can be read, only the prefixes some container
really carries are kept (plus `veltrix`); the others are named in the history. The old names that no longer mean anything (another word than the fixed
one, e.g. `x.temporaneo`), and those of `.upstream` (only the OCI label is read now), are written to the history.
The data goes here, the old columns go in 0012.
"""

import json

from django.conf import settings
from django.db import migrations, models

import app_veltrix.models.config

#: Old setting -> the suffix its names had to be read again under a prefix.
SUFFIXES = {
    "label_grype_distro": ".grype-distro",
    "label_ffmpeg": ".ffmpeg",
    "label_temporary": ".temporary",
    "label_exception_prefix": ".exception.",
}


def names(value: str) -> list[str]:
    return [n.strip() for n in value.split(",") if n.strip()]


def labels_in_use() -> set[str] | None:
    try:
        data = json.loads((settings.INVENTORY_DIR / "inventory.json").read_text())
        return {k for g in data.get("guests", []) for c in g.get("containers", []) for k in (c.get("labels") or {})}
    except OSError, ValueError, AttributeError, TypeError:
        return None


def convert(apps, schema_editor):
    SiteConfig = apps.get_model("app_veltrix", "SiteConfig")
    ConfigChange = apps.get_model("app_veltrix", "ConfigChange")
    config = SiteConfig.objects.filter(pk=1).first()
    if config is None:
        return
    in_use = labels_in_use()
    prefixes, dropped, unused = ["veltrix"], [], []
    for field, suffix in SUFFIXES.items():
        for name in names(getattr(config, field)) if field != "label_exception_prefix" else [config.label_exception_prefix]:
            if not name:
                continue
            if not name.endswith(suffix):
                dropped.append(name)
                continue
            prefix = name[: -len(suffix)]
            carried = in_use is None or any(k == name or k.startswith(name) for k in in_use)
            if not carried:
                unused.append(name)
            elif prefix and prefix not in prefixes:
                prefixes.append(prefix)
    dropped += [n for n in names(config.label_upstream) if n != "org.opencontainers.image.base.name"]
    config.label_prefixes = prefixes
    config.save(update_fields=["label_prefixes"])
    before = {f: getattr(config, f) for f in [*SUFFIXES, "label_upstream", "label_branch", "rebuild_tag_pattern"]}
    summary = f"Labels: prefixes {', '.join(prefixes)}"
    if dropped:
        summary += f"; no longer read: {', '.join(dropped)}"
    if unused:
        summary += f"; on no container: {', '.join(unused)}"
    ConfigChange.objects.create(area="site", summary=summary[:255], before=before, after={"label_prefixes": prefixes})


class Migration(migrations.Migration):
    dependencies = [("app_veltrix", "0010_branch_labels_to_image_settings")]

    operations = [
        migrations.AddField(
            model_name="siteconfig",
            name="label_prefixes",
            field=models.JSONField(default=app_veltrix.models.config.default_label_prefixes, verbose_name="label prefixes"),
        ),
        migrations.RunPython(convert, migrations.RunPython.noop),
    ]
