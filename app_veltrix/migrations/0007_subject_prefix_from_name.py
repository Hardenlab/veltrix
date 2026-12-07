"""The subject tag is no longer a setting: every notification starts with "[<name>]".

A tag that said something else is written to the history, so the change isn't silent. Data only: the column goes in
0008 (PostgreSQL doesn't alter a table in the transaction that wrote rows with deferred foreign keys).
"""

from django.db import migrations


def note(apps, schema_editor):
    SiteConfig = apps.get_model("app_veltrix", "SiteConfig")
    ConfigChange = apps.get_model("app_veltrix", "ConfigChange")
    config = SiteConfig.objects.filter(pk=1).first()
    if config is None:
        return
    automatic = f"[{config.name.strip() or 'veltrix'}]"
    if config.subject_tag != automatic:
        ConfigChange.objects.create(
            area="site",
            summary=f"Subject tag {config.subject_tag} replaced by {automatic}, made from the name",
            before={"subject_tag": config.subject_tag},
            after={"subject_tag": automatic},
        )


class Migration(migrations.Migration):
    dependencies = [("app_veltrix", "0006_exceptions_schema")]

    operations = [migrations.RunPython(note, migrations.RunPython.noop)]
