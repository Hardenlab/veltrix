from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("app_veltrix", "0011_label_prefixes")]

    operations = [
        migrations.RemoveField(model_name="siteconfig", name=name)
        for name in (
            "label_upstream",
            "label_branch",
            "label_grype_distro",
            "label_ffmpeg",
            "label_temporary",
            "label_exception_prefix",
            "rebuild_tag_pattern",
        )
    ]
