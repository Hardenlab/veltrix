from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("app_veltrix", "0007_subject_prefix_from_name")]

    operations = [
        migrations.RemoveField(model_name="siteconfig", name="subject_tag"),
        migrations.AlterField(
            model_name="siteconfig",
            name="name",
            field=models.CharField(
                default="Veltrix",
                help_text="Shown in the pages, and in brackets at the start of every notification: [name].",
                max_length=64,
                verbose_name="name",
            ),
        ),
    ]
