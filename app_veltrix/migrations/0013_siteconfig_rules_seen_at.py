from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("app_veltrix", "0012_remove_label_settings")]

    operations = [
        migrations.AddField(model_name="siteconfig", name="rules_seen_at", field=models.DateTimeField(blank=True, null=True)),
    ]
