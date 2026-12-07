"""Rules are named by their title in the pages and by a short translated name in the reports: no more codes."""

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("app_veltrix", "0003_notification_targets"),
    ]

    operations = [
        migrations.RemoveField(model_name="compliancerule", name="code"),
    ]
