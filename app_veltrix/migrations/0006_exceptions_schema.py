"""The schema of the exceptions after 0005 converted them (PostgreSQL alters a table only after the transaction
that wrote its rows)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("app_veltrix", "0005_exceptions_per_guest"),
    ]

    operations = [
        migrations.AlterModelOptions(
            name="complianceexception",
            options={"ordering": ["guest", "container", "-created_at", "-id"]},
        ),
        migrations.RemoveField(model_name="complianceexception", name="exclude"),
        migrations.AlterField(
            model_name="complianceexception",
            name="container",
            field=models.CharField(blank=True, max_length=255, verbose_name="container"),
        ),
        migrations.AlterField(
            model_name="complianceexception",
            name="guest",
            field=models.CharField(max_length=64, verbose_name="guest"),
        ),
        migrations.AlterField(
            model_name="complianceexception",
            name="rules",
            field=models.JSONField(
                blank=True, default=list, help_text="Keys of the rules not checked.", verbose_name="rules"
            ),
        ),
    ]
