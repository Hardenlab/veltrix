
import django.db.models.deletion
import django.utils.timezone
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('app_veltrix', '0008_remove_subject_tag'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AlterField(
            model_name='configchange',
            name='area',
            field=models.CharField(choices=[('site', 'General'), ('exposure', 'Exposure'), ('rule', 'Rules'), ('exception', 'Exceptions'), ('notifications', 'Notifications'), ('images', 'Images'), ('import', 'Import')], max_length=16),
        ),
        migrations.CreateModel(
            name='ImageSetting',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('image', models.CharField(max_length=255, unique=True, verbose_name='image')),
                ('same_major', models.BooleanField(default=False, verbose_name='only within the current major')),
                ('updated_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('updated_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='+', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'ordering': ['image'],
            },
        ),
    ]
