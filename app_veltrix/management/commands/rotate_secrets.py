"""Re-encrypts the stored secrets with the first key of SECRETS_KEY, so the old keys can be dropped."""

from django.db import transaction

from app_veltrix.models import NotificationTarget
from app_veltrix.services.secret_box import rotate
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Encrypts the secrets (notification targets) again with the first key of SECRETS_KEY."

    @transaction.atomic
    def handle(self, *args, **options):
        for row in NotificationTarget.objects.select_for_update().exclude(config=""):
            row.config = rotate(row.config)
            row.save(update_fields=["config"])
        self.stdout.write("Secrets encrypted with the new key: the old one can be removed now.")
