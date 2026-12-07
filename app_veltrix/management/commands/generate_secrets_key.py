"""Prints a new key for SECRETS_KEY (.env). To replace a key: put the new one first, keep the old after a comma."""

from django.core.management.base import BaseCommand

from app_veltrix.services.secret_box import new_key


class Command(BaseCommand):
    help = "Generates a key for SECRETS_KEY (it encrypts the notification targets)."

    def handle(self, *args, **options):
        self.stdout.write(new_key())
