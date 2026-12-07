"""Checks the registries for new versions of the images in use (the same round the 6-hour task runs)."""

from app_veltrix.services.inventory import load_inventory
from app_veltrix.services.registry import RegistryClient
from app_veltrix.services.versions import check_versions, look_up, watched_images
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "New versions of the images in use: one round on the registries (--dry-run: list only, no database)."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="show what it finds, write and send nothing")
        parser.add_argument("--no-email", action="store_true", help="record, but don't send the immediate notification")

    def handle(self, *args, dry_run, no_email, **options):
        inventory = load_inventory()
        if not dry_run:
            check = check_versions(inventory=inventory, notify=not no_email)
            self.stdout.write(f"{check}: {check.images} images, {len(check.errors)} errors")
            for error in check.errors:
                self.stdout.write(f"  ERROR {error}")
            return
        images = watched_images(inventory)
        found, errors = look_up(images, RegistryClient())
        by_reference = {f.image.reference: f for f in found}
        for image in images:
            item = by_reference.get(image.reference)
            if image.reference in errors:
                result = f"ERROR {errors[image.reference]}"
            elif item:
                result = f"{item.kind.label}: {item.available}"
            else:
                result = "aggiornata"
            own = " [nostra]" if image.own_build else ""
            self.stdout.write(f"{image.reference:55}{own} {result}  ({', '.join(image.containers)})")
