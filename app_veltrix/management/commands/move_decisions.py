"""Carries the decisions in force on an image over to its new name; the originals are revoked (kept in history)."""

from django.core.management.base import CommandError

from app_veltrix.services.decisions import DecisionError, move_decisions
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Carries the decisions in force on an image over to its new name (the old ones are revoked)."

    def add_arguments(self, parser):
        parser.add_argument("--from", dest="from_image", required=True, help="old name, without tag")
        parser.add_argument("--to", dest="to_image", required=True, help="new name, without tag")
        parser.add_argument("--by", default="user")

    def handle(self, *args, from_image, to_image, by, **options):
        try:
            moved = move_decisions(from_image=from_image, to_image=to_image, moved_by=by)
        except DecisionError as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(f"carried over to {to_image}: " + ", ".join(f"#{d.pk}" for d in moved))
