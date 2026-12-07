"""Prints the decisions as CSV (the readable copy kept in the server's repository)."""

from app_veltrix.services.decisions import export_csv
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Decisions as CSV (--all: the revoked ones too)."

    def add_arguments(self, parser):
        parser.add_argument("--all", action="store_true")

    def handle(self, *args, all, **options):
        self.stdout.write(export_csv(include_revoked=all), ending="")
