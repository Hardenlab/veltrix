"""Loads decisions from the CSV of export_decisions (moving to a new installation, restoring a copy)."""

import sys
from pathlib import Path

from django.core.management.base import CommandError

from app_veltrix.services.decisions import DecisionError, import_csv
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Imports the decisions from the CSV of export_decisions (all or nothing; those already present are skipped)."

    def add_arguments(self, parser):
        parser.add_argument("file", type=Path, help="the CSV, or - to read it from stdin")

    def handle(self, *args, file, **options):
        text = sys.stdin.read() if str(file) == "-" else file.read_text(encoding="utf-8")
        try:
            result = import_csv(text)
        except DecisionError as exc:
            raise CommandError(f"no decision imported: {exc}") from exc
        self.stdout.write(f"{result.added} decisions imported, {result.skipped} already present.")
