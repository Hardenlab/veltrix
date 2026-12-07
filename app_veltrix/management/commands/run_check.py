"""Runs the vulnerability check now and prints the morning report."""

from pathlib import Path

from app_veltrix.enums import ScanKind
from app_veltrix.services.checks import run_check
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Vulnerability check: Grype on the SBOMs, analysis, morning report."

    def add_arguments(self, parser):
        parser.add_argument("--no-grype", action="store_true", help="use the last Grype results")
        parser.add_argument("--no-email", action="store_true", help="save, but don't send the notification")
        parser.add_argument("--dry-run", action="store_true", help="trial: write and send nothing")
        parser.add_argument("--html", type=Path, help="also save the HTML of the message in this file")

    def handle(self, *args, no_grype, no_email, dry_run, html, **options):
        result = run_check(kind=ScanKind.MANUAL, scan_images=not no_grype, send=not no_email, save=not dry_run)
        self.stdout.write(f"{result.subject}\n\n{result.text}")
        if html:
            html.write_text(result.html)
        if result.notification is not None:
            n = result.notification
            self.stdout.write(f"\nnotification: {'sent' if n.sent else 'NOT sent: ' + n.error}")
