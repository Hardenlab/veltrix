"""Lists the vulnerabilities still to decide in the latest check, grouped by image (to decide together)."""

from app_veltrix.enums import OPEN_STATUSES
from app_veltrix.models import Scan
from app_veltrix.services.reports import by_image, row_text
from app_veltrix.services.vulnerabilities import ClassifiedFinding
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Vulnerabilities still to decide in the last check (optional filter on the image)."

    def add_arguments(self, parser):
        parser.add_argument("image", nargs="?", default="")

    def handle(self, *args, image, **options):
        scan = Scan.objects.order_by("-started_at", "-id").first()
        if scan is None:
            self.stdout.write("no check run yet")
            return
        findings = [
            ClassifiedFinding(f.record, f.status, None, f.vulnerability.first_seen)
            for f in scan.findings.filter(
                status__in=OPEN_STATUSES, vulnerability__image__contains=image
            ).select_related("vulnerability")
        ]
        self.stdout.write(f"To decide ({len(findings)}) - check {scan}")
        for group in by_image(findings):
            self.stdout.write(f"\n{group.tag}: {group.count_label}  -  {group.where}")
            for f in group.rows:
                self.stdout.write(row_text(f))
