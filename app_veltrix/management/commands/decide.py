"""Records a decision on vulnerabilities from the command line (as from the web app)."""

from datetime import date

from django.core.management.base import CommandError

from app_veltrix.enums import DecisionStatus
from app_veltrix.models import Decision
from app_veltrix.services.decisions import DecisionError, decide
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "A decision on one or more CVEs of an image (or on all those already seen, KEVs excluded)."

    def add_arguments(self, parser):
        parser.add_argument("--image", required=True, help="image without tag, * and ? allowed")
        target = parser.add_mutually_exclusive_group(required=True)
        target.add_argument("--cve", help="one or more CVEs, comma separated")
        target.add_argument("--all", action="store_true", help="all those already seen (KEVs excluded)")
        parser.add_argument("--status", required=True, choices=DecisionStatus.values)
        parser.add_argument("--reason", required=True)
        parser.add_argument("--expires", type=date.fromisoformat, help="YYYY-MM-DD")
        parser.add_argument("--tag", default="", help="applies only to this version of the image (e.g. 0.18.3)")
        parser.add_argument("--by", default="user", help="who decides: user, claude, agent")

    def handle(self, *args, image, cve, all, status, reason, expires, tag, by, **options):
        cves = [Decision.ALL_CVES] if all else cve.split(",")
        try:
            created = decide(
                image_pattern=image,
                cves=cves,
                status=status,
                reason=reason,
                expires_on=expires,
                version=tag,
                decided_by=by,
            )
        except DecisionError as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write("decisions recorded: " + ", ".join(f"#{d.pk}" for d in created))
