"""Revokes decisions: they stay in the history, the vulnerabilities go back to "to decide"."""

from app_veltrix.services.decisions import revoke
from core.site_locale import SiteCommand


class Command(SiteCommand):
    help = "Revokes decisions (they stay in the history)."

    def add_arguments(self, parser):
        parser.add_argument("ids", nargs="+", type=lambda v: int(v.lstrip("#")))
        parser.add_argument("--by", default="user")

    def handle(self, *args, ids, by, **options):
        self.stdout.write(f"revoked: {revoke(ids=ids, revoked_by=by)}")
