"""Decisions: in force, expired and revoked, never deleted."""

import django_tables2 as tables
from django.urls import reverse
from django.utils import timezone
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from app_veltrix.models import Decision
from app_veltrix.templatetags.veltrix_ui import status_badge
from core.dates import short_date


class DecisionTable(tables.Table):
    id = tables.Column(verbose_name="#")
    image_pattern = tables.Column(verbose_name=_("Image"))
    cve = tables.Column(verbose_name="CVE")
    status = tables.Column(verbose_name=_("Decision"))
    reason = tables.Column(verbose_name=_("Reason"), orderable=False)
    decided_at = tables.DateTimeColumn(verbose_name=_("Decided on"), format="SHORT_DATE_FORMAT")
    decided_by = tables.Column(verbose_name=_("By"))
    expires_on = tables.DateColumn(verbose_name=_("Expiry"), format="SHORT_DATE_FORMAT", default="-")
    version = tables.Column(verbose_name=_("Version"), default=_("all"))
    state = tables.Column(verbose_name=_("State"), accessor="pk", orderable=False)

    class Meta:
        model = Decision
        fields = ()
        sequence = ("id", "image_pattern", "cve", "status", "reason", "decided_at", "decided_by", "expires_on",
                    "version", "state")  # fmt: skip
        order_by = ("-decided_at",)
        empty_text = _("No decision for this search.")

    def render_image_pattern(self, value):
        return format_html('<span class="mono small">{}</span>', value)

    def render_cve(self, value):
        return format_html('<span class="mono">{}</span>', _("all (*)") if value == Decision.ALL_CVES else value)

    def render_status(self, record):
        return status_badge(record.status)

    def render_state(self, record):
        if record.revoked_at:
            return format_html(
                '<span class="text-muted">{}</span>',
                _("revoked on %(date)s (%(by)s)") % {"date": short_date(record.revoked_at), "by": record.revoked_by},
            )
        if record.is_expired(timezone.localdate()):
            return format_html('<span class="badge text-bg-warning">{}</span>', _("expired"))
        url = reverse("veltrix:decision-revoke", kwargs={"pk": record.pk})
        return format_html('<a class="btn btn-sm btn-outline-danger" href="{}">{}</a>', url, _("Revoke"))
