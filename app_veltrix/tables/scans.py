"""Checks: one row per run, newest first."""

import django_tables2 as tables
from django.urls import reverse
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from app_veltrix.models import Scan


class ScanTable(tables.Table):
    started_at = tables.DateTimeColumn(verbose_name=_("Started"), format="SHORT_DATETIME_FORMAT")
    kind = tables.Column(verbose_name=_("Kind"))
    total = tables.Column(verbose_name=_("Vulnerabilities"), attrs={"td": {"class": "text-end"}})
    open = tables.Column(verbose_name=_("To decide"), attrs={"td": {"class": "text-end"}})
    error_count = tables.Column(verbose_name=_("Errors"), accessor="errors", orderable=False)
    notified = tables.BooleanColumn(verbose_name=_("Notification"))

    class Meta:
        model = Scan
        fields = ()
        sequence = ("started_at", "kind", "total", "open", "error_count", "notified")
        order_by = ("-started_at",)
        empty_text = _("No check run yet.")

    def render_started_at(self, record, value):
        url = reverse("veltrix:scan", kwargs={"pk": record.pk})
        return format_html('<a href="{}">{}</a>', url, value)

    def render_kind(self, record):
        suffix = _(" (starting point)") if record.baseline else ""
        return f"{record.get_kind_display()}{suffix}"

    def render_error_count(self, value):
        if not value:
            return "-"
        return format_html('<span class="badge text-bg-warning">{}</span>', len(value))
