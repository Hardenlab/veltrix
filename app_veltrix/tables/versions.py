"""New versions of the images in use: open ones first."""

import django_tables2 as tables
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from app_veltrix.models import ImageUpdate


class ImageUpdateTable(tables.Table):
    reference = tables.Column(verbose_name=_("In use"), attrs={"td": {"class": "font-monospace"}})
    available = tables.Column(verbose_name=_("Available"), orderable=False)
    level = tables.Column(verbose_name=_("Exposure"))
    containers = tables.Column(verbose_name=_("Container"), orderable=False)
    found_at = tables.DateTimeColumn(verbose_name=_("Found"), format="SHORT_DATETIME_FORMAT")
    reported_at = tables.DateTimeColumn(verbose_name=_("Reported"), format="SHORT_DATETIME_FORMAT", default="-")
    resolved_at = tables.DateTimeColumn(verbose_name=_("Closed"), format="SHORT_DATETIME_FORMAT", default=_("open"))

    class Meta:
        model = ImageUpdate
        fields = ()
        sequence = ("reference", "available", "level", "containers", "found_at", "reported_at", "resolved_at")
        empty_text = _("No new version found.")

    def render_reference(self, record, value):
        if record.own_build:
            return format_html('{} <span class="badge text-bg-secondary">{}</span>', value, _("self-built image"))
        return value

    def render_available(self, record):
        return format_html(
            '<span class="fw-semibold">{}</span><br><small class="text-body-secondary">{}</small>',
            record.available_label,
            record.action,
        )

    def render_level(self, record):
        css = "text-bg-danger" if record.level == 0 else "text-bg-light"
        return format_html('<span class="badge {}">{}</span>', css, record.get_level_display())
