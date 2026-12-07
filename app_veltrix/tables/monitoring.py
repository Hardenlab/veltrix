"""Changes noticed by the 5-minute monitoring."""

import django_tables2 as tables
from django.utils.translation import gettext_lazy as _

from app_veltrix.models import MonitorEvent


class MonitorEventTable(tables.Table):
    created_at = tables.DateTimeColumn(verbose_name=_("Date"), format="SHORT_DATETIME_FORMAT")
    kind = tables.Column(verbose_name=_("Kind"))
    message = tables.Column(verbose_name=_("Message"), orderable=False, attrs={"td": {"class": "text-pre"}})

    class Meta:
        model = MonitorEvent
        fields = ()
        sequence = ("created_at", "kind", "message")
        order_by = ("-created_at",)
        empty_text = _("No change recorded.")
