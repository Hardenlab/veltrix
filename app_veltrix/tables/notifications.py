"""Archive of the notifications, sent or not."""

import django_tables2 as tables
from django.urls import reverse
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from app_veltrix.models import Notification


class NotificationTable(tables.Table):
    created_at = tables.DateTimeColumn(verbose_name=_("Date"), format="SHORT_DATETIME_FORMAT")
    kind = tables.Column(verbose_name=_("Kind"))
    subject = tables.Column(verbose_name=_("Subject"))
    sent = tables.Column(verbose_name=_("Sent"))

    class Meta:
        model = Notification
        fields = ()
        sequence = ("created_at", "kind", "subject", "sent")
        order_by = ("-created_at",)
        empty_text = _("No notifications.")

    def render_subject(self, record, value):
        url = reverse("veltrix:notification", kwargs={"pk": record.pk})
        return format_html('<a href="{}">{}</a>', url, value)

    def render_sent(self, record, value):
        if value:
            return format_html('<span class="badge text-bg-success">{}</span>', _("yes"))
        return format_html('<span class="badge text-bg-danger" title="{}">{}</span>', record.error, _("no"))
