"""The vulnerability list: the findings of one check, with a checkbox per row for decisions in bulk."""

import django_tables2 as tables
from django.urls import reverse
from django.utils.html import format_html
from django.utils.http import urlencode
from django.utils.translation import gettext_lazy as _

from app_veltrix.models import Finding
from app_veltrix.templatetags.veltrix_ui import kev_badge, level_badge, percent, severity_badge, status_badge


class FindingTable(tables.Table):
    #: Belongs to the "bulk-decide" form below the table (the table itself sits outside any form).
    select = tables.CheckBoxColumn(
        accessor="pk",
        attrs={
            "input": {"name": "finding", "form": "bulk-decide", "aria-label": _("Select")},
            "th__input": {"class": "d-none"},
        },
    )
    cve = tables.Column(verbose_name="CVE", accessor="vulnerability__cve", attrs={"td": {"class": "text-nowrap"}})
    image = tables.Column(verbose_name=_("Image"), accessor="image_tag")
    severity = tables.Column(verbose_name=_("Severity"), order_by=("severity_rank",))
    kev = tables.Column(verbose_name="KEV", order_by=("-kev",))
    epss = tables.Column(verbose_name="EPSS", attrs={"td": {"class": "text-end"}, "th": {"class": "text-end"}})
    exposure_level = tables.Column(verbose_name=_("Exposure"))
    status = tables.Column(verbose_name=_("State"))
    first_seen = tables.DateColumn(
        verbose_name=_("Since"), accessor="vulnerability__first_seen", format="SHORT_DATE_FORMAT"
    )

    class Meta:
        model = Finding
        fields = ()
        sequence = ("select", "cve", "image", "severity", "kev", "epss", "exposure_level", "status", "first_seen")
        order_by = ("-kev", "severity")
        empty_text = _("No vulnerability for this search.")

    def render_cve(self, record, value):
        url = reverse("veltrix:vulnerability", kwargs={"pk": record.vulnerability_id})
        return format_html('<a class="mono" href="{}?{}">{}</a>', url, urlencode({"next": self.request_path}), value)

    def render_image(self, value):
        return format_html('<span class="mono small">{}</span>', value)

    # Choice columns receive the label as `value`: the badges read the stored value from the record.
    def render_severity(self, record):
        return severity_badge(record.severity)

    def render_kev(self, value):
        return kev_badge() if value else ""

    def render_epss(self, value):
        return percent(value)

    def render_exposure_level(self, record):
        return level_badge(record.exposure_level)

    def render_status(self, record):
        return status_badge(record.status)

    def before_render(self, request):
        self.request_path = request.get_full_path() if request else ""
