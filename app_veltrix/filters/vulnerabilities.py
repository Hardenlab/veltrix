"""Filters of the vulnerability list (the findings of one check)."""

import django_filters
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import OPEN_STATUSES, ExposureLevel, FindingStatus, Severity
from app_veltrix.filters.common import YES_NO
from app_veltrix.models import Finding

#: Extra choice of the status filter: everything that still needs a decision.
OPEN = "open"


class FindingFilter(django_filters.FilterSet):
    q = django_filters.CharFilter(method="filter_q", label=_("CVE or package"), max_length=100)
    status = django_filters.ChoiceFilter(
        method="filter_status",
        label=_("State"),
        choices=[(OPEN, _("To decide (new included)")), *FindingStatus.choices],
    )
    image = django_filters.ChoiceFilter(field_name="vulnerability__image", label=_("Image"))
    severity = django_filters.ChoiceFilter(choices=Severity.choices, label=_("Severity"))
    kev = django_filters.BooleanFilter(label="KEV", widget=YES_NO)
    exposure_level = django_filters.ChoiceFilter(choices=ExposureLevel.choices, label=_("Exposure"))

    class Meta:
        model = Finding
        fields = ()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        images = self.queryset.order_by().values_list("vulnerability__image", flat=True).distinct()
        self.filters["image"].extra["choices"] = [(i, i) for i in sorted(images)]

    def filter_q(self, queryset, name, value):
        # The package names live in the JSON context: a text search on it is enough at this size.
        return queryset.filter(Q(vulnerability__cve__icontains=value) | Q(context__packages__icontains=value))

    def filter_status(self, queryset, name, value):
        if value == OPEN:
            return queryset.filter(status__in=OPEN_STATUSES)
        return queryset.filter(status=value)
