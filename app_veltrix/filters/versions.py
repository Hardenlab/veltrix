"""Filters of the new versions page."""

import django_filters
from django.utils.translation import gettext_lazy as _
from django.utils.translation import pgettext_lazy

from app_veltrix.enums import ExposureLevel, UpdateKind
from app_veltrix.models import ImageUpdate


class ImageUpdateFilter(django_filters.FilterSet):
    reference = django_filters.CharFilter(lookup_expr="icontains", label=_("Image"), max_length=200)
    kind = django_filters.ChoiceFilter(choices=UpdateKind.choices, label=_("Kind"))
    level = django_filters.ChoiceFilter(choices=ExposureLevel.choices, label=_("Exposure"))
    state = django_filters.ChoiceFilter(
        choices=[("open", _("Open")), ("resolved", pgettext_lazy("plural", "Closed"))],
        label=_("State"),
        method="filter_state",
        empty_label=_("All"),
    )

    class Meta:
        model = ImageUpdate
        fields = ()

    def filter_state(self, queryset, name, value):
        return queryset.filter(resolved_at__isnull=value == "open")
