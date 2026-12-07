"""Filters of the monitoring events."""

import django_filters
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import MonitorEventKind
from app_veltrix.models import MonitorEvent


class MonitorEventFilter(django_filters.FilterSet):
    message = django_filters.CharFilter(lookup_expr="icontains", label=_("Message"), max_length=200)
    kind = django_filters.ChoiceFilter(choices=MonitorEventKind.choices, label=_("Kind"))

    class Meta:
        model = MonitorEvent
        fields = ()
