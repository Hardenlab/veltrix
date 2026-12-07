"""Filters of the check list."""

import django_filters
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import ScanKind
from app_veltrix.filters.common import YES_NO
from app_veltrix.models import Scan


class ScanFilter(django_filters.FilterSet):
    kind = django_filters.ChoiceFilter(choices=ScanKind.choices, label=_("Kind"))
    notified = django_filters.BooleanFilter(label=_("Notification sent"), widget=YES_NO)

    class Meta:
        model = Scan
        fields = ()
