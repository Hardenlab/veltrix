"""Filters of the decision list."""

import django_filters
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import DecisionStatus
from app_veltrix.models import Decision

STATES = [("active", _("In force")), ("expired", _("Expired")), ("revoked", _("Revoked"))]


class DecisionFilter(django_filters.FilterSet):
    q = django_filters.CharFilter(method="filter_q", label=_("Image, CVE or reason"), max_length=200)
    status = django_filters.ChoiceFilter(choices=DecisionStatus.choices, label=_("Decision"))
    state = django_filters.ChoiceFilter(method="filter_state", choices=STATES, label=_("State"))

    class Meta:
        model = Decision
        fields = ()

    def filter_q(self, queryset, name, value):
        return queryset.filter(Q(image_pattern__icontains=value) | Q(cve__icontains=value) | Q(reason__icontains=value))

    def filter_state(self, queryset, name, value):
        today = timezone.localdate()
        if value == "revoked":
            return queryset.filter(revoked_at__isnull=False)
        expired = Q(expires_on__lt=today)
        queryset = queryset.filter(revoked_at__isnull=True)
        return queryset.filter(expired) if value == "expired" else queryset.exclude(expired)
