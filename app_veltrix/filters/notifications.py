"""Filters of the notification archive."""

import django_filters
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import NotificationKind
from app_veltrix.filters.common import YES_NO
from app_veltrix.models import Notification


class NotificationFilter(django_filters.FilterSet):
    subject = django_filters.CharFilter(lookup_expr="icontains", label=_("Subject"), max_length=200)
    kind = django_filters.ChoiceFilter(choices=NotificationKind.choices, label=_("Kind"))
    sent = django_filters.BooleanFilter(label=_("Sent"), widget=YES_NO)

    class Meta:
        model = Notification
        fields = ()
