"""Building blocks shared by the app_veltrix filters."""

from django import forms
from django.utils.translation import gettext_lazy as _

#: Yes/no select with an empty "any" choice (Django's default labels the empty one "Unknown").
YES_NO = forms.Select(choices=[("", "---------"), ("true", _("Yes")), ("false", _("No"))])
