"""Form of a notification target: the fields of its kind (services.notification_kinds), the events it receives.

Saved secrets are never sent back to the page: left empty on a change, they stay as they are.
"""

from django import forms
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import NotificationKind
from app_veltrix.services.notification_kinds import KINDS, Field
from app_veltrix.services.notifications import TargetsError, server_for

EVENT_CHOICES = [
    (NotificationKind.MORNING_REPORT.value, _("Morning report: the result of the nightly check")),
    (NotificationKind.MONITORING.value, _("Monitoring: a container or a guest stopped, restarted or unhealthy")),
    (NotificationKind.VERSIONS.value, _("New versions of the images exposed to the internet")),
]


def form_field(spec: Field, stored: dict) -> forms.Field:
    common = {"label": spec.label, "help_text": spec.help, "required": spec.required}
    attrs = {"placeholder": spec.placeholder} if spec.placeholder else {}
    if spec.secret:
        if stored.get(spec.name):
            common["required"] = False
            attrs["placeholder"] = _("saved: leave empty to keep it")
        return forms.CharField(widget=forms.PasswordInput(attrs=attrs | {"autocomplete": "new-password"}), **common)
    if spec.type == "choice":
        return forms.ChoiceField(choices=spec.choices, initial=spec.default, **common)
    if spec.type == "number":
        return forms.IntegerField(min_value=1, max_value=65535, initial=spec.default, **common)
    if spec.type == "email":
        return forms.EmailField(widget=forms.EmailInput(attrs=attrs), **common)
    if spec.type == "url":
        return forms.URLField(assume_scheme="https", widget=forms.URLInput(attrs=attrs), **common)
    return forms.CharField(max_length=255, widget=forms.TextInput(attrs=attrs), **common)


class NotificationTargetForm(forms.Form):
    def __init__(self, *args, kind: str, stored: dict | None = None, **kwargs):
        self.kind, self.spec, self.stored = kind, KINDS[kind], stored or {}
        super().__init__(*args, **kwargs)
        self.fields["name"] = forms.CharField(
            label=_("Name"),
            max_length=64,
            initial=self.spec.label,
            help_text=_("How the pages and the archive call it, e.g. “Email to Anna”."),
        )
        for spec in self.spec.fields:
            self.fields[spec.name] = form_field(spec, self.stored)
            if not spec.secret and spec.name in self.stored:
                self.initial.setdefault(spec.name, self.stored[spec.name])
        self.fields["events"] = forms.MultipleChoiceField(
            label=_("What it receives"),
            choices=EVENT_CHOICES,
            initial=[value for value, _label in EVENT_CHOICES],
            widget=forms.CheckboxSelectMultiple,
            error_messages={"required": _("Choose at least one.")},
        )
        self.fields["enabled"] = forms.BooleanField(
            label=_("Enabled"), required=False, initial=True, help_text=_("Off: kept, but nothing is sent to it.")
        )

    def values(self) -> dict:
        """The kind's settings: what was typed, and the saved secrets left empty."""
        values = {}
        for spec in self.spec.fields:
            value = self.cleaned_data.get(spec.name)
            if spec.secret and not value:
                value = self.stored.get(spec.name, "")
            if value not in (None, ""):
                values[spec.name] = value.strip() if isinstance(value, str) else value
        return values

    def clean(self):
        cleaned = super().clean()
        if not self.errors:
            try:
                server_for(self.kind, self.values())
            except TargetsError as exc:
                raise forms.ValidationError(str(exc)) from exc
        return cleaned
