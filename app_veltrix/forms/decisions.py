"""Taking and revoking decisions.

A decision is written either by hand (image pattern + CVEs, or `*`) or for a selection of the vulnerability
list (`targets`: "image|CVE" pairs, possibly of several images). The rules live in services.decisions.
"""

import re

from django import forms
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import DecisionStatus
from app_veltrix.models import Decision

TARGET_SEPARATOR = "|"


def split_cves(text: str) -> list[str]:
    """CVEs separated by commas, spaces or new lines (case normalized later by services.decisions)."""
    return [c for c in re.split(r"[\s,;]+", text.strip()) if c]


class DecisionForm(forms.Form):
    targets = forms.MultipleChoiceField(required=False, widget=forms.MultipleHiddenInput)
    image_pattern = forms.CharField(
        label=_("Image"),
        required=False,
        max_length=255,
        help_text=_("Without tag, * and ? allowed (e.g. ghcr.io/acme/web)."),
    )
    cves = forms.CharField(
        label=_("CVE"),
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text=_(
            "One or more, separated by commas or new lines; * for all those already seen (KEVs are decided one by one)."
        ),
    )
    status = forms.ChoiceField(label=_("Decision"), choices=DecisionStatus.choices)
    reason = forms.CharField(label=_("Reason"), widget=forms.Textarea(attrs={"rows": 3}), max_length=2000)
    expires_on = forms.DateField(
        label=_("Expiry"),
        required=False,
        widget=forms.DateInput(attrs={"type": "date"}),
        help_text=_("Optional: after this date the vulnerability is back to decide."),
    )
    version = forms.CharField(
        label=_("Only for the version"),
        required=False,
        max_length=128,
        help_text=_(
            "Optional: the tag in use (e.g. 0.18.3). With another version of the image the vulnerability is back to "
            "decide."
        ),
    )

    def __init__(self, *args, targets: list[tuple[str, str]] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        pairs = targets or []
        self.fields["targets"].choices = [(self.encode(i, c), self.encode(i, c)) for i, c in pairs]
        if pairs:
            self.fields["targets"].initial = [self.encode(i, c) for i, c in pairs]
            # The selection says what is decided: the manual fields go away.
            del self.fields["image_pattern"]
            del self.fields["cves"]

    @staticmethod
    def encode(image: str, cve: str) -> str:
        return f"{image}{TARGET_SEPARATOR}{cve}"

    @property
    def is_bulk(self) -> bool:
        return "image_pattern" not in self.fields

    def clean_expires_on(self):
        value = self.cleaned_data["expires_on"]
        if value is not None and value < timezone.localdate():
            raise forms.ValidationError(_("The expiry date has already passed."))
        return value

    def clean(self):
        data = super().clean()
        if self.is_bulk:
            data["target_pairs"] = [tuple(t.split(TARGET_SEPARATOR, 1)) for t in data.get("targets", [])]
            if not data["target_pairs"]:
                raise forms.ValidationError(_("No vulnerability selected."))
            return data
        if not data.get("image_pattern", "").strip():
            self.add_error("image_pattern", _("Name the image."))
        data["cve_list"] = split_cves(data.get("cves", ""))
        if not data["cve_list"]:
            self.add_error("cves", _("Name at least one CVE, or *."))
        elif Decision.ALL_CVES in data["cve_list"] and len(data["cve_list"]) > 1:
            self.add_error("cves", _("* already covers all of them: don't list others with it."))
        return data


class RevokeForm(forms.Form):
    """Only a confirmation: the POST itself is the request."""
