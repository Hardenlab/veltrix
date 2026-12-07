"""Starting a check by hand."""

from django import forms
from django.utils.translation import gettext_lazy as _


class RunCheckForm(forms.Form):
    scan_images = forms.BooleanField(
        label=_("Run Grype on the SBOMs"),
        required=False,
        initial=True,
        help_text=_(
            "Updates the vulnerability database and checks every image again (a few minutes). Without it, the "
            "analysis reuses the last results."
        ),
    )
    rebuild_sboms = forms.BooleanField(
        label=_("Redo the SBOMs too"),
        required=False,
        help_text=_(
            "First the host lists again the packages of the new images (needed after an update of the images), as "
            "in the nightly check."
        ),
    )
    send = forms.BooleanField(
        label=_("Send the notification"),
        required=False,
        initial=True,
        help_text=_(
            "As in the morning: only if there is something to report. The message stays in the archive anyway."
        ),
    )
