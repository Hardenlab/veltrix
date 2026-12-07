"""Forms of the accounts app."""

from django import forms
from django.utils.translation import gettext_lazy as _
from django_otp import match_token
from django_otp.plugins.otp_totp.models import TOTPDevice

CODE_WIDGET = {"autocomplete": "one-time-code", "inputmode": "numeric", "pattern": "[0-9]*", "autofocus": True}


class TOTPSetupForm(forms.Form):
    """Confirms a new authenticator by checking the first code it shows."""

    token = forms.CharField(
        label=_("6-digit code"),
        max_length=6,
        widget=forms.TextInput(attrs=CODE_WIDGET),
    )

    def __init__(self, *args, device: TOTPDevice, **kwargs):
        super().__init__(*args, **kwargs)
        self.device = device

    def clean_token(self) -> str:
        token = self.cleaned_data["token"].strip()
        if not self.device.verify_token(token):
            raise forms.ValidationError(_("Invalid code: check the phone's clock and try again."))
        return token


class OTPCodeForm(forms.Form):
    """Second step of the login: only the code, checked against the user's authenticator (there is one)."""

    otp_token = forms.CharField(label=_("6-digit code"), max_length=6, widget=forms.TextInput(attrs=CODE_WIDGET))

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.device = None

    def clean_otp_token(self) -> str:
        token = self.cleaned_data["otp_token"].strip()
        # Each device throttles its own failures: after a few wrong codes it refuses even the right one for a while.
        self.device = match_token(self.user, token)
        if self.device is None:
            raise forms.ValidationError(_("Invalid code: check the phone's clock and try again."))
        return token
