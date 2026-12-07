"""Helpers shared by the page tests."""

from django.contrib.auth.models import User
from django.test import TestCase
from django_otp import DEVICE_ID_SESSION_KEY
from django_otp.oath import totp
from django_otp.plugins.otp_totp.models import TOTPDevice

PASSWORD = "s3cret-pass-long"  # gitleaks:allow (test-only password)


def current_token(device: TOTPDevice) -> str:
    """The code the user's authenticator would show right now."""
    return str(totp(device.bin_key, step=device.step, t0=device.t0, digits=device.digits)).zfill(device.digits)


class VerifiedTestCase(TestCase):
    """Test case with a logged-in user who passed the second factor in this session."""

    def setUp(self):
        self.user = User.objects.create_user(username="tester", password=PASSWORD)
        self.device = TOTPDevice.objects.create(user=self.user, name="Autenticatore", confirmed=True)
        self.client.login(username="tester", password=PASSWORD)
        session = self.client.session
        session[DEVICE_ID_SESSION_KEY] = self.device.persistent_id
        session.save()
