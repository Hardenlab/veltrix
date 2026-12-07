"""Tests for the accounts app: password login, mandatory TOTP second factor (setup and check), logout and the
lockout after repeated failed logins (django-axes).

# MARK index: Login, Second factor, Lockout
"""

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils.http import urlencode
from django_otp.plugins.otp_totp.models import TOTPDevice

from tests.page_helpers import PASSWORD, VerifiedTestCase, current_token


def with_next(url_name: str, next_url: str) -> str:
    return f"{reverse(url_name)}?{urlencode({'next': next_url})}"


# MARK: Login


class LoginTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="tester", password=PASSWORD)

    def test_anonymous_home_redirects_to_login(self):
        self.assertRedirects(self.client.get(reverse("home")), with_next("accounts:login", reverse("home")))

    def test_login_page_renders(self):
        response = self.client.get(reverse("accounts:login"))
        self.assertTemplateUsed(response, "accounts/login.html")

    def test_password_alone_does_not_open_the_site(self):
        self.client.post(reverse("accounts:login"), {"username": "tester", "password": PASSWORD})
        response = self.client.get(reverse("home"))
        self.assertRedirects(response, with_next("accounts:otp-setup", reverse("home")))


# MARK: Second factor


class SecondFactorTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="tester", password=PASSWORD)
        self.client.login(username="tester", password=PASSWORD)

    def test_first_login_sets_up_the_authenticator(self):
        response = self.client.get(reverse("accounts:otp-setup"))
        self.assertContains(response, "<svg")
        device = TOTPDevice.objects.get(user=self.user, confirmed=False)
        response = self.client.post(reverse("accounts:otp-setup"), {"token": current_token(device)})
        self.assertRedirects(response, reverse("home"))
        device.refresh_from_db()
        self.assertTrue(device.confirmed)
        self.assertEqual(self.client.get(reverse("home")).status_code, 200)

    def test_wrong_setup_code_is_refused(self):
        self.client.get(reverse("accounts:otp-setup"))
        response = self.client.post(reverse("accounts:otp-setup"), {"token": "000000"})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(TOTPDevice.objects.filter(user=self.user, confirmed=True).exists())

    def test_existing_device_asks_the_code_and_cannot_be_replaced(self):
        device = TOTPDevice.objects.create(user=self.user, name="Autenticatore", confirmed=True)
        self.assertRedirects(self.client.get(reverse("home")), with_next("accounts:login", reverse("home")))
        self.assertRedirects(self.client.get(reverse("accounts:otp-setup")), reverse("accounts:login"))
        response = self.client.post(with_next("accounts:login", reverse("home")), {"otp_token": current_token(device)})
        self.assertRedirects(response, reverse("home"))

    def test_wrong_code_keeps_the_site_closed(self):
        TOTPDevice.objects.create(user=self.user, name="Autenticatore", confirmed=True)
        response = self.client.post(reverse("accounts:login"), {"otp_token": "000000"})
        self.assertContains(response, "Invalid code")
        self.assertEqual(self.client.get(reverse("home")).status_code, 302)

    def test_old_code_page_goes_to_the_login(self):
        self.assertRedirects(
            self.client.get(with_next("accounts:otp-verify", "/x/")),
            with_next("accounts:login", "/x/"),
            fetch_redirect_response=False,
        )


class OnePageLoginTests(TestCase):
    """Password, then the code in place of user and password, on the same page; no device to choose."""

    def setUp(self):
        self.user = User.objects.create_user(username="tester", password=PASSWORD)
        self.device = TOTPDevice.objects.create(user=self.user, name="Autenticatore", confirmed=True)

    def test_password_then_code(self):
        login = with_next("accounts:login", reverse("home"))
        response = self.client.post(login, {"username": "tester", "password": PASSWORD})
        self.assertRedirects(response, login)
        page = self.client.get(login)
        self.assertContains(page, 'name="otp_token"')
        self.assertNotContains(page, 'name="password"')
        self.assertNotContains(page, "otp_device")
        self.assertEqual(self.client.get(reverse("home")).status_code, 302)
        self.assertRedirects(self.client.post(login, {"otp_token": current_token(self.device)}), reverse("home"))
        self.assertEqual(self.client.get(reverse("home")).status_code, 200)

    def test_without_authenticator_goes_to_setup(self):
        self.device.delete()
        login = with_next("accounts:login", reverse("home"))
        self.client.post(login, {"username": "tester", "password": PASSWORD})
        self.assertRedirects(self.client.get(login), with_next("accounts:otp-setup", reverse("home")))


class LogoutTests(VerifiedTestCase):
    def test_logout_clears_session(self):
        self.assertEqual(self.client.get(reverse("home")).status_code, 200)
        self.assertRedirects(self.client.post(reverse("accounts:logout")), reverse("accounts:login"))
        self.assertRedirects(self.client.get(reverse("home")), with_next("accounts:login", reverse("home")))


# MARK: Lockout


@override_settings(AXES_ENABLED=True, AXES_FAILURE_LIMIT=3)
class LoginLockoutTests(TestCase):
    def setUp(self):
        User.objects.create_user(username="tester", password=PASSWORD)
        self.url = reverse("accounts:login")

    def login(self, password: str, ip: str = "203.0.113.7"):
        return self.client.post(self.url, {"username": "tester", "password": password}, headers={"X-Real-IP": ip})

    def test_repeated_failures_lock_the_address_out_even_with_the_right_password(self):
        for _ in range(2):
            self.assertEqual(self.login("wrong").status_code, 200)
        response = self.login("wrong")
        self.assertEqual(response.status_code, 429)
        self.assertTemplateUsed(response, "accounts/lockout.html")
        self.assertEqual(self.login(PASSWORD).status_code, 429)

    def test_the_lockout_is_per_client_address(self):
        for _ in range(3):
            self.login("wrong")
        self.assertEqual(self.login(PASSWORD, ip="203.0.113.8").status_code, 302)
