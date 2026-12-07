"""Tests for the Content Security Policy (config/settings/base.py) and the template rules it enforces: no inline
code except nonce'd scripts.

# MARK index: Header, Template guard, HTTPS redirect
"""

import re

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.urls import reverse

from tests.page_helpers import PASSWORD, VerifiedTestCase
from tests.test_pages import page_urls
from tests.veltrix_pages import make_sample_data

#: An opening <script> tag with neither src= nor nonce=: inline code CSP would block.
_UNNONCED_INLINE_SCRIPT = re.compile(r"<script(?![^>]*\s(?:src|nonce)=)[^>]*>", re.IGNORECASE)
#: Inline event handlers (onclick=, onload=, ...) and style= attributes inside a tag.
_INLINE_HANDLER = re.compile(r"<[a-z][^>]*\son[a-z]+\s*=", re.IGNORECASE)
_INLINE_STYLE = re.compile(r"<[a-z][^>]*\sstyle\s*=", re.IGNORECASE)
_NONCE = re.compile(r"'nonce-([^']+)'")


def assert_no_inline_code(case: TestCase, url: str, html: str) -> None:
    for name, pattern in (
        ("inline <script> without nonce", _UNNONCED_INLINE_SCRIPT),
        ("inline event handler", _INLINE_HANDLER),
        ("style= attribute", _INLINE_STYLE),
    ):
        match = pattern.search(html)
        case.assertIsNone(match, f"{url}: {name}: {match.group(0) if match else ''}")


# MARK: Header


class ContentSecurityPolicyHeaderTests(TestCase):
    def test_enforcing_header_has_the_strict_policy(self):
        policy = self.client.get(reverse("accounts:login"))["Content-Security-Policy"]
        for directive in ("default-src 'self'", "style-src 'self'", "object-src 'none'", "frame-ancestors 'none'"):
            with self.subTest(directive=directive):
                self.assertIn(directive, policy)
        self.assertRegex(policy, r"script-src 'self' 'nonce-[^']+'")

    def test_theme_script_carries_this_requests_nonce(self):
        response = self.client.get(reverse("accounts:login"))
        nonce = _NONCE.search(response["Content-Security-Policy"]).group(1)
        self.assertContains(response, f'<script nonce="{nonce}">')


# MARK: Template guard


class NoInlineCodeTests(VerifiedTestCase):
    """Every page type renders without code the policy would block."""

    def test_guard_patterns_catch_what_they_should(self):
        self.assertTrue(_UNNONCED_INLINE_SCRIPT.search("<script>alert(1)</script>"))
        self.assertFalse(_UNNONCED_INLINE_SCRIPT.search('<script nonce="x">a()</script><script src="/a.js"></script>'))
        self.assertTrue(_INLINE_HANDLER.search('<button type="button" onclick="go()">'))
        self.assertTrue(_INLINE_STYLE.search('<div class="x" style="color:red">'))

    def test_verified_pages(self):
        for url in page_urls(*make_sample_data()):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                assert_no_inline_code(self, url, response.content.decode())


class NoInlineCodeLoginPagesTests(TestCase):
    def test_anonymous_pages(self):
        for url in (reverse("accounts:login"), reverse("admin:login")):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)
                assert_no_inline_code(self, url, response.content.decode())

    def test_second_factor_pages(self):
        user = User.objects.create_user(username="tester", password=PASSWORD)
        self.client.login(username="tester", password=PASSWORD)
        url = reverse("accounts:otp-setup")
        assert_no_inline_code(self, url, self.client.get(url).content.decode())
        user.totpdevice_set.update(confirmed=True)
        url = reverse("accounts:login")
        assert_no_inline_code(self, url, self.client.get(url).content.decode())


# MARK: HTTPS redirect


@override_settings(SECURE_SSL_REDIRECT=True)
class HttpsRedirectTests(TestCase):
    """What config/settings/prod.py turns on."""

    def test_pages_are_redirected_to_https(self):
        response = self.client.get(reverse("accounts:login"))
        self.assertEqual((response.status_code, response["Location"]), (301, "https://testserver/accounts/login/"))

    def test_health_check_is_not_redirected(self):
        self.assertEqual(self.client.get(reverse("health")).status_code, 200)
