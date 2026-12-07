"""Views for the accounts app: password login, TOTP second factor (setup and check) and logout.

# MARK index: Login, Second factor
"""

import logging
from io import BytesIO

import qrcode
import qrcode.image.svg
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.views import LoginView, LogoutView, RedirectURLMixin
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import urlencode
from django.utils.safestring import mark_safe
from django.views.generic import FormView, RedirectView
from django_otp import login as otp_login
from django_otp import user_has_device
from django_otp.plugins.otp_totp.models import TOTPDevice

from accounts.forms import OTPCodeForm, TOTPSetupForm

logger = logging.getLogger(__name__)

# MARK: Login


class AccountLoginView(LoginView):
    """Both steps on one page: user and password, then, in their place, the authenticator code.

    After the password the user is logged in but not verified: every page still sends them back here
    (core.mixins.VerifiedLoginRequiredMixin) until the code is right. A user without an authenticator yet goes to
    its setup page instead.
    """

    template_name = "accounts/login.html"

    def unverified(self):
        """None for the password step, else where this logged-in but unverified user goes: code or setup."""
        user = self.request.user
        if not user.is_authenticated or user.is_verified():
            return None
        return self.code_step() if user_has_device(user) else redirect(self.with_next("accounts:otp-setup"))

    # LoginView.dispatch keeps its CSRF, never_cache and sensitive_post_parameters for both steps.
    def get(self, request, *args, **kwargs):
        return self.unverified() or super().get(request, *args, **kwargs)

    def post(self, request, *args, **kwargs):
        return self.unverified() or super().post(request, *args, **kwargs)

    def with_next(self, url_name: str) -> str:
        return f"{reverse(url_name)}?{urlencode({'next': self.get_success_url()})}"

    def code_step(self):
        request = self.request
        form = OTPCodeForm(request.POST or None, user=request.user)
        if request.method == "POST" and form.is_valid():
            otp_login(request, form.device)
            logger.info("User %s verified the second factor", request.user.username)
            return redirect(self.get_success_url())
        return self.render_to_response(self.get_context_data(form=form, code_step=True))

    def form_valid(self, form):
        logger.info("User %s passed the password step", form.get_user().username)
        super().form_valid(form)
        return redirect(self.with_next("accounts:login"))


class AccountLogoutView(LogoutView):
    """Logs the current user out and redirects to the login page."""


# MARK: Second factor


class OTPVerifyView(RedirectView):
    """The old code page: the code is now asked on the login page itself."""

    pattern_name = "accounts:login"
    query_string = True


class OTPSetupView(LoginRequiredMixin, RedirectURLMixin, FormView):
    """First login only: shows the QR code of a new TOTP device and confirms it with its first code.

    Users who already have a confirmed device are sent to the login page, which asks the code: replacing a device
    is done from the admin (or `manage.py shell`) by deleting it, never from here.
    """

    template_name = "accounts/otp_setup.html"
    form_class = TOTPSetupForm
    next_page = "home"

    def dispatch(self, request, *args, **kwargs):
        if request.user.is_authenticated and user_has_device(request.user):
            return redirect("accounts:login")
        return super().dispatch(request, *args, **kwargs)

    def get_device(self) -> TOTPDevice:
        device, _ = TOTPDevice.objects.get_or_create(
            user=self.request.user, confirmed=False, defaults={"name": "Autenticatore"}
        )
        return device

    def get_form_kwargs(self):
        return {**super().get_form_kwargs(), "device": self.get_device()}

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        device = self.get_device()
        buffer = BytesIO()
        qrcode.make(device.config_url, image_factory=qrcode.image.svg.SvgPathImage).save(buffer)
        # SVG generated right here from the device key (no outside content in it), drawn inline.
        context["qr_svg"] = mark_safe(buffer.getvalue().decode())  # noqa: S308  # nosec B308, B703 # generated QR
        context["secret"] = device.config_url.split("secret=")[1].split("&")[0]
        return context

    def form_valid(self, form):
        device = form.device
        device.confirmed = True
        device.save(update_fields=["confirmed"])
        otp_login(self.request, device)
        logger.info("User %s configured a TOTP device", self.request.user.username)
        return super().form_valid(form)

    def get_success_url(self):
        return self.get_redirect_url() or self.get_default_redirect_url()
