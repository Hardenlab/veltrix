"""View mixins shared by every app.

# MARK index: Access, Back link, Form pages
"""

from django.contrib.auth.mixins import AccessMixin
from django.shortcuts import redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme, urlencode
from django_otp import user_has_device

# MARK: Access


class VerifiedLoginRequiredMixin(AccessMixin):
    """Requires a logged-in user who also passed the TOTP second factor in this session.

    Anonymous users go to the login page; logged-in but unverified users too (it asks them the code), or to the
    authenticator setup page if they have no confirmed device yet. Both keep `next`.
    """

    def dispatch(self, request, *args, **kwargs):
        user = request.user
        if not user.is_authenticated:
            return self.handle_no_permission()
        if not user.is_verified():
            target = "accounts:login" if user_has_device(user) else "accounts:otp-setup"
            return redirect(f"{reverse(target)}?{urlencode({'next': request.get_full_path()})}")
        return super().dispatch(request, *args, **kwargs)


# MARK: Back link


class BackLinkMixin:
    """For detail views: adds `back_url` to the context — the `next` GET parameter when it is a same-site URL
    (the list page the user came from, with its filters), otherwise the URL named by `back_fallback_url_name`.
    """

    back_fallback_url_name: str

    def get_back_url(self) -> str:
        next_url = self.request.GET.get("next")
        if next_url and url_has_allowed_host_and_scheme(
            next_url, allowed_hosts={self.request.get_host()}, require_https=self.request.is_secure()
        ):
            return next_url
        return reverse(self.back_fallback_url_name)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["back_url"] = self.get_back_url()
        return context


# MARK: Form pages


class FormPageMixin(BackLinkMixin):
    """For the pages rendered by form_page.html: page title, breadcrumb section and optional notice in the
    context, "Annulla" going back to `back_url`, and `success_message` %-formatted with `object`.
    """

    section_title = ""
    page_title = ""
    success_message = ""

    def get_page_title(self) -> str:
        return self.page_title

    def get_form_notice(self) -> str:
        """A warning shown above the form; empty for none."""
        return ""

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["page_title"] = self.get_page_title()
        context["section_title"] = self.section_title
        context["form_notice"] = self.get_form_notice()
        return context
