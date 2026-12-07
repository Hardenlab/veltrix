"""Notification archive. The HTML of an email is shown in a sandboxed iframe, served with its own policy."""

from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from django.utils.csp import CSP
from django.utils.decorators import method_decorator
from django.utils.translation import gettext_lazy as _
from django.views import View
from django.views.decorators.clickjacking import xframe_options_sameorigin
from django.views.decorators.csp import csp_override
from django.views.generic import DetailView

from app_veltrix.filters import NotificationFilter
from app_veltrix.models import Notification
from app_veltrix.tables import NotificationTable
from core.mixins import BackLinkMixin, VerifiedLoginRequiredMixin
from core.views import FilteredTableView

#: Sandbox flags of the iframe, repeated in the policy: links open in a new tab, nothing else runs.
SANDBOX = ["allow-popups", "allow-popups-to-escape-sandbox"]
#: The email's own HTML: inline styles only (as mail clients need), no scripts, no loads, framed by us only.
EMAIL_POLICY = {
    "default-src": [CSP.NONE],
    "style-src": [CSP.UNSAFE_INLINE],
    "img-src": ["data:"],
    "base-uri": [CSP.NONE],
    "form-action": [CSP.NONE],
    "frame-ancestors": [CSP.SELF],
    "sandbox": SANDBOX,
}


class NotificationListView(FilteredTableView):
    queryset = Notification.objects.all()
    filterset_class = NotificationFilter
    table_class = NotificationTable
    page_title = _("Notifications")


class NotificationDetailView(VerifiedLoginRequiredMixin, BackLinkMixin, DetailView):
    model = Notification
    template_name = "veltrix/notification_detail.html"
    context_object_name = "notification"
    back_fallback_url_name = "veltrix:notifications"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["sandbox"] = " ".join(SANDBOX)
        context["deliveries"] = self.object.deliveries.order_by("id")
        return context


@method_decorator(xframe_options_sameorigin, name="dispatch")
@method_decorator(csp_override(EMAIL_POLICY), name="dispatch")
class NotificationHtmlView(VerifiedLoginRequiredMixin, View):
    """The stored HTML as it was sent; links open outside the frame."""

    def get(self, request, pk):
        notification = get_object_or_404(Notification, pk=pk)
        html = notification.html.replace("<body", '<base target="_blank"><body', 1)
        return HttpResponse(html, content_type="text/html; charset=utf-8")
