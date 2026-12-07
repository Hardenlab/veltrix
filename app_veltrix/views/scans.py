"""Checks: list, one check, starting one by hand.

# MARK index: Read, Run
"""

from django.contrib import messages
from django.db.models import Count, Q
from django.urls import reverse_lazy
from django.utils.translation import gettext_lazy as _
from django.views.generic import DetailView, FormView

from app_veltrix.enums import OPEN_STATUSES, FindingStatus
from app_veltrix.filters import ScanFilter
from app_veltrix.forms import RunCheckForm
from app_veltrix.models import HostRequest, Scan
from app_veltrix.tables import ScanTable
from app_veltrix.tasks import manual_check_task
from core.mixins import BackLinkMixin, FormPageMixin, VerifiedLoginRequiredMixin
from core.views import FilteredTableView

# MARK: Read


class ScanListView(FilteredTableView):
    template_name = "veltrix/scan_list.html"
    queryset = Scan.objects.annotate(
        total=Count("findings"), open=Count("findings", filter=Q(findings__status__in=OPEN_STATUSES))
    )
    filterset_class = ScanFilter
    table_class = ScanTable
    page_title = _("Checks")


class ScanDetailView(VerifiedLoginRequiredMixin, BackLinkMixin, DetailView):
    model = Scan
    template_name = "veltrix/scan_detail.html"
    context_object_name = "scan"
    back_fallback_url_name = "veltrix:scans"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        counts = dict(self.object.findings.values_list("status").annotate(n=Count("pk")).order_by())
        context["tiles"] = [(status, counts.get(status, 0)) for status in FindingStatus]
        context["notifications"] = self.object.notifications.all()
        return context


# MARK: Run


class RunCheckView(VerifiedLoginRequiredMixin, FormPageMixin, FormView):
    """Starts a check now, optionally with new SBOMs from the host first."""

    form_class = RunCheckForm
    template_name = "veltrix/run_check.html"
    section_title = _("Checks")
    page_title = _("Run a check now")
    back_fallback_url_name = "veltrix:scans"
    success_url = reverse_lazy("veltrix:scans")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["host_requests"] = HostRequest.objects.all()[:5]
        return context

    def form_valid(self, form):
        data = form.cleaned_data
        manual_check_task.delay(
            rebuild_sboms=data["rebuild_sboms"],
            scan_images=data["scan_images"],
            send=data["send"],
            user_id=self.request.user.pk,
        )
        messages.info(
            self.request,
            _(
                "Check started: it shows up in this list when it's done (with Grype, a few minutes). If another "
                "check is already running, this one is dropped."
            ),
        )
        return super().form_valid(form)
