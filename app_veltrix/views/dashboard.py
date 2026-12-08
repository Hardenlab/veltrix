"""Landing page: where things stand after the latest check."""

from django.db.models import Count
from django.views.generic import TemplateView

from app_veltrix.enums import OPEN_STATUSES, FindingStatus
from app_veltrix.models import MonitorEvent, Notification, UnidentifiedFile
from app_veltrix.services.decisions import latest_scan
from app_veltrix.services.setup import setup_steps
from core.mixins import VerifiedLoginRequiredMixin

#: Rows of the open-KEV card.
KEV_ROWS = 10
EVENT_ROWS = 5


class DashboardView(VerifiedLoginRequiredMixin, TemplateView):
    template_name = "veltrix/dashboard.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        scan = latest_scan()
        counts = {}
        open_kevs = []
        if scan is not None:
            counts = dict(scan.findings.values_list("status").annotate(n=Count("pk")).order_by())
            open_kevs = (
                scan.findings.filter(status__in=OPEN_STATUSES, kev=True)
                .select_related("vulnerability")
                .order_by("exposure_level", "vulnerability__image", "vulnerability__cve")[:KEV_ROWS]
            )
        context.update(
            scan=scan,
            tiles=[(status, counts.get(status, 0)) for status in FindingStatus],
            open_kevs=open_kevs,
            open_kev_total=scan.findings.filter(status__in=OPEN_STATUSES, kev=True).count() if scan else 0,
            events=MonitorEvent.objects.all()[:EVENT_ROWS],
            last_notification=Notification.objects.first(),
            setup=setup_steps(),
            unidentified_total=UnidentifiedFile.objects.count(),
        )
        return context
