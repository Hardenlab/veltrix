"""Vulnerability list (the findings of one check) and the page of one vulnerability.

# MARK index: List, Detail
"""

from django.db.models import Case, IntegerField, Value, When
from django.shortcuts import get_object_or_404
from django.utils.translation import gettext_lazy as _
from django.views.generic import DetailView

from app_veltrix.enums import Severity
from app_veltrix.filters import FindingFilter
from app_veltrix.models import Decision, Finding, Scan, Vulnerability
from app_veltrix.services.decisions import latest_scan
from app_veltrix.tables import FindingTable
from core.mixins import BackLinkMixin, VerifiedLoginRequiredMixin
from core.views import FilteredTableView

# MARK: List


class FindingListView(FilteredTableView):
    """The latest check by default; `?scan=<id>` shows an older one."""

    template_name = "veltrix/finding_list.html"
    filterset_class = FindingFilter
    table_class = FindingTable
    page_title = _("Vulnerabilities")

    def get_scan(self) -> Scan | None:
        scan_id = self.request.GET.get("scan", "")
        if scan_id.isdigit():
            return get_object_or_404(Scan, pk=int(scan_id))
        return latest_scan()

    def get_queryset(self):
        self.scan = self.get_scan()
        findings = self.scan.findings.all() if self.scan else Finding.objects.none()
        severity_rank = Case(
            *[When(severity=s.value, then=Value(s.rank)) for s in Severity], output_field=IntegerField()
        )
        return findings.select_related("vulnerability").annotate(severity_rank=severity_rank)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["scan"] = self.scan
        context["scan_is_latest"] = self.scan is not None and self.scan == latest_scan()
        return context


# MARK: Detail


class VulnerabilityDetailView(VerifiedLoginRequiredMixin, BackLinkMixin, DetailView):
    """Everything about one CVE of one image: context of the latest finding, history, decisions."""

    model = Vulnerability
    template_name = "veltrix/vulnerability_detail.html"
    context_object_name = "vulnerability"
    back_fallback_url_name = "veltrix:vulnerabilities"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        vuln = self.object
        history = list(vuln.findings.select_related("scan", "decision").order_by("-scan__started_at"))
        latest = history[0] if history else None
        kev = latest.kev if latest else False
        candidates = [
            d
            for d in Decision.objects.order_by("-decided_at")
            if d.covers(image=vuln.image, cve=vuln.cve, kev=kev, first_seen=vuln.first_seen)
        ]
        context.update(
            finding=latest,
            record=latest.record if latest else None,
            history=history,
            decisions=candidates,
        )
        return context
