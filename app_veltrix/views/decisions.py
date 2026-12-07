"""Decisions: list, taking one (by hand or for a selection), live preview, revoking, CSV.

# MARK index: List, Taking, Revoking, Export
"""

from django.contrib import messages
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.utils.translation import ngettext
from django.views import View
from django.views.generic import FormView, TemplateView

from app_veltrix.filters import DecisionFilter
from app_veltrix.forms import DecisionForm, RevokeForm
from app_veltrix.forms.decisions import TARGET_SEPARATOR, split_cves
from app_veltrix.models import Decision, Finding
from app_veltrix.services import decisions as rules
from app_veltrix.tables import DecisionTable
from core.mixins import FormPageMixin, VerifiedLoginRequiredMixin
from core.views import FilteredTableView

# MARK: List


class DecisionListView(FilteredTableView):
    template_name = "veltrix/decision_list.html"
    queryset = Decision.objects.all()
    filterset_class = DecisionFilter
    table_class = DecisionTable
    page_title = _("Decisions")


# MARK: Taking


class DecisionCreateView(VerifiedLoginRequiredMixin, FormPageMixin, FormView):
    """`?finding=<id>&finding=...` decides a selection of the list; `?image=&cve=` prefills the manual form."""

    form_class = DecisionForm
    template_name = "veltrix/decision_form.html"
    section_title = _("Decisions")
    page_title = _("New decision")
    back_fallback_url_name = "veltrix:decisions"

    def get_targets(self) -> list[tuple[str, str]]:
        if self.request.method == "POST":
            return [tuple(t.split(TARGET_SEPARATOR, 1)) for t in self.request.POST.getlist("targets")]
        ids = [i for i in self.request.GET.getlist("finding") if i.isdigit()]
        findings = Finding.objects.filter(pk__in=ids).select_related("vulnerability")
        return sorted({(f.vulnerability.image, f.vulnerability.cve) for f in findings})

    def get(self, request, *args, **kwargs):
        if "finding" in request.GET and not self.get_targets():
            messages.warning(request, _("Select at least one vulnerability from the list."))
            return redirect(self.get_back_url())
        return super().get(request, *args, **kwargs)

    def get_form(self, form_class=None):
        form = super().get_form(form_class)
        if not form.is_bulk:
            # htmx: the preview below the form follows what is typed (without JS it shows after submitting).
            for name in ("image_pattern", "cves"):
                form.fields[name].widget.attrs.update(
                    {
                        "hx-get": reverse("veltrix:decision-preview"),
                        "hx-trigger": "input changed delay:400ms",
                        "hx-target": "#decision-preview",
                        "hx-include": "closest form",
                    }
                )
        return form

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["targets"] = self.get_targets()
        return kwargs

    def get_initial(self):
        return {"image_pattern": self.request.GET.get("image", ""), "cves": self.request.GET.get("cve", "")}

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        form = context["form"]
        if form.is_bulk:
            pairs = set(self.get_targets())
            scan = rules.latest_scan()
            covered = [
                f
                for f in (scan.findings.select_related("vulnerability") if scan else [])
                if (f.vulnerability.image, f.vulnerability.cve) in pairs
            ]
            context.update(preview=covered, preview_pairs=sorted(pairs))
        else:
            data = form.data if form.is_bound else form.initial
            context["preview"] = rules.covered_findings(
                image_pattern=data.get("image_pattern", ""), cves=split_cves(data.get("cves", ""))
            )
        return context

    def form_valid(self, form):
        data = form.cleaned_data
        common = {
            "status": data["status"],
            "reason": data["reason"],
            "expires_on": data["expires_on"],
            "version": data["version"],
            "decided_by": self.request.user.get_username(),
            "user": self.request.user,
        }
        try:
            if form.is_bulk:
                created = rules.decide_targets(targets=data["target_pairs"], **common)
            else:
                created = rules.decide(image_pattern=data["image_pattern"], cves=data["cve_list"], **common)
        except rules.DecisionError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        count = len(created)
        messages.success(
            self.request, ngettext("%(n)s decision recorded.", "%(n)s decisions recorded.", count) % {"n": count}
        )
        return redirect(self.get_back_url())


class DecisionPreviewView(VerifiedLoginRequiredMixin, TemplateView):
    """htmx fragment of the decision form: what the decision being written would cover."""

    template_name = "veltrix/_decision_preview.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["preview"] = rules.covered_findings(
            image_pattern=self.request.GET.get("image_pattern", ""),
            cves=split_cves(self.request.GET.get("cves", "")),
        )
        return context


# MARK: Revoking


class DecisionRevokeView(VerifiedLoginRequiredMixin, FormPageMixin, FormView):
    form_class = RevokeForm
    template_name = "veltrix/decision_revoke.html"
    section_title = _("Decisions")
    page_title = _("Revoke decision")
    back_fallback_url_name = "veltrix:decisions"

    def dispatch(self, request, *args, **kwargs):
        self.decision = get_object_or_404(Decision, pk=kwargs["pk"])
        return super().dispatch(request, *args, **kwargs)

    def get(self, request, *args, **kwargs):
        if self.decision.revoked_at:
            messages.info(request, _("This decision is already revoked."))
            return redirect(self.get_back_url())
        return super().get(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["decision"] = self.decision
        return context

    def form_valid(self, form):
        if rules.revoke(ids=[self.decision.pk], revoked_by=self.request.user.get_username()):
            messages.success(
                self.request,
                _("Decision #%(pk)s revoked: the vulnerabilities are back to decide.") % {"pk": self.decision.pk},
            )
        return redirect(self.get_back_url())


# MARK: Export


class DecisionCsvView(VerifiedLoginRequiredMixin, View):
    """Download of the decisions (`?all=1`: revoked included)."""

    def get(self, request):
        response = HttpResponse(
            rules.export_csv(include_revoked=request.GET.get("all") == "1"), content_type="text/csv; charset=utf-8"
        )
        stamp = timezone.localdate().isoformat()
        response["Content-Disposition"] = f'attachment; filename="decisions-{stamp}.csv"'
        return response
