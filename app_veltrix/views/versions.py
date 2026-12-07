"""New versions of the images in use: the list, and a round started by hand.

# MARK index: Read, Run
"""

from django.contrib import messages
from django.shortcuts import redirect
from django.utils.translation import gettext_lazy as _
from django.views import View

from app_veltrix.filters import ImageUpdateFilter
from app_veltrix.models import ImageUpdate, VersionCheck
from app_veltrix.tables import ImageUpdateTable
from app_veltrix.tasks import version_check_task
from core.mixins import VerifiedLoginRequiredMixin
from core.views import FilteredTableView

# MARK: Read


class ImageUpdateListView(FilteredTableView):
    template_name = "veltrix/version_list.html"
    queryset = ImageUpdate.objects.all()
    filterset_class = ImageUpdateFilter
    table_class = ImageUpdateTable
    page_title = _("Versions")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["last_check"] = VersionCheck.objects.first()
        return context


# MARK: Run


class RunVersionCheckView(VerifiedLoginRequiredMixin, View):
    """POST only: queues a round of the version check."""

    http_method_names = ["post"]

    def post(self, request):
        version_check_task.delay()
        messages.info(request, _("Version check started: the result shows up here in a few seconds."))
        return redirect("veltrix:versions")
