"""Native files nothing identifies, with the services that use them."""

from django.utils.translation import gettext_lazy as _
from django.views.generic import TemplateView

from app_veltrix.models import UnidentifiedFile
from app_veltrix.services.inventory import load_inventory
from app_veltrix.services.unidentified import by_service
from core.mixins import VerifiedLoginRequiredMixin


class UnidentifiedView(VerifiedLoginRequiredMixin, TemplateView):
    template_name = "veltrix/unidentified.html"
    page_title = _("Native files not identified")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        try:
            groups = by_service(inventory=load_inventory())
            inventory_error = None
        except Exception as exc:  # no inventory yet: the rows are still worth showing
            groups, inventory_error = [], str(exc)
        context.update(
            page_title=self.page_title,
            groups=groups,
            total=UnidentifiedFile.objects.count(),
            inventory_error=inventory_error,
        )
        return context
