"""HTTP views for the core app, and the base views every app builds on.

# MARK index: Views, List pages
"""

from typing import ClassVar

from django.http import JsonResponse
from django_filters.views import FilterView
from django_tables2 import SingleTableMixin

from core.mixins import VerifiedLoginRequiredMixin

# MARK: Views


def health(request):
    """Liveness check endpoint; intentionally unauthenticated for container probes."""
    return JsonResponse({"status": "ok"})


# MARK: List pages


class FilteredTableView(VerifiedLoginRequiredMixin, SingleTableMixin, FilterView):
    """List page: a django-filter search form (`filterset_class`) over a sortable, paginated django-tables2
    table (`table_class`), rendered by list_page.html. See readmes/list_pages.md.
    """

    template_name = "list_page.html"
    table_pagination: ClassVar[dict[str, int]] = {"per_page": 50}
    page_title = ""

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["page_title"] = self.page_title
        return context
