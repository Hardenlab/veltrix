"""Changes noticed by the 5-minute monitoring."""

from django.utils.translation import gettext_lazy as _

from app_veltrix.filters import MonitorEventFilter
from app_veltrix.models import MonitorEvent
from app_veltrix.tables import MonitorEventTable
from core.views import FilteredTableView


class MonitorEventListView(FilteredTableView):
    queryset = MonitorEvent.objects.select_related("notification")
    filterset_class = MonitorEventFilter
    table_class = MonitorEventTable
    page_title = _("Monitoring")
