"""URLs of app_veltrix (namespace `veltrix`)."""

from django.urls import path
from django.views.generic import RedirectView

from app_veltrix import views

app_name = "veltrix"

urlpatterns = [
    path("vulnerabilities/", views.FindingListView.as_view(), name="vulnerabilities"),
    path("vulnerabilities/<int:pk>/", views.VulnerabilityDetailView.as_view(), name="vulnerability"),
    path("vulnerabilities/unidentified/", views.UnidentifiedView.as_view(), name="unidentified"),
    path("decisions/", views.DecisionListView.as_view(), name="decisions"),
    path("decisions/new/", views.DecisionCreateView.as_view(), name="decision-create"),
    path("decisions/preview/", views.DecisionPreviewView.as_view(), name="decision-preview"),
    path("decisions/<int:pk>/revoke/", views.DecisionRevokeView.as_view(), name="decision-revoke"),
    path("decisions/csv/", views.DecisionCsvView.as_view(), name="decision-csv"),
    path("checks/", views.ScanListView.as_view(), name="scans"),
    path("checks/run/", views.RunCheckView.as_view(), name="scan-run"),
    path("checks/<int:pk>/", views.ScanDetailView.as_view(), name="scan"),
    path("notifications/", views.NotificationListView.as_view(), name="notifications"),
    path("notifications/<int:pk>/", views.NotificationDetailView.as_view(), name="notification"),
    path("notifications/<int:pk>/html/", views.NotificationHtmlView.as_view(), name="notification-html"),
    path("monitoring/", views.MonitorEventListView.as_view(), name="monitoring"),
    path("versions/", views.ImageUpdateListView.as_view(), name="versions"),
    path("versions/check/", views.RunVersionCheckView.as_view(), name="versions-run"),
    path("configuration/", views.SiteConfigView.as_view(), name="config"),
    path("configuration/general/<slug:block>/", views.SiteBlockView.as_view(), name="config-block"),
    path("configuration/services/", views.ServicesView.as_view(), name="services"),
    path("configuration/services/guest/<str:guest>/", views.ServiceGuestView.as_view(), name="service-guest"),
    path("configuration/exposure/<int:pk>/revoke/", views.ExposureRevokeView.as_view(), name="exposure-revoke"),
    # the pages Services took the place of: links in older emails and bookmarks
    path("configuration/exposure/", RedirectView.as_view(pattern_name="veltrix:services", query_string=True)),
    path("configuration/exceptions/", RedirectView.as_view(url="/configuration/services/?filter=exceptions")),
    path("configuration/rules/", views.RulesView.as_view(), name="rules"),
    path("configuration/rules/<slug:key>/", views.RuleView.as_view(), name="rule"),
    path("configuration/images/", views.ImagesView.as_view(), name="images"),
    path("configuration/images/save/", views.ImageView.as_view(), name="image"),
    path("configuration/notifications/", views.NotificationTargetsView.as_view(), name="notification-targets"),
    path(
        "configuration/notifications/new/",
        views.NotificationTargetFormView.as_view(),
        name="notification-target-create",
    ),
    path(
        "configuration/notifications/<int:pk>/",
        views.NotificationTargetFormView.as_view(),
        name="notification-target-edit",
    ),
    path(
        "configuration/notifications/<int:pk>/delete/",
        views.NotificationTargetDeleteView.as_view(),
        name="notification-target-delete",
    ),
    path("configuration/notifications/<int:pk>/test/", views.NotificationTestView.as_view(), name="notification-test"),
    path("configuration/history/", views.ConfigHistoryView.as_view(), name="config-history"),
    path("configuration/export/", views.ConfigExportView.as_view(), name="config-export"),
    path("configuration/import/", views.ConfigImportView.as_view(), name="config-import"),
]
