"""Root URL configuration for the config project."""

from django.contrib import admin
from django.urls import include, path
from django_otp.admin import OTPAdminSite

from app_veltrix.views import DashboardView
from core.views import health

# The admin requires a verified second factor, like every other page.
admin.site.__class__ = OTPAdminSite

urlpatterns = [
    path("admin/", admin.site.urls),
    path("health/", health, name="health"),
    path("accounts/", include("accounts.urls")),
    path("", include("app_veltrix.urls")),
    path("", DashboardView.as_view(), name="home"),
]
