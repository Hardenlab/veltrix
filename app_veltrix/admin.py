"""Django admin of app_veltrix: for emergencies only, the web app pages are the normal way in."""

from django.contrib import admin

from app_veltrix.models import Decision, Finding, HostRequest, MonitorEvent, Notification, Scan, Vulnerability


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = ["started_at", "kind", "baseline", "notified", "finished_at"]
    list_filter = ["kind", "notified"]


@admin.register(Vulnerability)
class VulnerabilityAdmin(admin.ModelAdmin):
    list_display = ["image", "cve", "first_seen", "last_seen", "reported_on", "resolved_on"]
    list_filter = ["image"]
    search_fields = ["image", "cve"]


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ["vulnerability", "scan", "severity", "kev", "status"]
    list_filter = ["status", "severity", "kev"]
    search_fields = ["vulnerability__image", "vulnerability__cve"]
    list_select_related = ["vulnerability", "scan"]
    raw_id_fields = ["scan", "vulnerability", "decision"]


@admin.register(Decision)
class DecisionAdmin(admin.ModelAdmin):
    list_display = ["pk", "image_pattern", "cve", "status", "decided_at", "expires_on", "decided_by", "revoked_at"]
    list_filter = ["status"]
    search_fields = ["image_pattern", "cve", "reason"]

    def has_delete_permission(self, request, obj=None):
        return False  # never deleted: revoked


@admin.register(Notification)
class NotificationAdmin(admin.ModelAdmin):
    list_display = ["created_at", "kind", "subject", "sent"]
    list_filter = ["kind", "sent"]


@admin.register(MonitorEvent)
class MonitorEventAdmin(admin.ModelAdmin):
    list_display = ["created_at", "kind", "message"]
    list_filter = ["kind"]


@admin.register(HostRequest)
class HostRequestAdmin(admin.ModelAdmin):
    list_display = ["created_at", "kind", "status", "finished_at"]
    list_filter = ["kind", "status"]
