"""Badges of the web pages (Bootstrap classes, no inline styles: the pages run under a strict CSP).

The same functions render the django-tables2 columns, so a status looks the same everywhere.
"""

from django import template
from django.utils import timezone
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from app_veltrix.enums import ExposureLevel, FindingStatus, Severity
from app_veltrix.services.compliance import RULES_BY_KEY
from app_veltrix.services.compliance import kex_text as _kex_text

register = template.Library()

SEVERITY_CLASSES = {
    Severity.CRITICAL: "text-bg-danger",
    Severity.HIGH: "text-bg-warning",
    Severity.MEDIUM: "text-bg-info",
}
LEVEL_CLASSES = {ExposureLevel.INTERNET: "text-bg-danger", ExposureLevel.INDIRECT: "text-bg-warning"}
STATUS_CLASSES = {
    FindingStatus.NEW: "text-bg-danger",
    FindingStatus.TO_DECIDE: "text-bg-warning",
    FindingStatus.TO_FIX: "text-bg-primary",
    FindingStatus.ACCEPTED: "text-bg-success",
    FindingStatus.NOT_AFFECTED: "text-bg-secondary",
}


GUEST_KINDS = {
    "host": _("host"),
    "vm": _("virtual machine"),
    "system-container": _("system container"),
}


@register.filter
def guest_kind(value: str) -> str:
    """What a guest is, in words (the inventory's `kind`)."""
    return str(GUEST_KINDS.get(value, value))


def _badge(label: str, css: str):
    return format_html('<span class="badge {}">{}</span>', css, label)


@register.simple_tag
def severity_badge(value):
    severity = Severity(value)
    return _badge(severity.label, SEVERITY_CLASSES.get(severity, "text-bg-secondary"))


@register.simple_tag
def level_badge(value):
    level = ExposureLevel(value)
    return _badge(level.label, LEVEL_CLASSES.get(level, "text-bg-secondary"))


@register.simple_tag
def status_badge(value):
    status = FindingStatus(value)
    return _badge(status.label, STATUS_CLASSES[status])


@register.simple_tag
def kev_badge():
    return _badge("KEV", "text-bg-danger")


@register.filter
def percent(value):
    return f"{value * 100:.0f}%" if value and value >= 0.01 else "-"


@register.filter
def rule_title(key: str) -> str:
    """A compliance rule's title, from its key (the key itself for one no longer known)."""
    rule = RULES_BY_KEY.get(key)
    return rule.title if rule else key


@register.filter
def expired(exception) -> bool:
    """A ComplianceException past its end date (still listed until revoked)."""
    return not exception.in_force(timezone.localdate())


@register.filter
def kex_text(measure) -> str:
    """A key exchange measure (schemas.KeyExchange) in words."""
    return _kex_text(measure)
