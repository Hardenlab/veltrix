"""Inline-styled badges for the HTML emails (mail clients ignore most CSS outside `style=`)."""

from django import template
from django.utils.html import format_html

from app_veltrix.enums import ExposureLevel, Severity
from app_veltrix.models import SiteConfig

register = template.Library()

NEUTRAL = ("#374151", "#f3f4f6")
SEVERITY_COLORS = {
    Severity.CRITICAL: ("#991b1b", "#fee2e2"),
    Severity.HIGH: ("#9a3412", "#ffedd5"),
    Severity.MEDIUM: ("#854d0e", "#fef9c3"),
}
LEVEL_COLORS = {ExposureLevel.INTERNET: ("#991b1b", "#fee2e2"), ExposureLevel.INDIRECT: ("#9a3412", "#ffedd5")}


@register.simple_tag
def site_config() -> SiteConfig:
    """The site's configuration (name, schedule...) for the texts of the emails."""
    return SiteConfig.load()


@register.simple_tag
def badge(text, color, background):
    return format_html(
        '<span style="display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;font-weight:600;'
        'color:{};background:{};white-space:nowrap">{}</span>',
        color,
        background,
        text,
    )


@register.simple_tag
def severity_badge(severity):
    severity = Severity(severity)
    label = severity.label.upper() if severity.rank <= 1 else severity.label.lower()
    return badge(label, *SEVERITY_COLORS.get(severity, NEUTRAL))


@register.simple_tag
def level_badge(level):
    level = ExposureLevel(level)
    return badge(
        level.label.lower() if level != ExposureLevel.INTERNET else "internet", *LEVEL_COLORS.get(level, NEUTRAL)
    )


@register.filter
def percent(value):
    return f"{value * 100:.0f}%" if value >= 0.01 else "-"


#: Monitoring tones: (text, background, accent).
TONES = {
    "ok": ("#166534", "#f0fdf4", "#16a34a"),
    "info": ("#1e40af", "#eff6ff", "#3b82f6"),
    "warn": ("#854d0e", "#fefce8", "#eab308"),
    "bad": ("#991b1b", "#fef2f2", "#dc2626"),
    "neutral": ("#374151", "#f3f4f6", "#9ca3af"),
}
TONE_ICONS = {"ok": "\u2714", "info": "\u2139", "warn": "\u26a0", "bad": "\u2716"}


@register.simple_tag
def tone_box(tone):
    """Opens the colored summary box of a monitoring email (closed by a plain </div>)."""
    color, background, accent = TONES.get(tone, TONES["info"])
    return format_html(
        '<div style="background:{};border:1px solid {};border-left:5px solid {};color:{};padding:12px 14px;'
        'border-radius:6px">',
        background,
        accent,
        accent,
        color,
    )


@register.simple_tag
def tone_icon(tone):
    return TONE_ICONS.get(tone, "")


@register.simple_tag
def tone_color(tone):
    return TONES.get(tone, TONES["info"])[2]


@register.simple_tag
def state_badge(text, tone):
    color, background, _ = TONES.get(tone, TONES["neutral"])
    return badge(text, color, background)
