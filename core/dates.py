"""Dates written in the site's language and time zone (core.formats), for text built in Python."""

from datetime import date, datetime

from django.utils import formats, timezone


def short_date(value: date | datetime) -> str:
    """e.g. 2026-12-06 in English, 06/12/2026 in Italian."""
    if isinstance(value, datetime) and timezone.is_aware(value):
        value = timezone.localtime(value)
    return formats.date_format(value, "SHORT_DATE_FORMAT")


def short_datetime(value: datetime) -> str:
    """e.g. 2026-12-06 05:00 in English, 06/12/2026 05:00 in Italian."""
    if timezone.is_aware(value):
        value = timezone.localtime(value)
    return formats.date_format(value, "SHORT_DATETIME_FORMAT")
