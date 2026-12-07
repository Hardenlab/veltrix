"""The site's language and time zone (SiteConfig.language, SiteConfig.time_zone) for pages, tasks and commands.

Django stores and compares in UTC (settings.TIME_ZONE); only how times are shown and the hour of the nightly
check depend on the zone. Texts are written in English and translated (locale/); the site's language is one for
everybody, chosen in the General settings.
"""

from django.core.management.base import BaseCommand
from django.utils import timezone, translation


def activate_site_locale() -> None:
    from app_veltrix.models import SiteConfig  # models aren't ready when this module loads

    config = SiteConfig.load()
    timezone.activate(config.zone)
    translation.activate(config.language)


def deactivate_site_locale() -> None:
    timezone.deactivate()
    translation.deactivate()


class SiteLocaleMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        activate_site_locale()
        request.LANGUAGE_CODE = translation.get_language()
        try:
            return self.get_response(request)
        finally:
            deactivate_site_locale()


class SiteCommand(BaseCommand):
    """A management command speaking the site's language, with dates in its time zone."""

    def execute(self, *args, **options):
        activate_site_locale()
        try:
            return super().execute(*args, **options)
        finally:
            deactivate_site_locale()
