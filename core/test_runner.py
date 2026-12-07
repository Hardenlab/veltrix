"""Test runner: the tests don't depend on the .env of the machine running them."""

from django.conf import settings
from django.test.runner import DiscoverRunner


class TestRunner(DiscoverRunner):
    def setup_test_environment(self, **kwargs):
        super().setup_test_environment(**kwargs)
        # A trial installation archives without sending (NOTIFICATIONS_ENABLED=False): the tests expect the
        # default and turn it off themselves where they test it.
        settings.NOTIFICATIONS_ENABLED = True
