"""Smoke test for the /health/ endpoint."""

from django.test import TestCase


class HealthEndpointTests(TestCase):
    def test_health_returns_ok_without_login(self):
        response = self.client.get("/health/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
