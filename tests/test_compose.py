"""Tests for the Compose files: what each service of the app can reach on the host."""

import re
from pathlib import Path

import yaml
from django.test import SimpleTestCase

ROOT = Path(__file__).resolve().parent.parent


def mounts(file: str, service: str) -> dict[str, str]:
    """Container path -> 'source[:mode]' of the service's volumes."""
    services = yaml.safe_load((ROOT / file).read_text())["services"]
    result = {}
    for volume in services[service].get("volumes", []):
        source, target, *mode = re.sub(r"\$\{[^}]*\}", "$VAR", volume).split(":")
        result[target] = ":".join([source, *mode])
    return result


class ComposeTests(SimpleTestCase):
    def test_web_and_worker_read_the_inventory_read_only(self):
        for file in ("compose.yaml", "compose.dev.yaml"):
            for service in ("web", "worker"):
                with self.subTest(file=file, service=service):
                    options = mounts(file, service)["/inventory"].split(":")[-1].split(",")
                    self.assertIn("ro", options)

    def test_only_the_worker_reaches_the_request_socket(self):
        for file in ("compose.yaml", "compose.dev.yaml"):
            with self.subTest(file=file):
                self.assertIn("/run/veltrix-requests", mounts(file, "worker"))
                self.assertNotIn("/run/veltrix-requests", mounts(file, "web"))
