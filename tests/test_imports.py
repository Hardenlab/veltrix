"""Smoke test catching circular imports and other import-time failures across every first-party package."""

import importlib
import pkgutil
import unittest

# Add new first-party top-level packages here as they're created.
FIRST_PARTY_PACKAGES = ["config", "core", "accounts", "app_veltrix"]


class ImportAllModulesTests(unittest.TestCase):
    def test_all_first_party_modules_import_cleanly(self):
        for package_name in FIRST_PARTY_PACKAGES:
            package = importlib.import_module(package_name)
            for module_info in pkgutil.walk_packages(package.__path__, prefix=f"{package_name}."):
                with self.subTest(module=module_info.name):
                    importlib.import_module(module_info.name)
