"""Logging filter used by the LOGGING config in config/settings/base.py."""

import os


class ServiceRoleFilter:
    """Adds record.service_role from the SERVICE_ROLE env var (set by docker/entrypoint.sh)."""

    def filter(self, record):
        record.service_role = os.environ.get("SERVICE_ROLE", "-")
        return True
