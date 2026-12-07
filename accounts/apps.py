"""App configuration for accounts: login, TOTP second factor and logout (no models of its own)."""

from django.apps import AppConfig


class AccountsConfig(AppConfig):
    name = "accounts"
