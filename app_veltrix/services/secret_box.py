"""Secrets stored in the database (the notification targets), encrypted with the key of .env (SECRETS_KEY).

Fernet (AES-128-CBC + HMAC-SHA256, from the `cryptography` library). SECRETS_KEY may list several keys separated
by commas: the first encrypts, all decrypt; `manage.py rotate_secrets` re-encrypts with the first, after which
the old keys can go.
A database copy without .env reveals no secret.
"""

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.utils.translation import gettext as _


class SecretError(RuntimeError):
    """No key, a wrong key, or a secret saved with a key no longer in SECRETS_KEY."""


def _box() -> MultiFernet:
    keys = [k.strip() for k in settings.SECRETS_KEY.split(",") if k.strip()]
    if not keys:
        raise SecretError(_("SECRETS_KEY missing in .env: generate it with `python manage.py generate_secrets_key`"))
    try:
        return MultiFernet([Fernet(k) for k in keys])
    except ValueError as exc:
        raise SecretError(_("invalid SECRETS_KEY: %(error)s") % {"error": exc}) from exc


def encrypt(value: str) -> str:
    return _box().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _box().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise SecretError(_("secret unreadable with SECRETS_KEY: has the key changed? Enter it again")) from exc


def new_key() -> str:
    return Fernet.generate_key().decode()


def rotate(token: str) -> str:
    """The same secret encrypted with the first key of SECRETS_KEY."""
    try:
        return _box().rotate(token.encode()).decode()
    except InvalidToken as exc:
        raise SecretError(_("secret unreadable with SECRETS_KEY")) from exc
