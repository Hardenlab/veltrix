"""Production settings: overlays base.py, DEBUG off, trusts Caddy's proxy header and turns on the
HTTPS-only protections (the site is only served over HTTPS by Caddy). See readmes/security.md.
"""

from .base import *
from .base import env

DEBUG = False

SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True  # except SECURE_REDIRECT_EXEMPT, see base.py
SECURE_HSTS_SECONDS = env.int("HSTS_SECONDS", default=3600)
