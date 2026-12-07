"""
Django base settings for config project.

Common settings shared by dev.py and prod.py. Every value that changes
between environments (or contains secrets) is read from the environment
via django-environ, populated from a `.env` file (see .env.example).

# MARK index: Core, Security, Apps, Database, Authentication, Locale, Static, UI, Celery, Email, Veltrix, Logging
"""

import sys
from pathlib import Path

import environ
from django.utils.csp import CSP

# MARK: Core

BASE_DIR = Path(__file__).resolve().parent.parent.parent

env = environ.Env()
environ.Env.read_env(BASE_DIR / ".env")

SECRET_KEY = env("SECRET_KEY")
DEBUG = env.bool("DEBUG", default=False)
ALLOWED_HOSTS = env.list("ALLOWED_HOSTS", default=[])
# The container health check calls http://127.0.0.1:8000/health/ from inside the web container.
if ALLOWED_HOSTS and "127.0.0.1" not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append("127.0.0.1")
# Origins (scheme + host[:port]) trusted for POST requests, checked against the Origin header.
CSRF_TRUSTED_ORIGINS = env.list("CSRF_TRUSTED_ORIGINS", default=[])

RUNNING_TESTS = "test" in sys.argv

# MARK: Security

# Never redirected to HTTPS: the container health check calls it over plain HTTP inside the Docker network.
SECURE_REDIRECT_EXEMPT = [r"^health/$"]

# Content Security Policy (Django's native middleware): same-origin files only, no inline code except
# <script nonce="{{ csp_nonce }}">, no framing. See readmes/security.md.
CONTENT_SECURITY_POLICY = {
    "default-src": [CSP.SELF],
    "script-src": [CSP.SELF, CSP.NONCE],
    "style-src": [CSP.SELF],
    # data: for the inline SVG favicon and Bootstrap's SVG background icons.
    "img-src": [CSP.SELF, "data:"],
    "font-src": [CSP.SELF],
    "connect-src": [CSP.SELF],
    "object-src": [CSP.NONE],
    "base-uri": [CSP.SELF],
    "form-action": [CSP.SELF],
    "frame-ancestors": [CSP.NONE],
}
if env.bool("CSP_REPORT_ONLY", default=False):
    SECURE_CSP_REPORT_ONLY = CONTENT_SECURITY_POLICY
else:
    SECURE_CSP = CONTENT_SECURITY_POLICY

SESSION_COOKIE_AGE = env.int("SESSION_HOURS", default=12) * 3600

# MARK: Apps

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django_otp",
    "django_otp.plugins.otp_totp",
    "crispy_forms",
    "crispy_bootstrap5",
    "django_filters",
    "django_tables2",
    "django_htmx",
    "axes",
    "core",
    "accounts",
    "app_veltrix",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "core.site_locale.SiteLocaleMiddleware",
    # Sets request.user.is_verified(): True once the second factor was checked in this session.
    "django_otp.middleware.OTPMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    # Sets request.htmx, so a view can answer an htmx request with a fragment.
    "django_htmx.middleware.HtmxMiddleware",
    # Last, so a locked-out login is answered after everything else ran.
    "axes.middleware.AxesMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.template.context_processors.csp",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "core.context_processors.site",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"

# MARK: Database

DATABASES = {"default": env.db("DATABASE_URL")}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# MARK: Authentication
# Login-only app (no registration, no password reset), with a mandatory TOTP second factor — see accounts/.

LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "home"
LOGOUT_REDIRECT_URL = "accounts:login"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Login lockout (django-axes): failed logins counted per client IP; after AXES_FAILURE_LIMIT the IP is refused
# for AXES_COOLOFF_TIME hours. Off during tests (client.login() has no request); tests/test_auth.py turns it on.
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
]
AXES_ENABLED = not RUNNING_TESTS
AXES_FAILURE_LIMIT = env.int("LOGIN_FAILURE_LIMIT", default=5)
AXES_COOLOFF_TIME = env.float("LOGIN_COOLOFF_HOURS", default=1)
AXES_LOCKOUT_PARAMETERS = ["ip_address"]
AXES_RESET_ON_SUCCESS = True
AXES_LOCKOUT_TEMPLATE = "accounts/lockout.html"
AXES_CLIENT_IP_CALLABLE = "core.client_ip.get_client_ip"


def _otp_issuer(device) -> str:
    """Issuer shown by the authenticator app next to the account: the site's name (its configuration)."""
    from app_veltrix.models import SiteConfig  # settings load before the apps

    return SiteConfig.load().title


OTP_TOTP_ISSUER = _otp_issuer

# MARK: Locale

# Texts are written in English and translated (locale/); the site's language and time zone are chosen in the
# General settings (SiteConfig) and activated for pages, tasks and commands (core.site_locale).
LANGUAGE_CODE = "en"
LANGUAGES = [("en", "English"), ("it", "Italiano")]
LOCALE_PATHS = [BASE_DIR / "locale"]
FORMAT_MODULE_PATH = ["core.formats"]
# Storage and comparisons in UTC.
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# MARK: Static
# Served by Caddy from the shared staticfiles volume (no whitenoise).

STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
# Frontend libraries (htmx, Bootstrap) come from npm (package.json): the Docker build copies their dist files to
# ASSETS_DIR, outside /app so the dev bind mount of the code doesn't hide them. Served under static/vendor/.
ASSETS_DIR = Path(env("ASSETS_DIR", default=str(BASE_DIR / "build" / "assets")))
STATICFILES_DIRS = [BASE_DIR / "static", ("vendor", ASSETS_DIR)]

# MARK: UI

CRISPY_ALLOWED_TEMPLATE_PACKS = "bootstrap5"
CRISPY_TEMPLATE_PACK = "bootstrap5"
DJANGO_TABLES2_TEMPLATE = "django_tables2/bootstrap5-responsive.html"
DJANGO_TABLES2_TABLE_ATTRS = {"class": "table table-hover align-middle"}

# MARK: Celery

CELERY_BROKER_URL = env("CELERY_BROKER_URL")
CELERY_RESULT_BACKEND = env("CELERY_RESULT_BACKEND")
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_TIMEZONE = TIME_ZONE

# MARK: Notifications
# Where they go is an Apprise configuration set in the app: Configuration -> Notifications.

#: Key(s) encrypting stored secrets (the notification targets: services.secret_box); comma-separated to rotate.
SECRETS_KEY = env("SECRETS_KEY", default="")
#: The app's address, for the links in notifications (same variable Caddy serves).
SITE_ADDRESS = env("SITE_ADDRESS", default="")
#: False during a trial run next to another system: notifications are archived but not sent.
NOTIFICATIONS_ENABLED = env.bool("NOTIFICATIONS_ENABLED", default=True)
#: Tests run with the defaults above, whatever the .env of the machine says.
TEST_RUNNER = "core.test_runner.TestRunner"

# MARK: Veltrix

#: The collector's inventory, mounted read-only (inventory.json, sboms/: docs/inventory-format.md).
INVENTORY_DIR = Path(env("INVENTORY_DIR", default="/inventory"))
#: Grype's database, results and temporary files (worker volume).
GRYPE_DIR = Path(env("GRYPE_DIR", default="/data/grype"))
GRYPE_BIN = env("GRYPE_BIN", default="/usr/local/bin/grype")
#: The host's request socket (systemd socket activation on the host), mounted into the worker only.
HOST_SOCKET = Path(env("HOST_SOCKET", default="/run/veltrix-requests/requests.sock"))
#: How long to wait for the host's answer (new SBOMs of big images take minutes).
HOST_REQUEST_TIMEOUT = env.int("HOST_REQUEST_TIMEOUT", default=2400)

# MARK: Logging
# Console only: Docker collects stdout/stderr. The role tag tells web, worker and
# beat apart in `docker compose logs`.

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"service_role": {"()": "config.logging_utils.ServiceRoleFilter"}},
    "formatters": {
        "standard": {"format": "%(asctime)s %(levelname)s [%(service_role)s] %(name)s: %(message)s"},
    },
    "handlers": {
        "console": {"class": "logging.StreamHandler", "filters": ["service_role"], "formatter": "standard"},
    },
    "root": {"handlers": ["console"], "level": env("LOG_LEVEL", default="INFO")},
}
