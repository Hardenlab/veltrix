# Security

## Build gate

`docker compose build` stops on any finding (see the stages in `Dockerfile`):

| Stage | Check | Fails on |
| --- | --- | --- |
| `assets` | `npm audit --audit-level=low` on `package-lock.json` | any known vulnerability |
| `audit` | `pip-audit` on the locked dependencies (with hashes), `bandit`, `ruff check` | any finding |
| `scan` | Syft SBOM of the whole runtime filesystem, checked by Grype | high/critical with a fix available |

Each check stage writes a marker that a later stage copies (`runtime` copies the markers of `audit` and
`assets`, `app` copies the SBOM of `scan`), so BuildKit can never skip a check. There is a single target, used by
development and production alike. The SBOM stays in the image at `/usr/local/share/veltrix/sbom.cdx.json`.

The system packages are refreshed once a day: `APT_REFRESH=$(date +%F)` invalidates the `apt-get upgrade` layer.

PostgreSQL, Redis and Caddy come from [Hardenlab/hardened-images](https://github.com/Hardenlab/hardened-images):
official images rebuilt with no high/critical vulnerability that has a fix, running as non-root (PostgreSQL without
`gosu`, Caddy compiled from source with patched Go dependencies), each with a signed build provenance. They are
pinned in `compose.yaml` by dated tag and digest (`tag@sha256:...`): the digest is written only after its provenance
is verified (`gh attestation verify`), so the server pulls exactly the verified content even if a tag were overwritten.
A new image is published there, then the tag and digest change here, in a commit.

Images that no container uses any more are left out of the analysis, so their vulnerabilities are resolved.

Exceptions:

- Grype: `docker/grype.yaml`, each tied to the exact package version, with its reason as a comment.
- Bandit: only `# nosec Bxxx # reason` on the line; never per-rule or per-folder exclusions.
- pip-audit and npm audit: none; fix by upgrading.

The running image is also checked every night by the system itself (the host's SBOM of every image in use).

## Login

Password (Django) with lockout per client IP (django-axes, `LOGIN_FAILURE_LIMIT` failures →
`LOGIN_COOLOFF_HOURS` hours), then a **mandatory TOTP second factor** (django-otp), asked on the same login page in
place of user and password and checked against the user's authenticator (each device throttles its own wrong
codes). Every page uses `core.mixins.VerifiedLoginRequiredMixin`, which sends a logged-in but unverified user back
to the login page; the admin uses `django_otp.admin.OTPAdminSite`.

At the first login the user configures the authenticator (QR code); a device can't be replaced from the site:
delete it from the admin or `manage.py shell`, then the next login asks to configure a new one.

The client IP comes from the `X-Real-IP` header that Caddy sets (`core/client_ip.py`).

## HTTPS

Caddy terminates HTTPS with `tls internal` (its own local CA, kept in the `caddy_data` volume) and is reachable
only from the LAN (firewall of the guest). `config/settings/prod.py` turns on secure cookies, the HTTPS redirect
and HSTS. `/health/` stays reachable over plain HTTP inside the Docker network for the container health check.

## Content Security Policy

Django's native CSP middleware (`config/settings/base.py`): same-origin files only, scripts only with the
per-request nonce, no inline styles, no framing. htmx runs with eval disabled (`htmx-config` in `base.html`).
`tests/test_security.py` renders every page type and fails on inline code.
