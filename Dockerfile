# syntax=docker/dockerfile:1.7
# One image for every service: web, Celery worker and beat (only the command changes, see docker/entrypoint.sh).
#
# The build FAILS when a security check finds a problem, so a deploy stops before touching the containers:
#   assets  npm audit on the frontend libraries (package-lock.json)
#   audit   pip-audit on the locked Python dependencies, Bandit and Ruff on the code
#   scan    Syft SBOM of the whole runtime filesystem (Debian packages, venv, npm lockfile, binaries) checked by
#           Grype: high/critical vulnerabilities that already have a fix stop the build
# Every check stage writes a marker that a later stage copies, so BuildKit can never skip it. There is a single
# target (`app`, the last stage), used by development too: no image skips the checks. See readmes/security.md.

ARG PYTHON_IMAGE=python:3.14-slim-trixie
ARG NODE_IMAGE=node:24-trixie-slim
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.12.13
ARG SYFT_IMAGE=anchore/syft:v1.57.2
ARG GO_IMAGE=golang:1.27-alpine
# Grype is built here from the release source with a current Go and current golang.org/x modules: the official
# image is rebuilt only with Grype's releases, so between them it keeps the Go standard library and the modules of
# its build, with their vulnerabilities (Grype runs in the worker). GRYPE_COMMIT is the commit the tag points to.
ARG GRYPE_VERSION=0.122.1
ARG GRYPE_COMMIT=8f3ddeddc4a4ed6314248aaf0a7c510f98db8882

FROM ${UV_IMAGE} AS uv
FROM ${SYFT_IMAGE} AS syft

FROM ${GO_IMAGE} AS grype
ARG GRYPE_VERSION
ARG GRYPE_COMMIT
RUN apk add --no-cache git \
 && git clone --quiet --branch "v${GRYPE_VERSION}" --depth 1 https://github.com/anchore/grype /src \
 && [ "$(git -C /src rev-parse HEAD)" = "${GRYPE_COMMIT}" ] \
 || { echo "tag v${GRYPE_VERSION} is not commit ${GRYPE_COMMIT}" >&2; exit 1; }
WORKDIR /src
RUN go get golang.org/x/net@latest golang.org/x/crypto@latest && go mod tidy \
 && CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.version=${GRYPE_VERSION} -X main.gitCommit=${GRYPE_COMMIT}" -o /grype ./cmd/grype \
 && /grype version | grep -qE "^Version: +${GRYPE_VERSION}$" \
 || { echo "the build is not Grype ${GRYPE_VERSION}" >&2; exit 1; }

# ── 1. Frontend libraries: audit and dist files (throwaway stage) ───────────────────────────────────────
FROM ${NODE_IMAGE} AS assets
WORKDIR /src
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --no-fund
# Any known vulnerability, of any level, stops the build.
RUN npm audit --audit-level=low
RUN mkdir -p /assets/htmx /assets/bootstrap \
 && cp node_modules/htmx.org/dist/htmx.min.js node_modules/htmx.org/LICENSE /assets/htmx/ \
 && cp node_modules/bootstrap/dist/css/bootstrap.min.css node_modules/bootstrap/dist/js/bootstrap.bundle.min.js \
       node_modules/bootstrap/LICENSE /assets/bootstrap/ \
 && echo "npm audit clean" > /assets/.audit-ok

# ── 2. Python base with only the runtime system packages ────────────────────────────────────────────────
FROM ${PYTHON_IMAGE} AS python-base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH
# APT_REFRESH (today's date, passed by the deploy script) invalidates this layer's cache once a day, so Debian's
# security fixes reach the image (also for the base image's own packages, e.g. libc6) instead of being reused
# from the first build. The base image's pip goes away: uv installs into the venv, and pip's vendored copies
# (urllib3, certifi...) only age and get flagged.
ARG APT_REFRESH=
RUN echo "system packages refreshed on ${APT_REFRESH:-build}" \
 && apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends libpq5 \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/python3.14/site-packages/pip /usr/local/lib/python3.14/site-packages/pip-*.dist-info \
      /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.14

# ── 3. Python dependencies in a venv, copied into the final image ───────────────────────────────────────
# Exactly the versions and hashes of uv.lock, without the dev group: --frozen fails if the lock doesn't match.
# psycopg's C module is compiled here against Debian's libpq (libpq5 above), instead of psycopg-binary's wheel,
# which bundles its own libpq, OpenSSL, Kerberos and LDAP libraries that no vulnerability data covers: Debian's
# packages are updated by Debian and checked against its advisories.
FROM python-base AS deps
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libc6-dev libpq-dev \
 && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy
WORKDIR /build
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev

# ── 4. Python checks (throwaway stage, blocking) ────────────────────────────────────────────────────────
# pip-audit on the image's dependencies (from the lock, with hashes), Bandit and Ruff on the code. The tools come
# from the lock's dev group, in a separate venv that never reaches the image.
FROM python-base AS audit
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/audit-venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --only-group dev
COPY . .
RUN uv export --frozen --no-dev --no-emit-project --format requirements-txt > /tmp/requirements-locked.txt \
 && /opt/audit-venv/bin/pip-audit -r /tmp/requirements-locked.txt --require-hashes --disable-pip \
      --progress-spinner off \
 && /opt/audit-venv/bin/bandit -c pyproject.toml -q -r . \
 && /opt/audit-venv/bin/ruff check . \
 && echo "pip-audit, bandit and ruff clean" > /audit-ok

# ── 5. Translations: the .po catalogues compiled (GNU gettext stays in this throwaway stage) ────────────────
FROM python-base AS messages
RUN apt-get update \
 && apt-get install -y --no-install-recommends gettext \
 && rm -rf /var/lib/apt/lists/*
COPY locale /locale
RUN for po in /locale/*/LC_MESSAGES/django.po; do msgfmt --check -o "${po%.po}.mo" "$po"; done

# ── 6. Image contents ────────────────────────────────────────────────────────────────────────────────────
FROM python-base AS runtime
ARG APP_UID=1001
ARG APP_GID=1001
RUN groupadd -g "${APP_GID}" app \
 && useradd -u "${APP_UID}" -g app -M -d /nonexistent -s /usr/sbin/nologin app
WORKDIR /app
# These two copies make the check stages mandatory: without them BuildKit would skip `audit` and `assets`.
COPY --from=audit /audit-ok /usr/local/share/veltrix/audit-ok
COPY --from=assets /assets /opt/assets
COPY --from=deps /opt/venv /opt/venv
# The worker runs Grype on the SBOMs made by the host (nightly vulnerability check).
COPY --from=grype /grype /usr/local/bin/grype
# Code owned by root: the app user can't rewrite it.
COPY . .
COPY --from=messages /locale /app/locale
ENV ASSETS_DIR=/opt/assets
# collectstatic reads no secret: the settings only need values to exist, here dummies used by this command alone.
RUN SECRET_KEY=collectstatic-build-only DATABASE_URL=sqlite:////tmp/none.db \
    CELERY_BROKER_URL=memory:// CELERY_RESULT_BACKEND=cache+memory:// \
    python manage.py collectstatic --noinput >/dev/null \
 && python -m compileall -q -j 0 /app >/dev/null \
 && mkdir -p /app/staticfiles /data/grype && chown -R app:app /app/staticfiles /data/grype
USER app
EXPOSE 8000
ENTRYPOINT ["/app/docker/entrypoint.sh"]
CMD ["web"]

# ── 7. SBOM and scan of the whole image (throwaway stage, blocking) ─────────────────────────────────────
# Syft lists every component (Debian packages, Python venv, npm lockfile, the grype binary) in a CycloneDX SBOM;
# Grype stops the build on high/critical vulnerabilities that already have a fixed version. Those without a fix
# (frequent in Debian packages) don't block: there is nothing to update, they stay visible in the output and the
# nightly check of the running system reports them. Reasoned exceptions, tied to the exact package version:
# docker/grype.yaml.
FROM debian:trixie-slim AS scan
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=runtime / /rootfs
COPY docker/grype.yaml /grype.yaml
ENV GRYPE_DB_CACHE_DIR=/root/.cache/grype
RUN syft scan dir:/rootfs --quiet --source-name veltrix --output cyclonedx-json=/sbom.cdx.json
RUN --mount=type=cache,target=/root/.cache/grype \
    grype sbom:/sbom.cdx.json --config /grype.yaml --only-fixed --fail-on high --output table

# ── 8. Final image (default target): the contents plus the SBOM ─────────────────────────────────────────
# Depends on `scan`, so the scan can't be skipped; the SBOM stays in the image (what ran, and when).
FROM runtime AS app
COPY --from=scan /sbom.cdx.json /usr/local/share/veltrix/sbom.cdx.json
