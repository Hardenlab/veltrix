# Veltrix — agent instructions

## What this project is

A self-hosted vulnerability and compliance monitor for the Docker containers of
one host and its guests (a plain Docker host, or Proxmox CTs and VMs). Two
parts:

- the **collector** (`collector/`, stdlib-only Python, runs on the host as
  root): measures guests and containers, makes the SBOMs of the images in use
  with an isolated Syft, writes them as files (`docs/inventory-format.md`,
  `schema/`) and serves a Unix socket with a closed list of requests;
- the **app** (the Django project at the repo root): reads those files from a
  read-only mount, adds what the user declares in its Configuration pages
  (exposure, rules, exceptions, schedule, labels, notifications), checks the
  SBOMs with Grype, manages decisions on the vulnerabilities, watches for state
  changes and new image versions, and notifies through Apprise.

**The app never gets access to the host or to Docker.** It only reads the
collector's files and asks the host for work through the socket, which runs
only the requests of its own closed list (`services/host_requests.py`).
Measured facts come from the collector; everything else is declared in the app,
with a cautious default (an undeclared container counts as exposed to the
internet) and a history of every change.

## Stack

Django served by gunicorn (WSGI), Celery + Celery beat (one tick every minute,
`services/schedule.py` decides what is due from the configured schedule),
PostgreSQL as the only database, Redis as Celery broker/result backend, Caddy
in front for HTTPS (`tls internal`, meant for a private network) and static
files. Login with django-axes lockout and a mandatory TOTP second factor
(django-otp). Everything runs via `uv` (never pip) and Docker Compose.
Frontend: Bootstrap 5 with an Adminator-style dark/light theme
(`static/css/adminator.css`), htmx for server-rendered fragments; both come
from npm (`package.json`) and are copied by the Docker build, never from a
CDN. Forms render through django-crispy-forms (bootstrap5 pack).

## Languages and time zone

Every user-facing text is written in English and marked for translation
(`gettext`/`gettext_lazy` in Python, `{% translate %}`/`{% blocktranslate %}`
in templates); `locale/it/` holds the complete Italian translation. The
language and the time zone are site settings (`SiteConfig`), activated for
every request, Celery task and management command (`core/site_locale.py`;
commands subclass `SiteCommand`). The database stays in UTC. Dates in text
built in Python go through `core/dates.py`, in templates through the format
names (`date:"SHORT_DATE_FORMAT"`), never a hard-coded `d/m/Y`. After changing
texts run `scripts/messages.sh`, fill the new empty `msgstr` in
`locale/it/LC_MESSAGES/django.po`, run it again; `tests/test_i18n.py` fails
while any entry is untranslated. Management command output is English only.

## Security gate in the build

`docker compose build` fails if any check finds a problem: npm audit,
pip-audit, Bandit, Ruff, and Grype on the Syft SBOM of the whole image
(high/critical with a fix). See `readmes/security.md`. Fix findings by
upgrading (`uv lock --upgrade-package <name>`, `npm update`) or by changing the
code; a Bandit finding that is a false positive gets `# nosec Bxxx # reason`
on its line, never a per-rule or per-folder exclusion. Run
`scripts/check.sh` before committing.

## Repo conventions

- The repo root **is** the Django project: `manage.py`, `config/`, `core/`,
  `accounts/` and `app_veltrix/` live directly in root. The collector lives in
  `collector/` with its own tests (`collector/tests/`, run by
  `scripts/check.sh`), the inventory format in `schema/` and `docs/`. The whole domain lives
  in one app, `app_veltrix`, split internally into packages by domain
  (`models/`, `views/`, `forms/`, `filters/`, `tables/`, `services/`).
- Documentation for users (install, collector, inventory format) lives in
  `docs/`; documentation for developers in `readmes/`, one file per topic,
  indexed in `readmes/INDEX.md`, ideas for later in `readmes/roadmap.md`.
- `CLAUDE.md` is a symlink to this file (`AGENTS.md`): edit this one.
- Dependencies: `uv add <pkg>` (`--group dev` for tools), then rewrite the
  entry in `pyproject.toml` as `~=<locked version>`; frontend libraries are
  pinned to exact versions in `package.json`.

## Imports

Always at the top of the file, never lazy inside a function. Lazy imports are
only acceptable to break a circular import, and only after confirming the
cycle actually exists by running `tests/test_imports.py`.

## Documentation

Every file has a module-level docstring; non-trivial functions/classes have
one too; comments fill in only what the code itself doesn't make obvious.
Always in English. Docstrings and comments describe the code's **current**
state only — never what it used to do or what it replaced. Anything that
needs more room (design rationale, trade-offs) goes in `readmes/`.

## Code section markers (MARK)

For files with more than one distinguishable logical section, mark each
section with a `# MARK: <Name>` comment and keep a one-line index of them at
the top of the file, e.g. `# MARK index: Views, Helpers`. Skip this for short,
single-responsibility files.

## Django views and data structures

- Prefer class-based views. Every page requires a logged-in user who passed
  the second factor: use `core.mixins.VerifiedLoginRequiredMixin` (already in
  `core.views.FilteredTableView`), never plain `LoginRequiredMixin`.
- List pages use django-filter + django-tables2 through
  `core.views.FilteredTableView`; detail pages use
  `core.mixins.BackLinkMixin`.
- Use Django Forms (or ModelForms) for every user input.
- For structured data that isn't a model or a form (Grype results, the
  inventory, values passed between functions) use `enum.Enum` and Pydantic
  models (`app_veltrix/schemas.py`, `app_veltrix/enums.py`), not plain dicts.
- Project-specific mixins live in `core/mixins.py`.
- Domain rules live in `app_veltrix/services/`, one module per domain, as
  functions with keyword-only arguments (`@transaction.atomic` when they
  write) — never in a view, form or task. Celery tasks (`app_veltrix/tasks.py`)
  only call services.

## Frontend and security

The server owns data, validation and markup; htmx only swaps server-rendered
fragments; our own JS only for purely visual state; every interaction also
works without JavaScript.

A strict Content Security Policy is enforced (see `readmes/security.md`): no
inline `<script>` without `nonce="{{ csp_nonce }}"`, no `on*=` handlers or
`javascript:` URLs, no `style=` attributes or `<style>` blocks — page JS is a
static file in `{% block extra_js %}`, styles live in `static/css/`. No
`hx-on:*`, `js:` values or `[…]` trigger filters (htmx eval is off), no
`<script>` in htmx fragments. Never `|safe`/`mark_safe` on content that comes
from outside (CVE descriptions, image names, inventory, notification errors). `tests/test_security.py`
renders every page type to enforce this; add new page types to it.

## Logging

Always `logger = logging.getLogger(__name__)` at module level, never `print()`
in application code (management commands write their output through
`self.stdout`). Logs go to the console only (Docker collects them).

## Tests

Tests live only in the top-level `tests/` package, named `tests/test_<area>.py`.
Run them with `docker compose exec web python manage.py test` after changing
anything that could cause a regression, and for every new feature. A failing
test is always investigated before moving on.
