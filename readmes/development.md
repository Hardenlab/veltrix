# Development

Everything runs in Docker Compose with the same image as production (the build runs every security check).

```bash
cp .env.example .env && chmod 600 .env     # then set SECRET_KEY and the passwords
docker compose build                        # fails if a security check finds something
docker compose up -d
docker compose exec web python manage.py createsuperuser
```

The site is at <https://localhost:8443> (certificate of Caddy's local CA: accept it in the browser, or trust
Caddy's root certificate). At the first login the app asks to configure the authenticator (QR code).

`.env` sets `COMPOSE_FILE=compose.yaml:compose.dev.yaml`: the code is bind-mounted and gunicorn reloads it.

## Inventory data

The worker reads the collector's inventory from `dev-data/inventory` and Grype's results from `dev-data/grype`
(gitignored: real data never goes into the repository). Copy them from a host running the collector:

```bash
mkdir -p dev-data/inventory dev-data/grype
ssh root@<host> 'tar cz -C /var/lib/veltrix/inventory .' | tar xz -C dev-data/inventory
```

The SBOMs come with the inventory (`sboms/`), so `run_check` can run Grype locally; `--no-grype` analyses the
results of the last run instead.

## Commands

```bash
W="docker compose exec worker python manage.py"
$W run_check --no-grype --dry-run --html /tmp/r.html   # analysis + report, writes and sends nothing
$W run_check [--no-grype] [--no-email]                  # a real check (console email in dev)
$W to_decide [image]                                    # what still needs a decision
$W decide --image acme/web --cve CVE-1,CVE-2 --status accepted --reason "..." [--expires 2027-01-31] [--tag 1.0] --by claude
$W decide --image acme/web --all --status to_fix --reason "..."   # every CVE already seen, KEVs excluded
$W revoke_decision 12 --by claude                       # stays in the history
$W export_decisions [--all] > decisions.csv            # CSV
$W import_decisions - < decisions.csv                   # all or nothing; decisions already present are skipped
$W move_decisions --from old/name --to new/name --by claude   # an image changed name
$W generate_secrets_key                                 # for SECRETS_KEY in .env
$W rotate_secrets                                       # after putting a new key first in SECRETS_KEY
$W check_versions --dry-run                             # new versions in the registries, writes nothing
$W check_versions [--no-email]                          # a real version round
```

## Translations

Texts are written in English and marked for translation; `locale/it/LC_MESSAGES/django.po` is the Italian
catalogue. After changing texts:

```bash
scripts/messages.sh            # makemessages + compile, in a throw-away container with GNU gettext
# fill the new empty msgstr in locale/it/LC_MESSAGES/django.po, then
scripts/messages.sh compile
```

The `.mo` files are not committed: the image build compiles them (stage `messages`).

## Tests and checks

```bash
docker compose exec web python manage.py test
scripts/check.sh            # the build's Python and npm checks, locally (uv + npm)
```

Tests run with the default settings whatever `.env` says (`core.test_runner`: e.g. `NOTIFICATIONS_ENABLED=False`
on a trial installation doesn't change them).

The CI (`.github/workflows/ci.yml`, every push, pull request and weekly) runs `scripts/check.sh` without the
private-word list, then builds the image with every gate and runs the tests inside it, with a throw-away `.env`
from `scripts/ci-env.sh` and the volumes prepared by `deploy/volumes.sh`. The image is not published.

## Dependencies

- Python: `uv add <pkg>` (`--group dev` for tools), then pin the entry in `pyproject.toml` as `~=<locked version>`.
  Update one with `uv lock --upgrade-package <pkg>`.
- Frontend: exact versions in `package.json`, `npm install --ignore-scripts` to refresh `package-lock.json`.
