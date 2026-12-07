#!/usr/bin/env bash
# Updates locale/*/LC_MESSAGES/django.po from the code (makemessages) and compiles the .mo files, in a throw-away
# container of the app image with GNU gettext added (the image itself doesn't ship it). Run from the repo root:
#   scripts/messages.sh            update the catalogues and compile them
#   scripts/messages.sh compile    only compile (the image build does the same in its own stage)
set -euo pipefail
cd "$(dirname "$0")/.."
image="${VELTRIX_IMAGE:-veltrix:local}"
# msgfmt on our catalogues only (compilemessages would also walk the locale folders of a local .venv).
# shellcheck disable=SC2016 # expanded by the shell that runs it
compile='for po in locale/*/LC_MESSAGES/django.po; do msgfmt --check -o "${po%.po}.mo" "$po"; done'
steps="python manage.py makemessages --locale it --no-obsolete --add-location file --ignore 'node_modules/*' --ignore 'staticfiles/*' --ignore 'collector/*' --ignore 'static/*' && $compile"
[[ "${1:-}" == compile ]] && steps="$compile"
docker run --rm --user root -v "$PWD:/src" -w /src --env-file .env \
    --entrypoint sh "$image" -c "apt-get -qq update >/dev/null && apt-get -qq install -y --no-install-recommends gettext >/dev/null && $steps && chown -R $(id -u):$(id -g) locale"
