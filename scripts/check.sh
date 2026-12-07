#!/bin/sh
# The Python and npm checks of the Docker build, run locally before committing (the build also runs Grype), plus:
#   ShellCheck     the shell scripts (setup.sh and the collector's installer run on many systems)
#   gitleaks       no secret in the history nor in the uncommitted changes (test fixtures: `# gitleaks:allow`)
#   private words  no word of a list kept OUTSIDE the repository (names, addresses, domains of one installation)
#                  in the tracked and new files: VELTRIX_FORBIDDEN_WORDS, default ~/.config/veltrix/forbidden-words,
#                  one fixed string per line, case-insensitive. Skipped, with a notice, when the list is missing.
set -eu
cd "$(dirname "$0")/.."
GITLEAKS_IMAGE=ghcr.io/gitleaks/gitleaks:v8.30.1
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
uv export --frozen --no-dev --no-emit-project --format requirements-txt > "$tmp"
uv run pip-audit -r "$tmp" --require-hashes --disable-pip --progress-spinner off
uv run bandit -c pyproject.toml -q -r .
uv run ruff check .
uvx --quiet --with jsonschema python -I -m unittest discover -s collector/tests -t collector
npm audit --audit-level=low
# The shell scripts: the installer runs on many systems, POSIX sh only.
git ls-files -z '*.sh' collector/vm/veltrix-export | xargs -0 uvx --quiet --from shellcheck-py shellcheck

docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS_IMAGE" git /repo --no-banner --redact --log-level warn
docker run --rm -v "$PWD:/repo:ro" "$GITLEAKS_IMAGE" git /repo --pre-commit --no-banner --redact --log-level warn

words="${VELTRIX_FORBIDDEN_WORDS:-$HOME/.config/veltrix/forbidden-words}"
if [ -r "$words" ]; then
  if git ls-files -z --cached --others --exclude-standard | xargs -0 grep -I -n -i -F -f "$words" --; then
    echo "private words found (list: $words)" >&2
    exit 1
  fi
else
  echo "notice: no private word list at $words, check skipped"
fi
echo "checks clean"
