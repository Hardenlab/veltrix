#!/bin/sh
# Dispatches container startup by role: web, celery-worker, celery-beat. Anything else runs "$@" directly
# (e.g. one-off manage.py commands).
set -e

export SERVICE_ROLE="$1"

case "$1" in
  web)
    python manage.py migrate --noinput
    python manage.py collectstatic --noinput >/dev/null
    # DJANGO_RELOAD=1 in development only (compose.dev.yaml): restart workers when code changes.
    if [ "${DJANGO_RELOAD:-0}" = "1" ]; then set -- --reload; else set --; fi
    exec gunicorn config.wsgi:application \
      --workers "${GUNICORN_WORKERS:-2}" \
      --bind 0.0.0.0:8000 \
      --access-logfile - \
      "$@"
    ;;
  celery-worker)
    exec celery -A config worker -l info --concurrency="${CELERY_CONCURRENCY:-1}"
    ;;
  celery-beat)
    # The schedule files are also the beat health check (compose.yaml): beat rewrites them every few minutes.
    exec celery -A config beat -l info --schedule /tmp/celerybeat-schedule
    ;;
  *)
    exec "$@"
    ;;
esac
