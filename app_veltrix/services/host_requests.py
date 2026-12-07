"""Requests to the host over its Unix socket (`veltrix-requests.socket` of the collector, systemd socket activation).

The app never gets access to the host or to Docker. The host listens on a socket mounted into the worker only,
reads one word, runs it only if it is in its own closed list, and answers on the same connection:
    -> "sbom\\n"
    <- "ok <details>" or "error <details>" (last line), then closes
Every request is recorded in HostRequest. Protocol: docs/inventory-format.md.
"""

import logging
import socket

from django.conf import settings
from django.utils import timezone
from django.utils.translation import gettext as _

from app_veltrix.enums import HostRequestKind, HostRequestStatus
from app_veltrix.models import HostRequest

logger = logging.getLogger(__name__)

MAX_ANSWER = 64 * 1024


def ask_host(kind: HostRequestKind, *, user=None) -> HostRequest:
    """Sends one request and waits for the host's answer (up to settings.HOST_REQUEST_TIMEOUT seconds)."""
    request = HostRequest.objects.create(
        kind=kind, status=HostRequestStatus.RUNNING, requested_by=user, started_at=timezone.now()
    )
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(settings.HOST_REQUEST_TIMEOUT)
            conn.connect(str(settings.HOST_SOCKET))
            conn.sendall(f"{kind.value}\n".encode())
            answer = b""
            while len(answer) < MAX_ANSWER and (chunk := conn.recv(4096)):
                answer += chunk
        lines = answer.decode(errors="replace").strip().splitlines()
        last = lines[-1] if lines else ""
        ok = last.startswith("ok")
        result = "\n".join(lines) or _("no answer from the host")
    except TimeoutError:
        ok, result = (
            False,
            _("no answer from the host within %(seconds)s seconds") % {"seconds": settings.HOST_REQUEST_TIMEOUT},
        )
    except OSError as exc:  # socket missing (host service off), refused (another request running)...
        ok, result = False, _("host not reachable: %(error)s") % {"error": exc}
    request.status = HostRequestStatus.DONE if ok else HostRequestStatus.FAILED
    request.finished_at, request.result = timezone.now(), result[:4000]
    request.save(update_fields=["status", "finished_at", "result"])
    logger.info("host request %s (%s): %s", request.pk, kind, request.status)
    return request
