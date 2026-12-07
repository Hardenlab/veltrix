"""The client's IP address for a request that reached Django through Caddy."""

from django.http import HttpRequest

#: Set by our Caddy on every proxied request (docker/caddy/Caddyfile) to the address of the connecting client;
#: nothing reaches Django except through Caddy, so the header can't be forged from outside.
REAL_IP_HEADER = "X-Real-IP"


def get_client_ip(request: HttpRequest) -> str:
    """The address login lockouts are counted against (settings.AXES_CLIENT_IP_CALLABLE)."""
    return request.headers.get(REAL_IP_HEADER) or request.META.get("REMOTE_ADDR", "")
