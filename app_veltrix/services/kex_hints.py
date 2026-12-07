"""What to do about a key exchange measure that isn't post-quantum: shown under the rule on the Services page, under
the SSH line of a guest, and in one short line in the report.

Most fixes are outside the app (an image, a guest's SSH server, the collector's settings on the host): a hint says
what is going on, the ways out, and gives the command or configuration to copy, filled in with the real port, guest
and address.

# MARK index: Hints, TLS, SSH, Collector
"""

import shlex
from dataclasses import dataclass, field

from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from app_veltrix.schemas import (
    KEX_CLASSIC,
    KEX_NEEDS_NAME,
    KEX_NO_TLS,
    KEX_POST_QUANTUM,
    KEX_UNREACHABLE,
    Container,
    KeyExchange,
)

COLLECTOR_CONFIG = "/etc/veltrix/collector.toml"
RUN_COLLECTOR = "sudo systemctl start veltrix-collector.service"

# MARK: Hints


@dataclass
class Hint:
    title: str
    text: str
    steps: list[str] = field(default_factory=list)
    #: A command or configuration to copy, with the line that introduces it and the one that follows it.
    code: str = ""
    code_label: str = ""
    after: str = ""
    #: False: it only explains (nothing to fix).
    fix: bool = True
    #: One line for the report.
    short: str = ""


# MARK: TLS


def _check_command(m: KeyExchange) -> str:
    target = f"[{m.address}]:{m.port}" if ":" in m.address else f"{m.address}:{m.port}"
    name = f" -servername {shlex.quote(m.server_name)}" if m.server_name else ""
    return f'openssl s_client -connect {target}{name} </dev/null 2>&1 | grep -E "Negotiated|Temp Key"'


def _classic(m: KeyExchange) -> Hint:
    return Hint(
        title=_("port %(port)s agrees on %(group)s only") % {"port": m.port, "group": m.detail},
        text=_(
            "The TLS library inside the image decides which keys it can agree on, and this one knows no ML-KEM. "
            "Libraries that do: OpenSSL 3.5 or later, Go 1.24 or later, BoringSSL, recent rustls."
        ),
        steps=[
            _(
                "Update the image to a version built on such a library: often a newer base is enough (Debian 13, "
                "Alpine 3.22 and later ship OpenSSL 3.5)."
            ),
            _(
                "Or stop publishing this port and reach the service through a reverse proxy that already speaks it, "
                "such as Caddy 2.10 or later."
            ),
            _("Or, if you accept it for now, add an exception to this rule with the reason and an end date."),
        ],
        code=_check_command(m),
        code_label=_("After the change, check it from the host (it should say X25519MLKEM768):"),
        short=_("update the image to one with a post-quantum TLS library, or publish it through a proxy that is"),
    )


def _needs_name(m: KeyExchange) -> Hint:
    return Hint(
        title=_("port %(port)s answers only to a site name") % {"port": m.port},
        text=_(
            "Like any reverse proxy with several sites, it chooses the site by the name the client asks for, and "
            "without a name it refuses. Tell the collector which name to ask for: on the host, in %(file)s:"
        )
        % {"file": COLLECTOR_CONFIG},
        code=f'[key_exchange]\nserver_names = {{ "{m.guest}:{m.port}" = "site.example.org" }}',
        after=_(
            "Put one of its sites in place of the example. The next round measures it (in 5 minutes at most); "
            "to measure it now: %(command)s"
        )
        % {"command": RUN_COLLECTOR},
        short=_("give its site name in %(file)s [key_exchange] server_names") % {"file": COLLECTOR_CONFIG},
    )


def _unreachable(ports: list[int]) -> Hint:
    names = ", ".join(str(p) for p in ports)
    return Hint(
        title=ngettext(
            "port %(ports)s is not reachable from the host",
            "ports %(ports)s are not reachable from the host",
            len(ports),
        )
        % {"ports": names},
        text=_(
            "The host gets no answer: a firewall in the guest lets only some addresses in, or the port is bound to "
            "the guest's own loopback. It isn't judged, and it is fine as long as it is on purpose. If the internet "
            "reaches this service through a reverse proxy, what clients see is the proxy's published port, which is "
            "measured on its own container."
        ),
        fix=False,
    )


def _error(m: KeyExchange) -> Hint:
    if "OpenSSL 3.5" in m.detail:
        return Hint(
            title=_("the host can't measure TLS"),
            text=_(
                "Measuring needs OpenSSL 3.5 or later on the host, the first version that offers ML-KEM. Debian 13 "
                "and Proxmox VE 9 ship it: upgrade the host to measure."
            ),
            code="openssl version",
            code_label=_("Which version the host has:"),
            short=_("the host needs OpenSSL 3.5 or later to measure"),
        )
    return Hint(
        title=_("port %(port)s couldn't be measured") % {"port": m.port},
        text=_("The measure failed: %(error)s") % {"error": m.detail},
        code=_check_command(m),
        code_label=_("Try it by hand from the host:"),
        short=_("the measure failed: try it by hand from the host"),
    )


def tls_hints(c: Container) -> list[Hint]:
    """A hint for every published port of the container that isn't post-quantum (or for not being measured)."""
    published = any(p.protocol == "tcp" and p.host_port for p in c.ports)
    if published and not c.key_exchange and c.state == "running":
        return [not_measured()]
    hints, unreachable = [], []
    for m in sorted(c.key_exchange, key=lambda m: m.port):
        if m.result in (KEX_POST_QUANTUM, KEX_NO_TLS):
            continue
        if m.result == KEX_UNREACHABLE:
            unreachable.append(m.port)
            continue
        hints.append({KEX_CLASSIC: _classic, KEX_NEEDS_NAME: _needs_name}.get(m.result, _error)(m))
    if unreachable:
        hints.append(_unreachable(unreachable))  # one panel for all of them: same reason, same answer
    return hints


# MARK: SSH


def ssh_hint(m: KeyExchange | None) -> Hint | None:
    if m is None or m.result != KEX_CLASSIC:
        return None
    return Hint(
        title=_("SSH offers classic methods only"),
        text=_(
            "OpenSSH 9.0 or later offers sntrup761x25519 by default, and 9.9 or later also mlkem768x25519. Update "
            "the guest's system; if its OpenSSH is recent but configured otherwise, put them first in "
            "/etc/ssh/sshd_config:"
        ),
        code="KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
        after=_(
            "Then: sshd -t && systemctl reload ssh (leave a session open while you try). Clients need a recent "
            "OpenSSH too: an older one keeps agreeing on classic keys."
        ),
        short=_("update OpenSSH on the guest (9.0 or later) or set KexAlgorithms in sshd_config"),
    )


# MARK: Collector


def not_measured() -> Hint:
    return Hint(
        title=_("not measured"),
        text=_(
            "The collector on the host measures key exchange from version 0.2.0, once a day, unless its "
            "[key_exchange] is turned off in %(file)s. Update it from a copy of Veltrix on the host, with the same "
            "options as the first time:"
        )
        % {"file": COLLECTOR_CONFIG},
        code=f"sudo ./collector/install.sh\n{RUN_COLLECTOR}",
        short=_("update the collector on the host"),
    )
