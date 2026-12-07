"""What a provider gives: its guests, a way to run a command in one, a way to take an image out of one."""

import ipaddress
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import BinaryIO

from veltrix_collector.util import run

Runner = Callable[..., str]

#: Interfaces whose addresses say nothing about how a guest is reached: container bridges and virtual pairs.
SKIP_INTERFACES = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "podman", "cali", "vxlan")


@dataclass
class Guest:
    id: str
    name: str
    kind: str  # host, vm, system-container
    state: str  # running, stopped, paused, unknown
    autostart: bool | None = None
    addresses: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    #: Whether the collector looks inside (runs the container runtime's commands there).
    enter: bool = False


class Provider:
    name = ""

    def __init__(self, runner: Runner = run):
        self.run = runner
        #: Problems of this round that are not about one guest.
        self.errors: list[str] = []

    def guests(self) -> list[Guest]:
        raise NotImplementedError

    def exec(self, guest: Guest, cmd: Sequence[str], timeout: float = 60) -> str:
        """Runs `cmd` inside the guest and returns its output (CommandError when it fails)."""
        raise NotImplementedError

    def save_image(self, guest: Guest, image_id: str, out: BinaryIO, timeout: float) -> None:
        """Writes `docker save <image_id>` of the guest to `out`."""
        raise NotImplementedError


def useful_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_unspecified)


def addresses_from_ip_json(text: str) -> list[str]:
    """Addresses from `ip -j addr`, without loopback, link-local and container bridges."""
    found = []
    for itf in json.loads(text or "[]"):
        if (itf.get("ifname") or "").startswith(SKIP_INTERFACES):
            continue
        for a in itf.get("addr_info", []):
            if useful_address(a.get("local", "")):
                found.append(a["local"])
    return found
