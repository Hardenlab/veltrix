"""Provider "host": the machine itself is the only guest (Docker installed directly on it)."""

import socket
from collections.abc import Sequence
from typing import BinaryIO

from veltrix_collector.providers.base import Guest, Provider, addresses_from_ip_json
from veltrix_collector.util import CommandError


class HostProvider(Provider):
    name = "host"

    def guests(self) -> list[Guest]:
        try:
            addresses = addresses_from_ip_json(self.run(["ip", "-j", "addr", "show"], timeout=10))
        except (CommandError, ValueError) as exc:
            self.errors.append(f"host addresses: {exc}")
            addresses = []
        return [
            Guest(
                id="host",
                name=socket.gethostname(),
                kind="host",
                state="running",
                addresses=addresses,
                enter=True,
            )
        ]

    def exec(self, guest: Guest, cmd: Sequence[str], timeout: float = 60) -> str:
        return self.run(cmd, timeout=timeout)

    def save_image(self, guest: Guest, image_id: str, out: BinaryIO, timeout: float) -> None:
        self.run(["docker", "save", image_id], timeout=timeout, stdout=out)
