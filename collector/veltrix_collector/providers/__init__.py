"""Guest providers: how the guests of a host are found, entered and how an image is taken out of them.

- host: no guests, the machine itself (Docker installed directly).
- proxmox: VMs and system containers of the local Proxmox VE node.
Later: libvirt, incus. A provider only has to implement Provider (base.py).
"""

from veltrix_collector.config import Config
from veltrix_collector.providers.base import Guest, Provider


def make(config: Config) -> Provider:
    if config.provider == "proxmox":
        from veltrix_collector.providers.proxmox import ProxmoxProvider

        return ProxmoxProvider(config.proxmox)
    from veltrix_collector.providers.host import HostProvider

    return HostProvider()


__all__ = ["Guest", "Provider", "make"]
