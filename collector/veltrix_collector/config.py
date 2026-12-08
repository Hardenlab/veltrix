"""The collector's own settings, in a TOML file on the host (default /etc/veltrix/collector.toml).

They stay on the host on purpose: which VMs to enter, with which key, where to write. The app can't change them.
"""

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PATH = Path("/etc/veltrix/collector.toml")
PROVIDERS = ("host", "proxmox")


class ConfigError(ValueError):
    pass


@dataclass
class ProxmoxConfig:
    #: VMs with this Proxmox tag are entered through the QEMU guest agent; others are listed only. System
    #: containers (LXC) are always entered when running.
    vm_tag: str = "veltrix"
    #: SSH to a VM, for `docker save` (the guest agent can't carry a whole image): a key whose public half the
    #: VM accepts only with the forced command of collector/vm/veltrix-export.
    vm_ssh_key: str = "/root/.ssh/veltrix-vm"
    vm_ssh_user: str = "veltrix"
    #: guest id -> address, when the VM's first address isn't the one to use.
    vm_ssh_hosts: dict[str, str] = field(default_factory=dict)


@dataclass
class SbomConfig:
    memory_max: str = "4G"
    timeout_minutes: int = 30


@dataclass
class KeyExchangeConfig:
    #: Measure whether TLS and SSH agree on their keys with a post-quantum hybrid (veltrix_collector.key_exchange).
    enabled: bool = True
    #: A measure is repeated after this long (or as soon as the endpoint changes).
    max_age_hours: int = 24
    timeout_seconds: int = 5
    #: "guest:port" -> the name to ask for (SNI), for TLS servers that answer only to a name (a reverse proxy).
    server_names: dict[str, str] = field(default_factory=dict)


@dataclass
class Config:
    provider: str = "host"
    output: Path = Path("/var/lib/veltrix/inventory")
    work: Path = Path("/var/lib/veltrix/work")
    syft: Path = Path("/usr/local/lib/veltrix-collector/syft")
    sbom_enrich: Path = Path("/usr/local/lib/veltrix-collector/sbom_enrich.whl")
    proxmox: ProxmoxConfig = field(default_factory=ProxmoxConfig)
    sbom: SbomConfig = field(default_factory=SbomConfig)
    key_exchange: KeyExchangeConfig = field(default_factory=KeyExchangeConfig)


def _section(cls, data: dict, name: str):
    known = set(cls.__dataclass_fields__)
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"[{name}]: unknown keys {', '.join(sorted(unknown))}")
    return cls(**data)


def load(path: Path = DEFAULT_PATH) -> Config:
    try:
        data = tomllib.loads(path.read_text())
    except FileNotFoundError:
        raise ConfigError(f"{path}: missing (see docs/collector.md)") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from None
    proxmox = _section(ProxmoxConfig, data.pop("proxmox", {}), "proxmox")
    sbom = _section(SbomConfig, data.pop("sbom", {}), "sbom")
    key_exchange = _section(KeyExchangeConfig, data.pop("key_exchange", {}), "key_exchange")
    top = dict(data)
    unknown = set(top) - {"provider", "output", "work", "syft", "sbom_enrich"}
    if unknown:
        raise ConfigError(f"{path}: unknown keys {', '.join(sorted(unknown))}")
    config = Config(proxmox=proxmox, sbom=sbom, key_exchange=key_exchange)
    config.provider = top.get("provider", config.provider)
    for key in ("output", "work", "syft", "sbom_enrich"):
        if key in top:
            setattr(config, key, Path(top[key]))
    if config.provider not in PROVIDERS:
        raise ConfigError(f"provider = {config.provider!r}: one of {', '.join(PROVIDERS)}")
    if any(config.work.is_relative_to(t) for t in ("/tmp", "/var/tmp")):  # noqa: S108  # nosec B108 # only compared against, nothing is written there
        # Syft runs as a systemd DynamicUser, which has a private /tmp: it wouldn't see the image archive.
        raise ConfigError(f"work = {config.work}: not under /tmp or /var/tmp (Syft can't read there)")
    if not isinstance(sbom.timeout_minutes, int) or not 1 <= sbom.timeout_minutes <= 240:
        raise ConfigError("[sbom] timeout_minutes: between 1 and 240")
    if not isinstance(key_exchange.max_age_hours, int) or not 1 <= key_exchange.max_age_hours <= 720:
        raise ConfigError("[key_exchange] max_age_hours: between 1 and 720")
    if not isinstance(key_exchange.timeout_seconds, int) or not 1 <= key_exchange.timeout_seconds <= 60:
        raise ConfigError("[key_exchange] timeout_seconds: between 1 and 60")
    names = key_exchange.server_names
    if not isinstance(names, dict) or not all(
        isinstance(k, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]*:\d{1,5}", k) and isinstance(v, str) and v
        for k, v in names.items()
    ):
        raise ConfigError('[key_exchange] server_names: { "guest:port" = "name" }, e.g. { "vm120:443" = "a.example" }')
    return config
