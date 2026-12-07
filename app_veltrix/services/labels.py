"""The labels Veltrix reads on a container: fixed names under the prefixes of the site (SiteConfig.label_prefixes).

With the prefix `veltrix` (the default):

- `veltrix.ignore`: a throw-away container (a build, a one-off job): never monitored nor checked;
- `veltrix.exception.<rule>`: the container is exempt from that rule; the value is the reason;
- `veltrix.sbom.distro`: the real distribution (`debian:12`) when the image's /etc/os-release names the wrong one;
- `veltrix.sbom.add`: components Syft can't see, added to the SBOM: `ffmpeg 9.1, node 22.11.0`.

Read always, whatever the prefixes: `org.opencontainers.image.base.name`, the official image a self-built image
is made from (its new versions are those to follow).

Older names, still read so images built before keep working: `<prefix>.grype-distro` (as sbom.distro) and
`<prefix>.ffmpeg` (as `sbom.add: ffmpeg <version>`).
"""

import re
from dataclasses import dataclass

from app_veltrix.models import SiteConfig

BASE_IMAGE = "org.opencontainers.image.base.name"
_PREFIX = re.compile(r"^[a-z0-9]+([.-][a-z0-9]+)*$")


def valid_prefix(prefix: str) -> bool:
    """Lowercase words separated by dots or dashes, as label names are (`veltrix`, `org.example`)."""
    return bool(_PREFIX.fullmatch(prefix))


@dataclass(frozen=True)
class Component:
    name: str
    version: str


class Labels:
    """What a container's labels say, under the site's prefixes (the first prefix that has a label wins)."""

    def __init__(self, labels: dict[str, str], prefixes: list[str]):
        self.labels = labels or {}
        self.prefixes = prefixes

    @classmethod
    def of(cls, labels: dict[str, str], config: SiteConfig | None = None) -> Labels:
        return cls(labels, (config or SiteConfig.load()).label_prefixes)

    def get(self, *keys: str) -> str | None:
        for prefix in self.prefixes:
            for key in keys:
                if value := (self.labels.get(f"{prefix}.{key}") or "").strip():
                    return value
        return None

    @property
    def base_image(self) -> str | None:
        return (self.labels.get(BASE_IMAGE) or "").strip() or None

    @property
    def ignored(self) -> bool:
        return any(f"{prefix}.ignore" in self.labels for prefix in self.prefixes)

    def exception(self, rule: str) -> str | None:
        return self.get(f"exception.{rule}")

    @property
    def distro(self) -> str | None:
        return self.get("sbom.distro", "grype-distro")

    @property
    def components(self) -> list[Component]:
        """`sbom.add` ("ffmpeg 9.1, node 22.11.0"), or the older `ffmpeg` label."""
        if text := self.get("sbom.add"):
            found = []
            for part in text.split(","):
                name, _, version = part.strip().partition(" ")
                if name and version.strip():
                    found.append(Component(name.lower(), version.strip()))
            return found
        if version := self.get("ffmpeg"):
            return [Component("ffmpeg", version)]
        return []
