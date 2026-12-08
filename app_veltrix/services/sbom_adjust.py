"""Adjustments of the collector's SBOMs, decided by configuration, applied on a copy just before Grype.

- Distribution: when an image's /etc/os-release names the wrong release (e.g. Debian 12 packages on a Debian 13
  base-files), a label names the real one (`debian:12`) and Grype compares the packages with the right data.
- Components: software nothing recognises (an FFmpeg built from git, `n9.1-10-g...`; a binary copied in) is named
  by a label and added to the SBOM with its NVD CPE.

Both are sbom-enrich's (https://github.com/Hardenlab/sbom-enrich), the same code Hardenlab's image scan uses: the
same image gives the same SBOM in both.

Labels: services.labels (`<prefix>.sbom.distro`, `<prefix>.sbom.add`).
"""

from dataclasses import dataclass

from sbom_enrich.cpe import Resolver
from sbom_enrich.sbom import artifact, existing, label_component
from sbom_enrich.sbom import set_distro as _set_distro

from app_veltrix.models import SiteConfig
from app_veltrix.schemas import Inventory
from app_veltrix.services.labels import Component, Labels


@dataclass(frozen=True)
class Adjustment:
    distro: str | None = None
    components: tuple[Component, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.distro or self.components)


def adjustments(inventory: Inventory, config: SiteConfig | None = None) -> dict[str, Adjustment]:
    """Image ID (without `sha256:`) -> what its SBOM needs, from the labels of the containers running it."""
    config = config or SiteConfig.load()
    found: dict[str, Adjustment] = {}
    for _guest, c in inventory.containers():
        if not c.image_hex or c.image_hex in found:
            continue
        labels = Labels.of(c.labels, config)
        adjustment = Adjustment(distro=labels.distro, components=tuple(labels.components))
        if adjustment:
            found[c.image_hex] = adjustment
    return found


def set_distro(sbom: dict, distro: str) -> None:
    """Rewrites the SBOM's distro block (e.g. "debian:12") for Grype."""
    _set_distro(sbom, distro)


def add_component(sbom: dict, component: Component, resolver: Resolver | None = None) -> None:
    """Adds a component to the SBOM from the label's version (nothing if the SBOM already has that version).
    Raises ValueError when the version is not understood."""
    c = label_component(component.name, component.version, resolver or Resolver(None))
    if (c.name.lower(), c.version) in existing(sbom):
        return
    sbom.setdefault("artifacts", []).append(artifact(c, {}))


def apply(sbom: dict, adjustment: Adjustment) -> dict:
    if adjustment.distro:
        set_distro(sbom, adjustment.distro)
    for component in adjustment.components:
        add_component(sbom, component)
    return sbom
