"""Adjustments of the collector's raw SBOMs, decided by configuration, applied on a copy just before Grype.

- Distribution: when an image's /etc/os-release names the wrong release (e.g. Debian 12 packages on a Debian 13
  base-files), a label names the real one (`debian:12`) and Grype compares the packages with the right data.
- Components: software Syft can't recognise (an FFmpeg built from git, `n9.1-10-g...`; a binary copied in) is
  named by a label and added to the SBOM as a binary with its NVD CPE (for FFmpeg the same artifact Hardenlab's
  scan adds, so both give the same result).

Labels: services.labels (`<prefix>.sbom.distro`, `<prefix>.sbom.add`).
"""

import re
from dataclasses import dataclass

from app_veltrix.models import SiteConfig
from app_veltrix.schemas import Inventory
from app_veltrix.services.labels import Component, Labels

CODENAMES = {"debian:11": "bullseye", "debian:12": "bookworm", "debian:13": "trixie"}
#: The version in a label: `9.1`, `22.11.0`, `v22.11.0`, or a git build `n9.1-10-g918444b930` (-> 9.1).
VERSION = re.compile(r"[nv]?(\d+(?:\.\d+)*)(?:[-+].*)?")
#: NVD vendor:product of the usual components; any other name is taken as both (`redis` -> redis:redis).
CPE_NAMES = {
    "ffmpeg": "ffmpeg:ffmpeg",
    "node": "nodejs:node.js",
    "nodejs": "nodejs:node.js",
    "openssl": "openssl:openssl",
    "python": "python:python",
    "nginx": "f5:nginx",
    "curl": "haxx:curl",
    "libcurl": "haxx:libcurl",
    "sqlite": "sqlite:sqlite",
    "go": "golang:go",
    "imagemagick": "imagemagick:imagemagick",
    "libvips": "libvips:libvips",
}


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
    name, _, version = distro.partition(":")
    codename = CODENAMES.get(distro, "")
    sbom["distro"] = {
        **sbom.get("distro", {}),
        "id": name,
        "versionID": version,
        "versionCodename": codename,
        "version": f"{version} ({codename})",
        "prettyName": f"{name} {version} (from label)",
    }


def add_component(sbom: dict, component: Component) -> None:
    """Adds a component to the SBOM from the label's version (nothing if Syft already found that version)."""
    found = VERSION.fullmatch(component.version)
    if not found:
        raise ValueError(f"{component.name} version {component.version!r} not understood")
    name, version = component.name, found.group(1)
    if any(a.get("name") == name and a.get("version") == version for a in sbom.get("artifacts", [])):
        return
    cpe_name = CPE_NAMES.get(name, f"{name}:{name}")
    location = {"path": "/", "accessPath": f"label {name}={component.version}", "annotations": {"evidence": "primary"}}
    sbom.setdefault("artifacts", []).append(
        {
            "id": f"veltrix-{name}-{version}",
            "name": name,
            "version": version,
            "type": "binary",
            "foundBy": "veltrix label",
            "locations": [location],
            "licenses": [],
            "language": "",
            "cpes": [{"cpe": f"cpe:2.3:a:{cpe_name}:{version}:*:*:*:*:*:*:*", "source": "nvd-cpe-dictionary"}],
            "purl": f"pkg:generic/{name}@{version}",
        }
    )


def apply(sbom: dict, adjustment: Adjustment) -> dict:
    if adjustment.distro:
        set_distro(sbom, adjustment.distro)
    for component in adjustment.components:
        add_component(sbom, component)
    return sbom
