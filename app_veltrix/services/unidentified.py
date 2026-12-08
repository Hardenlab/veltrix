"""Native files nothing identifies: where a vulnerability would go unnoticed.

The collector's sbom-enrich lists, per image, the native files that no package record covers and that it couldn't
identify either (coverage/<image id>.json). Their vulnerabilities can't be checked: the page lists them with the
services that use them, and the morning email names the new ones once.

Images whose SBOM was made without sbom-enrich have no coverage: their rows are left as they are until the image
is no longer in use.
"""

import logging
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from pydantic import ValidationError

from app_veltrix.models import SiteConfig, UnidentifiedFile
from app_veltrix.schemas import CoverageDocument, Inventory, Usage
from app_veltrix.services.exposure import usage_by_image

logger = logging.getLogger(__name__)

COVERAGE_DIR = "coverage"


def image_without_tag(image: str) -> str:
    return image.rsplit(":", 1)[0] if ":" in image.split("/")[-1] else image


def _coverage(root: Path, hex_id: str) -> CoverageDocument | None:
    try:
        return CoverageDocument.model_validate_json((root / COVERAGE_DIR / f"{hex_id}.json").read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValidationError) as exc:
        logger.warning("coverage of %s unreadable: %s", hex_id[:12], exc)
        return None


@dataclass
class SyncResult:
    new: list[UnidentifiedFile] = field(default_factory=list)
    total: int = 0
    errors: list[str] = field(default_factory=list)


def sync(*, inventory: Inventory, today: date | None = None, root: Path | None = None) -> SyncResult:
    """Brings UnidentifiedFile up to date with the collector's coverage files; returns the new rows."""
    today = today or timezone.localdate()
    root = Path(root or settings.INVENTORY_DIR)
    result = SyncResult()
    found: dict[tuple[str, str], str] = {}  # (image, path) -> package
    covered: set[str] = set()  # images whose coverage was read: their rows are replaced
    in_use: set[str] = set()
    for hex_id, entry in inventory.sbom_index.items():
        image = image_without_tag(entry.image)
        in_use.add(image)
        if entry.unidentified is None:
            continue
        document = _coverage(root, hex_id)
        if document is None:
            result.errors.append(f"coverage of {entry.image} missing or unreadable")
            continue
        covered.add(image)
        for f in document.unidentified:
            found[(image, f.path)] = f.package or ""
    with transaction.atomic():
        existing = {(u.image, u.path): u for u in UnidentifiedFile.objects.all()}
        for key, row in existing.items():
            if key in found:
                row.last_seen = today
                row.package = found[key]
                row.save(update_fields=["last_seen", "package"])
            elif key[0] in covered or key[0] not in in_use:
                row.delete()
        for (image, path), package in found.items():
            if (image, path) not in existing:
                result.new.append(
                    UnidentifiedFile.objects.create(
                        image=image, path=path, package=package, first_seen=today, last_seen=today
                    )
                )
    result.total = UnidentifiedFile.objects.count()
    return result


def mark_reported(*, rows: list[UnidentifiedFile], today: date | None = None) -> None:
    UnidentifiedFile.objects.filter(pk__in=[r.pk for r in rows]).update(reported_on=today or timezone.localdate())


@dataclass
class ServiceFiles:
    """The unidentified files of one image, with the services that use it."""

    image: str
    services: list[Usage]
    files: list[UnidentifiedFile]


def by_service(*, inventory: Inventory, config: SiteConfig | None = None) -> list[ServiceFiles]:
    """Every image with unidentified files and the services running it, the most exposed first."""
    usage = usage_by_image(inventory, config=config)
    services: dict[str, list[Usage]] = {}
    for hex_id, entry in inventory.sbom_index.items():
        services.setdefault(image_without_tag(entry.image), []).extend(usage.get(hex_id, []))
    groups: dict[str, list[UnidentifiedFile]] = {}
    for row in UnidentifiedFile.objects.all():
        groups.setdefault(row.image, []).append(row)
    out = [
        ServiceFiles(image, sorted(services.get(image, []), key=lambda u: u.level), files)
        for image, files in groups.items()
    ]
    # the lowest level is the most exposed (ExposureLevel)
    return sorted(out, key=lambda g: (min((u.level for u in g.services), default=99), g.image))
